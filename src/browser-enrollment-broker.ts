import { createHash } from "node:crypto";
import { chmod, lstat, unlink } from "node:fs/promises";
import net from "node:net";
import {
  assertBrowserEnrollmentEnabled,
  brokerSocketPath,
  BrowserEnrollmentError,
  originOfUrl,
  type BrowserEnrollmentErrorCode
} from "./browser-enrollment.js";
import {
  brokerProof,
  ensureEnrollmentDir,
  ensureHostKey,
  frameReader,
  freshNonce,
  hostProof,
  proofMatches,
  writeFrame
} from "./browser-enrollment-channel.js";
import type { SecretStore } from "./store.js";

const NONCE_TTL_MS = 2 * 60 * 1000;
const MAX_ARMED = 500;
const CONNECTION_TIMEOUT_MS = 15_000;

interface ArmedCapture {
  intentId: string;
  origin: string;
  tabId: number;
  frameId: number;
  documentId?: string;
  expiresAtMs: number;
}

export interface BrowserEnrollmentBroker {
  socketPath: string;
  close(): Promise<void>;
}

type BrokerReply = { ok: true; [key: string]: unknown } | { ok: false; error: BrowserEnrollmentErrorCode; message: string };

// The extension reports only these when it cannot capture; free text from the
// browser side is never written to the ledger.
const REPORTABLE: Record<string, BrowserEnrollmentErrorCode> = {
  field_not_found: "missing_field",
  field_empty: "missing_field",
  origin_changed: "origin_mismatch",
  unsupported_frame: "unsupported_frame"
};

export async function startBrowserEnrollmentBroker(store: SecretStore, options: { home?: string } = {}): Promise<BrowserEnrollmentBroker> {
  const home = options.home || store.home;
  assertBrowserEnrollmentEnabled(home);
  await ensureEnrollmentDir(home);
  const key = await ensureHostKey(home);
  const socketPath = brokerSocketPath(home);
  await clearStaleSocket(socketPath);

  const armed = new Map<string, ArmedCapture>();

  const server = net.createServer((socket) => {
    socket.setTimeout(CONNECTION_TIMEOUT_MS, () => socket.destroy());
    const serverNonce = freshNonce();
    let clientNonce = "";
    let stage: "auth" | "request" | "done" = "auth";

    const fail = () => {
      stage = "done";
      socket.destroy();
    };

    frameReader(socket, (frame) => {
      if (stage === "auth") {
        if (frame.type !== "auth" || typeof frame.clientNonce !== "string" || frame.clientNonce.length < 32) {
          writeFrame(socket, { type: "error", error: "unauthenticated" });
          fail();
          return;
        }
        clientNonce = frame.clientNonce;
        if (!proofMatches(hostProof(key, serverNonce, clientNonce), frame.mac)) {
          writeFrame(socket, { type: "error", error: "unauthenticated" });
          void store.recordBrowserEnrollmentRejection(undefined, "unauthenticated", "Host failed the broker handshake.").catch(() => undefined);
          fail();
          return;
        }
        stage = "request";
        writeFrame(socket, { type: "auth_ok", mac: brokerProof(key, serverNonce, clientNonce) });
        return;
      }

      if (stage !== "request" || frame.type !== "request") {
        fail();
        return;
      }
      stage = "done";
      void handleRequest(store, armed, frame.body)
        .then((reply) => {
          writeFrame(socket, { type: "response", body: reply });
          socket.end();
        })
        .catch(() => {
          writeFrame(socket, { type: "response", body: failure("store_write_failed", "The broker could not finish the request.") });
          socket.end();
        });
    }, fail);

    writeFrame(socket, { type: "hello", v: 1, serverNonce });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      resolve();
    });
  });
  await chmod(socketPath, 0o600);

  return {
    socketPath,
    close: () => new Promise<void>((resolve) => {
      armed.clear();
      server.close(() => {
        void unlink(socketPath).catch(() => undefined).then(() => resolve());
      });
    })
  };
}

async function handleRequest(store: SecretStore, armed: Map<string, ArmedCapture>, body: unknown): Promise<BrokerReply> {
  pruneArmed(armed);
  const request = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  try {
    if (request.type === "lookup") return await lookup(store, armed, request);
    if (request.type === "capture") return await capture(store, armed, request);
    if (request.type === "report") return await report(store, armed, request);
    return failure("invalid_request", "Unknown broker request type.");
  } catch (error) {
    if (error instanceof BrowserEnrollmentError) return failure(error.code, error.message);
    return failure("store_write_failed", "The broker could not finish the request.");
  }
}

async function lookup(store: SecretStore, armed: Map<string, ArmedCapture>, request: Record<string, unknown>): Promise<BrokerReply> {
  const binding = readBinding(request);
  if (binding.frameId !== 0) {
    return { ok: true, intents: [], unsupported: "subframe" };
  }

  const intents = await store.armableBrowserEnrollments(binding.origin);
  const out = [];
  for (const intent of intents) {
    // One live nonce per intent and document; a new lookup replaces the old one.
    for (const [hash, entry] of armed) {
      if (entry.intentId === intent.id && entry.tabId === binding.tabId && entry.documentId === binding.documentId) armed.delete(hash);
    }
    const nonce = freshNonce();
    armed.set(hashNonce(nonce), {
      intentId: intent.id,
      origin: binding.origin,
      tabId: binding.tabId,
      frameId: binding.frameId,
      documentId: binding.documentId,
      expiresAtMs: Math.min(Date.now() + NONCE_TTL_MS, Date.parse(intent.expiresAt))
    });
    out.push({
      intentId: intent.id,
      nonce,
      expiresAt: intent.expiresAt,
      fields: intent.fields.map((field) => ({ name: field.name, selector: field.selector }))
    });
  }
  while (armed.size > MAX_ARMED) {
    const oldest = armed.keys().next().value;
    if (oldest === undefined) break;
    armed.delete(oldest);
  }
  return { ok: true, intents: out };
}

async function capture(store: SecretStore, armed: Map<string, ArmedCapture>, request: Record<string, unknown>): Promise<BrokerReply> {
  const intentId = typeof request.intentId === "string" ? request.intentId.slice(0, 64) : undefined;
  const nonce = typeof request.nonce === "string" ? request.nonce : "";
  const entry = nonce ? armed.get(hashNonce(nonce)) : undefined;
  if (nonce) armed.delete(hashNonce(nonce));

  if (!entry || entry.expiresAtMs <= Date.now()) {
    await store.recordBrowserEnrollmentRejection(intentId, "invalid_nonce", "Unknown, expired or reused capture nonce.");
    return failure("invalid_nonce", "The capture nonce is unknown, expired or already used.");
  }

  let binding: ReturnType<typeof readBinding>;
  try {
    binding = readBinding(request);
  } catch (error) {
    await store.recordBrowserEnrollmentRejection(entry.intentId, "invalid_request", "Malformed capture binding.");
    throw error;
  }

  if (binding.origin !== entry.origin) {
    await store.recordBrowserEnrollmentRejection(entry.intentId, "origin_mismatch", "Capture origin differs from the armed origin.");
    return failure("origin_mismatch", "The capture came from a different origin than the one armed.");
  }
  if (intentId !== entry.intentId || binding.tabId !== entry.tabId || binding.frameId !== entry.frameId || binding.documentId !== entry.documentId) {
    await store.recordBrowserEnrollmentRejection(entry.intentId, "binding_mismatch", "Capture tab, frame, document or intent differs from the armed binding.");
    return failure("binding_mismatch", "The capture does not match the tab, frame, document or intent it was armed for.");
  }

  const values = request.values && typeof request.values === "object" && !Array.isArray(request.values)
    ? request.values as Record<string, unknown>
    : {};
  const handles = await store.completeBrowserEnrollment(entry.intentId, binding, values);
  for (const [hash, other] of armed) {
    if (other.intentId === entry.intentId) armed.delete(hash);
  }
  return { ok: true, intentId: entry.intentId, handles };
}

async function report(store: SecretStore, armed: Map<string, ArmedCapture>, request: Record<string, unknown>): Promise<BrokerReply> {
  const nonce = typeof request.nonce === "string" ? request.nonce : "";
  const entry = nonce ? armed.get(hashNonce(nonce)) : undefined;
  if (!entry) return failure("invalid_nonce", "The report nonce is unknown or expired.");
  const code = typeof request.error === "string" ? REPORTABLE[request.error] : undefined;
  if (!code) return failure("invalid_request", "Unknown capture error code.");
  armed.delete(hashNonce(nonce));
  await store.recordBrowserEnrollmentRejection(entry.intentId, code, "The extension could not capture the requested fields.");
  return { ok: true };
}

function readBinding(request: Record<string, unknown>): { origin: string; tabId: number; frameId: number; documentId?: string } {
  const origin = typeof request.origin === "string" ? originOfUrl(request.origin) : undefined;
  if (!origin || origin !== request.origin) {
    throw new BrowserEnrollmentError("invalid_request", "A browser origin is required.");
  }
  const tabId = request.tabId;
  const frameId = request.frameId;
  if (!Number.isInteger(tabId) || !Number.isInteger(frameId)) {
    throw new BrowserEnrollmentError("invalid_request", "Tab and frame identifiers are required.");
  }
  const documentId = typeof request.documentId === "string" && request.documentId.length <= 128 ? request.documentId : undefined;
  return { origin, tabId: tabId as number, frameId: frameId as number, documentId };
}

function pruneArmed(armed: Map<string, ArmedCapture>): void {
  const now = Date.now();
  for (const [hash, entry] of armed) {
    if (entry.expiresAtMs <= now) armed.delete(hash);
  }
}

function hashNonce(nonce: string): string {
  return createHash("sha256").update(nonce).digest("hex");
}

function failure(error: BrowserEnrollmentErrorCode, message: string): BrokerReply {
  return { ok: false, error, message };
}

async function clearStaleSocket(socketPath: string): Promise<void> {
  let info;
  try {
    info = await lstat(socketPath);
  } catch {
    return;
  }
  if (!info.isSocket()) {
    throw new Error(`Refusing to replace ${socketPath}: it is not a socket.`);
  }
  const live = await new Promise<boolean>((resolve) => {
    const probe = net.connect(socketPath);
    probe.once("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.once("error", () => resolve(false));
  });
  if (live) {
    throw new Error("A browser enrollment broker is already running for this s-gw home.");
  }
  await unlink(socketPath);
}
