#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import net from "node:net";
import { brokerSocketPath, hostConfigPath, type BrowserEnrollmentErrorCode } from "./browser-enrollment.js";
import { brokerProof, frameReader, freshNonce, hostProof, proofMatches, readHostKey, writeFrame } from "./browser-enrollment-channel.js";

// Chrome native messaging host. Chrome starts it with the calling extension's origin
// as an argument, sends one length-prefixed JSON message on stdin and reads one reply.
// It relays to the local broker and keeps nothing: no logs, no files, no stderr.

const MAX_NATIVE_MESSAGE = 1024 * 1024;
const BROKER_TIMEOUT_MS = 12_000;
const ALLOWED_TYPES = new Set(["lookup", "capture", "report"]);
const ALLOWED_KEYS = ["type", "intentId", "nonce", "origin", "tabId", "frameId", "documentId", "values", "error"];

type HostReply = { ok: boolean; error?: BrowserEnrollmentErrorCode; message?: string; [key: string]: unknown };

export async function runNativeHost(options: {
  argv?: string[];
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  home?: string;
} = {}): Promise<void> {
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  let reply: HostReply;
  try {
    const message = await readNativeMessage(input);
    reply = await relay(message, options.argv || process.argv.slice(2), options.home);
  } catch {
    reply = { ok: false, error: "invalid_request", message: "The native host could not read the browser message." };
  }
  await writeNativeMessage(output, reply);
}

async function relay(message: unknown, argv: string[], home?: string): Promise<HostReply> {
  const callerOrigin = argv.find((arg) => arg.startsWith("chrome-extension://"));
  const allowed = await allowedExtensionOrigins(home);
  if (!callerOrigin || !allowed.includes(callerOrigin)) {
    return { ok: false, error: "unauthenticated", message: "This native host only serves the pinned s-gw extension." };
  }

  const body = (message && typeof message === "object" && !Array.isArray(message) ? message : {}) as Record<string, unknown>;
  if (typeof body.type !== "string" || !ALLOWED_TYPES.has(body.type)) {
    return { ok: false, error: "invalid_request", message: "Unknown request type." };
  }
  const clean: Record<string, unknown> = {};
  for (const key of ALLOWED_KEYS) {
    if (body[key] !== undefined) clean[key] = body[key];
  }

  let key: Buffer;
  try {
    key = await readHostKey(home);
  } catch {
    return { ok: false, error: "broker_unavailable", message: "The browser enrollment host key is missing. Run `s-gw browser-enrollment install-host`." };
  }
  return askBroker(brokerSocketPath(home), key, clean);
}

export function askBroker(socketPath: string, key: Buffer, body: Record<string, unknown>): Promise<HostReply> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (reply: HostReply) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(reply);
    };
    const unavailable = () => finish({ ok: false, error: "broker_unavailable", message: "The s-gw browser enrollment broker is not reachable. Start it with `s-gw browser-enrollment serve`." });
    const timer = setTimeout(unavailable, BROKER_TIMEOUT_MS);
    const clientNonce = freshNonce();
    let serverNonce = "";
    let stage: "hello" | "auth" | "response" = "hello";

    const socket = net.connect(socketPath);
    socket.once("error", unavailable);
    socket.once("close", () => finish({ ok: false, error: "broker_unavailable", message: "The broker closed the connection before answering." }));
    frameReader(socket, (frame) => {
      if (stage === "hello") {
        if (frame.type !== "hello" || typeof frame.serverNonce !== "string") return unavailable();
        serverNonce = frame.serverNonce;
        stage = "auth";
        writeFrame(socket, { type: "auth", clientNonce, mac: hostProof(key, serverNonce, clientNonce) });
        return;
      }
      if (stage === "auth") {
        // Do not send values to anything that cannot prove it holds the same key.
        if (frame.type !== "auth_ok" || !proofMatches(brokerProof(key, serverNonce, clientNonce), frame.mac)) {
          return finish({ ok: false, error: "unauthenticated", message: "The broker failed authentication." });
        }
        stage = "response";
        writeFrame(socket, { type: "request", body });
        return;
      }
      const reply = frame.body as HostReply | undefined;
      if (frame.type !== "response" || !reply || typeof reply.ok !== "boolean") {
        return finish({ ok: false, error: "broker_unavailable", message: "The broker sent an unexpected reply." });
      }
      finish(reply);
    }, unavailable);
  });
}

async function allowedExtensionOrigins(home?: string): Promise<string[]> {
  try {
    const parsed = JSON.parse(await readFile(hostConfigPath(home), "utf8")) as { extensionIds?: unknown };
    if (!Array.isArray(parsed.extensionIds)) return [];
    return parsed.extensionIds
      .filter((id): id is string => typeof id === "string" && /^[a-p]{32}$/.test(id))
      .map((id) => `chrome-extension://${id}/`);
  } catch {
    return [];
  }
}

export function readNativeMessage(input: NodeJS.ReadableStream): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let expected = -1;
    const done = (error?: Error, value?: unknown) => {
      input.removeListener("data", onData);
      input.removeListener("end", onEnd);
      input.removeListener("error", onEnd);
      if (error) reject(error);
      else resolve(value);
    };
    const tryParse = () => {
      const buffer = Buffer.concat(chunks, total);
      if (expected < 0 && buffer.length >= 4) {
        expected = buffer.readUInt32LE(0);
        if (expected > MAX_NATIVE_MESSAGE) return done(new Error("message_too_large"));
      }
      if (expected >= 0 && buffer.length >= 4 + expected) {
        try {
          done(undefined, JSON.parse(buffer.subarray(4, 4 + expected).toString("utf8")));
        } catch {
          done(new Error("invalid_message"));
        }
      }
    };
    const onData = (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      chunks.push(buf);
      total += buf.length;
      if (total > MAX_NATIVE_MESSAGE + 4) return done(new Error("message_too_large"));
      tryParse();
    };
    const onEnd = () => done(new Error("input_closed"));
    input.on("data", onData);
    input.once("end", onEnd);
    input.once("error", onEnd);
  });
}

export function encodeNativeMessage(value: unknown): Buffer {
  const json = Buffer.from(JSON.stringify(value), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32LE(json.length, 0);
  return Buffer.concat([header, json]);
}

function writeNativeMessage(output: NodeJS.WritableStream, value: unknown): Promise<void> {
  return new Promise((resolve) => {
    output.write(encodeNativeMessage(value), () => resolve());
  });
}

const invokedDirectly = process.argv[1] && /browser-enrollment-host\.(js|ts)$/.test(process.argv[1]);
if (invokedDirectly) {
  runNativeHost()
    .then(() => process.exit(0))
    .catch(() => process.exit(1));
}
