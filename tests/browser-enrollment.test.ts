import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { BrowserEnrollmentError, brokerSocketPath, hostKeyPath, NATIVE_HOST_NAME } from "../src/browser-enrollment.js";
import { startBrowserEnrollmentBroker, type BrowserEnrollmentBroker } from "../src/browser-enrollment-broker.js";
import { encodeNativeMessage } from "../src/browser-enrollment-host.js";
import { installNativeHost, uninstallNativeHost } from "../src/browser-enrollment-install.js";
import { buildEnvCommandAction } from "../src/gateway.js";
import { SecretStore } from "../src/store.js";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const hostEntry = path.join(repoRoot, "src", "browser-enrollment-host.ts");
const origin = "http://127.0.0.1:47123";

// The broker listens on a Unix socket; this experimental feature is macOS-first and
// has no Windows transport yet.
const describeUnix = process.platform === "win32" ? describe.skip : describe;

let tmpHome = "";
let manifestDir = "";
let extensionOrigin = "";
let broker: BrowserEnrollmentBroker | undefined;
let waitRejectionWrites: (() => Promise<void>) | undefined;
let store: SecretStore;
const seen: string[] = [];

// Values are made fresh per run so nothing secret-looking is checked in.
function syntheticValue(label: string): string {
  return `synthetic-${label}-${randomBytes(12).toString("hex")}`;
}

function oauthFields() {
  return [
    { name: "client_id", type: "credential" as const, selector: "#client-id" },
    { name: "client_secret", type: "api-token" as const, selector: "#client-secret", injectEnv: "OAUTH_CLIENT_SECRET" }
  ];
}

async function runHost(message: unknown, callerOrigin = extensionOrigin, env: NodeJS.ProcessEnv = {}) {
  const child = spawn(process.execPath, [tsxCli, hostEntry, callerOrigin], {
    cwd: repoRoot,
    env: { PATH: process.env.PATH, SGW_HOME: tmpHome, ...env },
    stdio: ["pipe", "pipe", "pipe"]
  });
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => out.push(chunk));
  child.stderr.on("data", (chunk: Buffer) => err.push(chunk));
  child.stdin.end(encodeNativeMessage(message));
  const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
  const raw = Buffer.concat(out);
  const stderr = Buffer.concat(err).toString("utf8");
  seen.push(raw.toString("utf8"), stderr, JSON.stringify(child.spawnargs));
  expect(raw.length).toBeGreaterThanOrEqual(4);
  const length = raw.readUInt32LE(0);
  return { code, stderr, reply: JSON.parse(raw.subarray(4, 4 + length).toString("utf8")) };
}

async function lookup(binding: Partial<{ origin: string; tabId: number; frameId: number; documentId: string }> = {}) {
  const { reply } = await runHost({ type: "lookup", origin, tabId: 7, frameId: 0, documentId: "doc-1", ...binding });
  return reply;
}

async function capture(intent: { intentId: string; nonce: string }, values: Record<string, string>, binding: Record<string, unknown> = {}) {
  const { reply } = await runHost({
    type: "capture",
    intentId: intent.intentId,
    nonce: intent.nonce,
    origin,
    tabId: 7,
    frameId: 0,
    documentId: "doc-1",
    values,
    ...binding
  });
  return reply;
}

async function allowRule() {
  return store.addBrowserEnrollmentRule({ decision: "allow", origins: [origin], agents: ["Claude"], secretTypes: ["credential", "api-token"] });
}

async function filesUnder(dir: string): Promise<string[]> {
  const out: string[] = [];
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await filesUnder(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

async function expectNowhere(values: string[]) {
  const files = [...await filesUnder(tmpHome), ...await filesUnder(`${tmpHome}-recovery`)];
  for (const file of files) {
    const text = await readFile(file, "utf8").catch(() => "");
    for (const value of values) expect(text.includes(value), `${value.slice(0, 18)}... leaked into ${file}`).toBe(false);
  }
  const audit = JSON.stringify(await store.auditLog());
  for (const value of values) {
    expect(audit.includes(value)).toBe(false);
    for (const output of seen) expect(output.includes(value)).toBe(false);
  }
}

beforeEach(async () => {
  // Short prefix: macOS caps Unix socket paths near 104 bytes.
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgwbe-"));
  manifestDir = path.join(tmpHome, "manifests");
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "browser enrollment test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_AGENT_NAME = "Claude";
  process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT = "1";
  seen.length = 0;
  store = new SecretStore(tmpHome);
  await store.init();
  const installed = await installNativeHost({ home: tmpHome, manifestDirs: [manifestDir], hostScript: hostEntry });
  extensionOrigin = `chrome-extension://${installed.extensionIds[0]}/`;
  broker = await startBrowserEnrollmentBroker(store);
});

afterEach(async () => {
  vi.useRealTimers();
  await broker?.close();
  broker = undefined;
  await waitRejectionWrites?.();
  waitRejectionWrites = undefined;
  delete process.env.SGW_AGENT_NAME;
  delete process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT;
  delete process.env.SGW_MASTER_PASSPHRASE;
  delete process.env.SGW_DISABLE_KEYCHAIN;
  await rm(tmpHome, { recursive: true, force: true });
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
});

describeUnix("browser enrollment feature gate", () => {
  it("is off by default and leaves an existing store byte-for-byte alone", async () => {
    await broker?.close();
    broker = undefined;
    delete process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT;
    const other = await mkdtemp(path.join(os.tmpdir(), "sgwbe-off-"));
    try {
      const offStore = new SecretStore(other);
      await offStore.init();
      const before = await readFile(offStore.storePath, "utf8");
      await expect(startBrowserEnrollmentBroker(offStore)).rejects.toMatchObject({ code: "feature_disabled" });
      expect(await offStore.listBrowserEnrollments()).toEqual([]);
      expect(await readFile(offStore.storePath, "utf8")).toBe(before);
      expect(before).not.toContain("browserEnrollment");
    } finally {
      await rm(other, { recursive: true, force: true });
      await rm(`${other}-recovery`, { recursive: true, force: true });
    }
  });

  it("rejects loose origins, bad fields and keeps TTLs inside bounds", async () => {
    const make = (input: Partial<Parameters<SecretStore["createBrowserEnrollment"]>[0]>) =>
      store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "test", ...input });
    await expect(make({ origin: "http://example.com" })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(make({ origin: "https://example.com/path" })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(make({ origin: "https://user:pw@example.com" })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(make({ fields: [{ name: "Client-ID", type: "credential", selector: "#a" }] })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(make({ fields: [] })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(make({ intendedUse: "" })).rejects.toMatchObject({ code: "invalid_request" });
    const intent = await make({ ttlMs: 10 * 60 * 60 * 1000 });
    expect(Date.parse(intent.expiresAt) - Date.parse(intent.createdAt)).toBe(60 * 60 * 1000);
    expect(intent.state).toBe("pending");
  });
});

describeUnix("browser enrollment policy", () => {
  it("auto-approves only an exact origin, agent and type match; deny wins", async () => {
    await allowRule();
    const approved = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "creator login" });
    expect(approved).toMatchObject({ state: "approved", approvalSource: "policy" });

    const otherOrigin = await store.createBrowserEnrollment({ origin: "http://127.0.0.1:47124", fields: oauthFields(), intendedUse: "x" });
    expect(otherOrigin.state).toBe("pending");

    const otherType = await store.createBrowserEnrollment({
      origin,
      fields: [{ name: "key", type: "private-key", selector: "#k" }],
      intendedUse: "x"
    });
    expect(otherType.state).toBe("pending");

    process.env.SGW_AGENT_NAME = "Codex";
    const otherAgent = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    expect(otherAgent.state).toBe("pending");
    process.env.SGW_AGENT_NAME = "Claude";

    await store.addBrowserEnrollmentRule({ decision: "deny", origins: [origin] });
    const denied = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    expect(denied.state).toBe("denied");

    const types = (await store.auditLog()).map((event) => event.type);
    expect(types).toContain("browser_enrollment.auto_approved_by_policy");
    expect(types).toContain("browser_enrollment.denied_by_policy");
  });

  it("keeps a pending intent unarmed until the operator approves, and denial blocks capture", async () => {
    const pending = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "access client" });
    expect(pending.state).toBe("pending");
    expect((await lookup()).intents).toEqual([]);

    await store.decideBrowserEnrollment(pending.id, "deny");
    expect((await lookup()).intents).toEqual([]);
    await expect(store.completeBrowserEnrollment(pending.id, { origin, tabId: 7, frameId: 0 }, {
      client_id: syntheticValue("id"),
      client_secret: syntheticValue("secret")
    })).rejects.toMatchObject({ code: "intent_not_approved" });
    await expect(store.decideBrowserEnrollment(pending.id, "approve")).rejects.toMatchObject({ code: "intent_not_approved" });

    const second = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "access client" });
    await store.decideBrowserEnrollment(second.id, "approve");
    expect((await lookup()).intents.map((item: { intentId: string }) => item.intentId)).toEqual([second.id]);
    await store.decideBrowserEnrollment(second.id, "cancel");
    expect((await lookup()).intents).toEqual([]);
  });

  it("expires an unused intent and refuses capture afterwards", async () => {
    const intent = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x", ttlMs: 60_000 });
    await store.decideBrowserEnrollment(intent.id, "approve");
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 61_000);
    await expect(store.completeBrowserEnrollment(intent.id, { origin, tabId: 7, frameId: 0 }, {
      client_id: syntheticValue("id"),
      client_secret: syntheticValue("secret")
    })).rejects.toMatchObject({ code: "intent_expired" });
    expect((await store.getBrowserEnrollment(intent.id)).state).toBe("expired");
    expect((await store.auditLog()).some((event) => event.type === "browser_enrollment.expired")).toBe(true);
  });
});

describeUnix("browser enrollment end to end through the native host", () => {
  it("enrolls a synthetic client ID and secret as two paired handles without returning either value", async () => {
    await allowRule();
    const clientId = syntheticValue("client-id");
    const clientSecret = syntheticValue("client-secret");
    const intent = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "creator Google login" });
    seen.push(JSON.stringify(intent));

    const armed = await lookup();
    expect(armed.ok).toBe(true);
    expect(armed.intents).toHaveLength(1);
    expect(armed.intents[0].fields).toEqual([
      { name: "client_id", selector: "#client-id" },
      { name: "client_secret", selector: "#client-secret" }
    ]);

    const reply = await capture(armed.intents[0], { client_id: clientId, client_secret: clientSecret });
    expect(reply.ok).toBe(true);
    expect(reply.handles).toHaveLength(2);
    const [idHandle, secretHandle] = reply.handles;
    expect(idHandle).toMatchObject({ field: "client_id", type: "credential" });
    expect(secretHandle).toMatchObject({ field: "client_secret", type: "api-token" });
    expect(idHandle.handle).toMatch(/^s-gw:credential:/);
    expect(secretHandle.handle).toMatch(/^s-gw:api-token:/);
    expect(idHandle.handle).not.toBe(secretHandle.handle);

    const status = await store.getBrowserEnrollment(intent.id);
    seen.push(JSON.stringify(status), JSON.stringify(await store.listHandles()));
    expect(status.state).toBe("enrolled");
    expect(status.handles).toEqual(reply.handles);

    // An independent reader of the test store sees the right value behind each handle.
    const observer = new SecretStore(tmpHome);
    expect(await observer.revealSecretForLocalUse(idHandle.handle)).toBe(clientId);
    expect(await observer.revealSecretForLocalUse(secretHandle.handle)).toBe(clientSecret);
    const described = await observer.getHandle(secretHandle.handle);
    expect(described).toMatchObject({ source: `browser-enrollment:${origin}#${intent.id}`, policy: { allowedCommands: [], injectEnv: "OAUTH_CLIENT_SECRET" } });

    // Enrollment authorizes nothing: no command runs until an operator allows it, per handle.
    const action = buildEnvCommandAction({ command: process.execPath, injectEnv: "OAUTH_CLIENT_SECRET" });
    await expect(store.createRequest(secretHandle.handle, action, "use it")).rejects.toThrow();
    await store.allowCommand(secretHandle.handle, process.execPath);
    const request = await store.createRequest(secretHandle.handle, action, "use it");
    expect(request.state).toBe("pending");
    await expect(store.createRequest(idHandle.handle, buildEnvCommandAction({ command: process.execPath, injectEnv: "OAUTH_CLIENT_ID" }), "use it")).rejects.toThrow();

    const enrolledEvents = (await store.auditLog()).filter((event) => event.type === "browser_enrollment.enrolled");
    expect(enrolledEvents.map((event) => event.handle)).toEqual([idHandle.handle, secretHandle.handle]);
    expect(enrolledEvents.every((event) => event.requestId === intent.id && event.message.includes(origin))).toBe(true);

    await expectNowhere([clientId, clientSecret]);
  });

  it("refuses a replayed nonce and a second capture of the same intent", async () => {
    await allowRule();
    const values = { client_id: syntheticValue("id"), client_secret: syntheticValue("secret") };
    await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    const armed = (await lookup()).intents[0];
    expect((await capture(armed, values)).ok).toBe(true);

    const replay = await capture(armed, { client_id: syntheticValue("id2"), client_secret: syntheticValue("secret2") });
    expect(replay).toMatchObject({ ok: false, error: "invalid_nonce" });
    expect(replay.handles).toBeUndefined();
    expect((await lookup()).intents).toEqual([]);
    expect((await store.listHandles())).toHaveLength(2);
    await expectNowhere(Object.values(values));
  });

  it("fails closed on mismatched origin, tab, document or frame and still allows a controlled retry", async () => {
    await allowRule();
    const intent = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    const values = { client_id: syntheticValue("id"), client_secret: syntheticValue("secret") };

    const a = (await lookup()).intents[0];
    expect(await capture(a, values, { origin: "http://127.0.0.1:47999" })).toMatchObject({ ok: false, error: "origin_mismatch" });
    const b = (await lookup()).intents[0];
    expect(await capture(b, values, { tabId: 8 })).toMatchObject({ ok: false, error: "binding_mismatch" });
    const c = (await lookup()).intents[0];
    expect(await capture(c, values, { documentId: "doc-2" })).toMatchObject({ ok: false, error: "binding_mismatch" });
    expect(await lookup({ frameId: 3 })).toMatchObject({ ok: true, intents: [], unsupported: "subframe" });
    const d = (await lookup()).intents[0];
    expect(await capture(d, values, { frameId: 3 })).toMatchObject({ ok: false, error: "binding_mismatch" });

    // A lookup from another origin never sees this intent.
    expect((await lookup({ origin: "http://127.0.0.1:47999" })).intents).toEqual([]);

    expect(await store.listHandles()).toHaveLength(0);
    expect((await store.getBrowserEnrollment(intent.id)).state).toBe("approved");

    const retry = (await lookup()).intents[0];
    expect((await capture(retry, values)).ok).toBe(true);
    const rejected = (await store.auditLog()).filter((event) => event.type === "browser_enrollment.rejected").map((event) => event.message);
    expect(rejected.some((message) => message.includes("origin_mismatch"))).toBe(true);
    expect(rejected.some((message) => message.includes("binding_mismatch"))).toBe(true);
    await expectNowhere(Object.values(values));
  });

  it("returns explicit failures for missing or extra fields, duplicate values and existing credentials", async () => {
    await allowRule();
    const existing = syntheticValue("existing");
    const before = await store.addSecret({ name: "kept as is", type: "api-token", value: existing });

    await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    let armed = (await lookup()).intents[0];
    expect(await capture(armed, { client_id: syntheticValue("id") })).toMatchObject({ ok: false, error: "missing_field" });
    armed = (await lookup()).intents[0];
    expect(await capture(armed, { client_id: syntheticValue("id"), client_secret: syntheticValue("s"), extra: "x" })).toMatchObject({ ok: false, error: "unexpected_field" });
    armed = (await lookup()).intents[0];
    const same = syntheticValue("same");
    expect(await capture(armed, { client_id: same, client_secret: same })).toMatchObject({ ok: false, error: "duplicate_value" });
    expect((await lookup()).intents).toEqual([]);

    const again = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    armed = (await lookup()).intents[0];
    const freshId = syntheticValue("id");
    const reply = await capture(armed, { client_id: freshId, client_secret: existing });
    expect(reply).toMatchObject({ ok: false, error: "duplicate_credential" });
    expect(reply.handles).toBeUndefined();
    const after = await store.getHandle(before.handle);
    expect(after?.name).toBe("kept as is");
    expect(await store.listHandles()).toHaveLength(1);
    expect((await store.getBrowserEnrollment(again.id)).state).toBe("failed");
    await expectNowhere([existing, same, freshId]);
  });

  it("reports a failed store write without enrolling anything and lets the same intent retry", async () => {
    await allowRule();
    const intent = await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    const values = { client_id: syntheticValue("id"), client_secret: syntheticValue("secret") };
    const armed = (await lookup()).intents[0];

    const passphrase = process.env.SGW_MASTER_PASSPHRASE;
    delete process.env.SGW_MASTER_PASSPHRASE;
    let reply;
    try {
      reply = await capture(armed, values);
    } finally {
      process.env.SGW_MASTER_PASSPHRASE = passphrase;
    }
    expect(reply.ok).toBe(false);
    expect(reply.handles).toBeUndefined();
    expect(await store.listHandles()).toHaveLength(0);
    expect((await store.getBrowserEnrollment(intent.id)).state).toBe("approved");

    const retry = (await lookup()).intents[0];
    expect((await capture(retry, values)).ok).toBe(true);
    await expectNowhere(Object.values(values));
  });
});

describeUnix("browser enrollment channel authentication", () => {
  it("refuses a caller that is not the pinned extension", async () => {
    await allowRule();
    await store.createBrowserEnrollment({ origin, fields: oauthFields(), intendedUse: "x" });
    const { reply } = await runHost({ type: "lookup", origin, tabId: 7, frameId: 0, documentId: "doc-1" }, "chrome-extension://abcdefghijklmnopabcdefghijklmnop/");
    expect(reply).toMatchObject({ ok: false, error: "unauthenticated" });
    const noOrigin = await runHost({ type: "lookup", origin, tabId: 7, frameId: 0 }, "--not-chrome");
    expect(noOrigin.reply).toMatchObject({ ok: false, error: "unauthenticated" });
  });

  it("refuses a local client without the host key, or with the wrong one", async () => {
    const rejectionWrites = vi.spyOn(store, "recordBrowserEnrollmentRejection");
    waitRejectionWrites = async () => {
      await Promise.allSettled(rejectionWrites.mock.results.map((result) => result.value));
    };
    const speak = (mac: string) => new Promise<Record<string, unknown>[]>((resolve) => {
      const frames: Record<string, unknown>[] = [];
      const socket = net.connect(brokerSocketPath(tmpHome));
      let buffered = "";
      socket.setEncoding("utf8");
      socket.on("data", (chunk: string) => {
        buffered += chunk;
        const lines = buffered.split("\n");
        buffered = lines.pop() || "";
        for (const line of lines) {
          const frame = JSON.parse(line) as Record<string, unknown>;
          frames.push(frame);
          if (frame.type === "hello") {
            socket.write(`${JSON.stringify({ type: "auth", clientNonce: randomBytes(32).toString("base64url"), mac })}\n`);
            socket.write(`${JSON.stringify({ type: "request", body: { type: "lookup", origin, tabId: 7, frameId: 0 } })}\n`);
          }
        }
      });
      socket.on("close", () => resolve(frames));
      socket.on("error", () => resolve(frames));
    });
    try {
      const garbage = await speak("not-a-valid-proof");
      expect(garbage.map((frame) => frame.type)).toEqual(["hello", "error"]);
      // A proof made with some other key is just as useless.
      const wrongKey = await speak(createHmac("sha256", randomBytes(32)).update("guess").digest("base64url"));
      expect(wrongKey.map((frame) => frame.type)).toEqual(["hello", "error"]);
      expect(rejectionWrites).toHaveBeenCalledTimes(2);
      await Promise.all(rejectionWrites.mock.results.map((result) => result.value));
      await vi.waitFor(async () => {
        const rejections = (await store.auditLog()).filter((event) => event.type === "browser_enrollment.rejected" && event.message.includes("unauthenticated"));
        expect(rejections.length).toBe(2);
      });
    } finally {
      await Promise.allSettled(rejectionWrites.mock.results.map((result) => result.value));
    }
  });

  it("reports a missing broker as broker_unavailable, never as success", async () => {
    await broker?.close();
    broker = undefined;
    const { reply } = await runHost({ type: "capture", intentId: "benr_x", nonce: "n", origin, tabId: 7, frameId: 0, values: { client_id: "a", client_secret: "b" } });
    expect(reply).toMatchObject({ ok: false, error: "broker_unavailable" });
    expect(reply.handles).toBeUndefined();
  });

  it("does not hand values to an impostor broker that cannot prove the host key", async () => {
    await broker?.close();
    broker = undefined;
    const received: string[] = [];
    const impostor = net.createServer((socket) => {
      socket.setEncoding("utf8");
      socket.on("data", (chunk: string) => {
        received.push(chunk);
        if (chunk.includes("\"auth\"")) socket.write(`${JSON.stringify({ type: "auth_ok", mac: "forged" })}\n`);
      });
      socket.write(`${JSON.stringify({ type: "hello", v: 1, serverNonce: randomBytes(32).toString("base64url") })}\n`);
    });
    await new Promise<void>((resolve) => impostor.listen(brokerSocketPath(tmpHome), resolve));
    try {
      const secret = syntheticValue("secret");
      const { reply } = await runHost({ type: "capture", intentId: "benr_x", nonce: "n", origin, tabId: 7, frameId: 0, values: { client_id: syntheticValue("id"), client_secret: secret } });
      expect(reply).toMatchObject({ ok: false, error: "unauthenticated" });
      expect(received.join("").includes(secret)).toBe(false);
      expect(received.join("").includes("\"request\"")).toBe(false);
    } finally {
      await new Promise<void>((resolve) => impostor.close(() => resolve()));
    }
  });

  it("keeps the broker socket, host key and host files private to the user", async () => {
    expect((await stat(brokerSocketPath(tmpHome))).mode & 0o077).toBe(0);
    expect((await stat(hostKeyPath(tmpHome))).mode & 0o077).toBe(0);
    expect((await stat(path.dirname(hostKeyPath(tmpHome)))).mode & 0o077).toBe(0);
  });
});

describeUnix("browser enrollment native host install", () => {
  it("pins allowed_origins to the staged extension ID and removes only its own manifest", async () => {
    const manifestPath = path.join(manifestDir, `${NATIVE_HOST_NAME}.json`);
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    expect(manifest.allowed_origins).toEqual([extensionOrigin]);
    expect(manifest.type).toBe("stdio");
    const wrapper = await readFile(manifest.path, "utf8");
    expect(wrapper).toContain(`SGW_HOME='${tmpHome}'`);

    const staged = JSON.parse(await readFile(path.join(tmpHome, "browser-enrollment", "extension", "manifest.json"), "utf8"));
    expect(typeof staged.key).toBe("string");
    const again = await installNativeHost({ home: tmpHome, manifestDirs: [manifestDir], hostScript: hostEntry });
    expect(`chrome-extension://${again.extensionIds[0]}/`).toBe(extensionOrigin);

    const foreign = path.join(tmpHome, "foreign-manifests");
    await installNativeHost({ home: tmpHome, manifestDirs: [foreign], hostScript: hostEntry });
    await writeFile(path.join(foreign, `${NATIVE_HOST_NAME}.json`), JSON.stringify({ name: NATIVE_HOST_NAME, path: "/somewhere/else" }));
    const removed = await uninstallNativeHost({ home: tmpHome, manifestDirs: [manifestDir, foreign] });
    expect(removed.removed).toEqual([manifestPath]);
  });
});

describeUnix("browser enrollment MCP tools", () => {
  async function connect(env: Record<string, string>) {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [tsxCli, "src/mcp-server.ts"],
      cwd: repoRoot,
      env: { PATH: process.env.PATH || "", SGW_HOME: tmpHome, SGW_RECOVERY_HOME: `${tmpHome}-recovery`, SGW_MASTER_PASSPHRASE: "browser enrollment test passphrase", SGW_DISABLE_KEYCHAIN: "1", SGW_AGENT_NAME: "Claude", ...env },
      stderr: "pipe"
    });
    const client = new Client({ name: "claude-code", version: "0.0.1" });
    await client.connect(transport);
    return client;
  }

  it("are hidden when the feature is off", async () => {
    const client = await connect({});
    try {
      const names = (await client.listTools()).tools.map((tool) => tool.name);
      expect(names.some((name) => name.startsWith("sgw_browser_enrollment"))).toBe(false);
    } finally {
      await client.close();
    }
  });

  it("request and status return the intent and later only handles", async () => {
    await allowRule();
    const client = await connect({ SGW_EXPERIMENTAL_BROWSER_ENROLLMENT: "1" });
    try {
      const created = await client.callTool({
        name: "sgw_browser_enrollment_request",
        arguments: { origin, fields: oauthFields(), intendedUse: "creator Google login" }
      });
      const body = JSON.parse((created.content as Array<{ text: string }>)[0].text);
      expect(body).toMatchObject({ state: "approved", approvalRequired: false, origin });

      const values = { client_id: syntheticValue("id"), client_secret: syntheticValue("secret") };
      const armed = (await lookup()).intents[0];
      expect((await capture(armed, values)).ok).toBe(true);

      const status = await client.callTool({ name: "sgw_browser_enrollment_status", arguments: { intentId: body.intentId } });
      const text = (status.content as Array<{ text: string }>)[0].text;
      seen.push(text);
      const parsed = JSON.parse(text);
      expect(parsed.state).toBe("enrolled");
      expect(Object.keys(parsed.handles)).toEqual(["client_id", "client_secret"]);

      const missing = await client.callTool({ name: "sgw_browser_enrollment_status", arguments: { intentId: "benr_missing" } });
      expect(JSON.parse((missing.content as Array<{ text: string }>)[0].text)).toMatchObject({ ok: false, error: "intent_not_found" });
      await expectNowhere(Object.values(values));
    } finally {
      await client.close();
    }
  }, 30_000);
});

describeUnix("browser enrollment errors", () => {
  it("carry a stable code", () => {
    const error = new BrowserEnrollmentError("intent_expired", "gone");
    expect(error.code).toBe("intent_expired");
    expect(error).toBeInstanceOf(Error);
  });
});
