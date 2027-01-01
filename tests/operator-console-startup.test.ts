import { request as httpRequest } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";

// The real instance key resolves the s-gw home through realpath; these tests never
// touch a store, so a constant stands in.
vi.mock("../src/paths.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/paths.js")>();
  return { ...real, getSgwInstanceKey: () => "startup-test-instance" };
});

const { startConsoleServer } = await import("../src/console-server.js");

type Running = Awaited<ReturnType<typeof startConsoleServer>>;

// Never created. Every path the server might look at points here. It sits inside a
// private mkdtemp folder so nobody else can plant files at a guessable tmp path.
// Made in beforeAll, after tests/setup.ts has created the Windows temp root.
let scratch = "";
let nowhere = "";

beforeAll(() => {
  scratch = mkdtempSync(path.join(os.tmpdir(), "sgw-startup-"));
  nowhere = path.join(scratch, "never-created");
});

afterAll(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

let running: Running | undefined;

afterEach(async () => {
  vi.useRealTimers();
  if (running) await running.close();
  running = undefined;
});

// A stand-in store: init waits until the test lets it finish, and nothing else is used.
function heldStore() {
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let initCalls = 0;
  const store = {
    storePath: path.join(nowhere, "store.json"),
    init: async () => { initCalls += 1; await gate; }
  };
  return { store, release: () => release(), initCalls: () => initCalls };
}

function startOperator(store: unknown, onCode: (code: string) => void) {
  return startOperatorOn(0, store, onCode);
}

function startOperatorOn(port: number, store: unknown, onCode: (code: string) => void) {
  return startConsoleServer({
    port,
    store: store as never,
    uiDir: nowhere,
    agentHomeDir: nowhere,
    agentPathEnv: nowhere,
    updateChecker: { check: async () => undefined, current: () => undefined } as never,
    operatorAuth: { displayCode: onCode, platform: "darwin" }
  });
}

interface Reply { status: number; body: string; cookie: string }

function call(port: number, method: string, p: string, headers: Record<string, string> = {}, body?: string): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, method, path: p, headers, signal: AbortSignal.timeout(5000) }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        const setCookie = res.headers["set-cookie"];
        resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString("utf8"), cookie: setCookie ? String(setCookie[0]).split(";")[0] : "" });
      });
    });
    req.on("error", (err: NodeJS.ErrnoException) => reject(new Error(`request failed: ${err.code || "unknown"}`)));
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function own(port: number) {
  return { Host: `127.0.0.1:${port}`, Origin: `http://127.0.0.1:${port}` };
}

function enroll(port: number, code: string) {
  return call(port, "POST", "/auth/enroll", { ...own(port), "Content-Type": "application/json" }, JSON.stringify({ code }));
}

async function freePort(): Promise<number> {
  const net = await import("node:net");
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const port = (probe.address() as import("node:net").AddressInfo).port;
      probe.close(() => resolve(port));
    });
  });
}

// The listener binds before the store opens; wait until it answers at all.
async function firstReply(port: number): Promise<Reply> {
  for (let i = 0; i < 200; i++) {
    try {
      return await call(port, "GET", "/", own(port));
    } catch {
      await new Promise((r) => setTimeout(r, 10));
    }
  }
  throw new Error("listener did not answer");
}

describe("operator console startup and session semantics", () => {
  it("refuses every request with 421 until the store is ready, then serves sign-in", async () => {
    const held = heldStore();
    let code = "";
    const port = await freePort();
    const starting = startOperatorOn(port, held.store, (value) => { code = value; });
    const page = await firstReply(port);

    expect(held.initCalls()).toBe(1);
    expect(code).toBe("");
    expect(page.status).toBe(421);
    const early = await enroll(port, "A".repeat(32));
    expect(early.status).toBe(421);
    expect(early.body.includes("only answers on its local address")).toBe(true);

    held.release();
    running = await starting;
    expect(code.length).toBe(32);
    const after = await call(port, "GET", "/", own(port));
    expect(after.status).toBe(200);
    expect(after.body.includes('id="login"')).toBe(true);
  });

  it("starts the code's five minutes when the code is shown, not when the process starts", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = new Date("2026-12-31T12:00:00Z").getTime();
    vi.setSystemTime(start);
    const held = heldStore();
    let code = "";
    const starting = startOperator(held.store, (value) => { code = value; });
    // A slow store start: six minutes pass before the code is shown.
    await new Promise((r) => setImmediate(r));
    vi.setSystemTime(start + 6 * 60 * 1000);
    held.release();
    running = await starting;
    const port = Number(new URL(running.url).port);
    vi.setSystemTime(start + 6 * 60 * 1000 + 4 * 60 * 1000);
    const signed = await enroll(port, code);
    expect(signed.status).toBe(200);
  });

  it("expires a shown code after five minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = new Date("2026-12-31T12:00:00Z").getTime();
    vi.setSystemTime(start);
    const held = heldStore();
    held.release();
    let code = "";
    running = await startOperator(held.store, (value) => { code = value; });
    const port = Number(new URL(running.url).port);
    vi.setSystemTime(start + 5 * 60 * 1000 + 1000);
    expect((await enroll(port, code)).status).toBe(401);
  });

  it("keeps a reloaded tab's session valid on the server for anyone holding cookie and proof", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = new Date("2026-12-31T12:00:00Z").getTime();
    vi.setSystemTime(start);
    const held = heldStore();
    held.release();
    let code = "";
    running = await startOperator(held.store, (value) => { code = value; });
    const port = Number(new URL(running.url).port);
    const signed = await enroll(port, code);
    expect(signed.status).toBe(200);
    const proof = (JSON.parse(signed.body) as { proof: string }).proof;
    const pair = { ...own(port), Cookie: signed.cookie, "X-SGW-Console-Token": proof };

    // A reload of the signed-in tab gets the restart page...
    const reload = await call(port, "GET", "/", { ...own(port), Cookie: signed.cookie });
    expect(reload.status).toBe(200);
    expect(reload.body.includes('id="restart"')).toBe(true);
    // ...but the documented limit is that the session itself is not ended.
    expect((await call(port, "GET", "/api/health", pair)).status).toBe(200);
    // It ends when it lapses.
    vi.setSystemTime(start + 15 * 60 * 1000 + 1000);
    expect((await call(port, "GET", "/api/health", pair)).status).toBe(401);
  });

  it("answers 429 after ten wrong codes in a minute, yet still accepts the right code", async () => {
    const held = heldStore();
    held.release();
    let code = "";
    running = await startOperator(held.store, (value) => { code = value; });
    const port = Number(new URL(running.url).port);
    const wrong = code.startsWith("A") ? "B".repeat(32) : "A".repeat(32);
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) statuses.push((await enroll(port, wrong)).status);
    expect(statuses.slice(0, 10).every((s) => s === 401)).toBe(true);
    expect(statuses[10]).toBe(429);
    expect((await enroll(port, code)).status).toBe(200);
  });
});
