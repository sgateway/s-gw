import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import type { RequestListener } from "node:http";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { resolveCommandExecutable, verifyPinnedCommand } from "../src/command-path.js";
import { startConsoleServer } from "../src/console-server.js";
import { getSgwHome } from "../src/paths.js";
import type { SecretStore } from "../src/store.js";

const http = vi.hoisted(() => ({ listener: undefined as RequestListener | undefined }));

vi.mock("node:http", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:http")>(),
  createServer(listener: RequestListener) {
    http.listener = listener;
    return {
      once() {},
      off() {},
      listen(_port: number, _host: string, ready: () => void) { ready(); },
      address() { return { port: 1 }; },
      close(done: () => void) { done(); },
      closeIdleConnections() {},
      closeAllConnections() {}
    };
  }
}));

// Synthetic PATH holding one real executable and nothing else. Built in beforeAll
// because the Windows test setup only creates the temp root at that point.
let scratch = "";
let binDir = "";
let realTool = "";
let env: NodeJS.ProcessEnv = {};
beforeAll(() => {
  scratch = mkdtempSync(path.join(tmpdir(), "sgw-cmd-errors-"));
  binDir = path.join(scratch, "synthetic-private-folder", "bin");
  realTool = path.join(binDir, "sgw-synthetic-tool");
  mkdirSync(binDir, { recursive: true });
  writeFileSync(realTool, "#!/bin/sh\nexit 0\n");
  chmodSync(realTool, 0o755);
  env = { PATH: binDir };
});
afterAll(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

async function postRequest(command: string, resolve: (command: string) => unknown) {
  const createRequest = vi.fn(async (_handle: string, action: { command: string }) => resolve(action.command));
  const store = { init: vi.fn(), storePath: path.join(getSgwHome(), "synthetic-store.json"), createRequest };
  const token = "synthetic-console-fixture-token";
  const consoleServer = await startConsoleServer({
    token,
    store: store as unknown as SecretStore,
    updateChecker: { check: vi.fn(), current: vi.fn() }
  });
  try {
    const body = JSON.stringify({ handle: "s-gw:credential:synthetic", command, injectEnv: "SYNTH_TOKEN" });
    const req = Object.assign(Readable.from([body]), {
      url: "/api/requests", method: "POST", headers: { host: "127.0.0.1:1", "x-sgw-console-token": token }
    });
    const writeHead = vi.fn();
    const response = await new Promise<string>((end) => {
      http.listener!(req as Parameters<RequestListener>[0], { writeHead, end } as unknown as Parameters<RequestListener>[1]);
    });
    return { status: writeHead.mock.calls[0]?.[0] as number, error: (JSON.parse(response) as { error: string }).error };
  } finally {
    await consoleServer.close();
  }
}

describe("console command resolver errors", () => {
  // Expected text and status match what main returned for these inputs.
  it.each([
    { label: "relative path", command: "./bin/sgw-synthetic-tool", error: "Relative command paths are not allowed: ./bin/sgw-synthetic-tool", status: 400 },
    { label: "command not on PATH", command: "sgw-synthetic-absent", error: "Command executable could not be resolved on PATH: sgw-synthetic-absent", status: 500 },
    { label: "blank command", command: "   ", error: "Command must be a non-empty executable name without null bytes.", status: 400 }
  ])("keeps the main guidance and status for a $label", async ({ command, error, status }) => {
    const result = await postRequest(command, (value) => resolveCommandExecutable(value, { env, platform: "linux" }));
    expect(result).toEqual({ status, error });
  });

  // The command is what the client itself submitted, so main's full text comes back.
  // These two resolve real POSIX paths, so a Windows temp dir cannot stand in.
  it.skipIf(process.platform === "win32")("returns main's text for a missing absolute path the client submitted", async () => {
    const missing = path.join(binDir, "sgw-synthetic-gone");
    const result = await postRequest(missing, (value) => resolveCommandExecutable(value, { env, platform: "linux" }));
    expect(result).toEqual({ status: 500, error: `Command executable is unavailable or not executable: ${missing}` });
  });

  it.skipIf(process.platform === "win32")("returns main's text for a pinned-command mismatch without the resolved targets", async () => {
    const other = path.join(scratch, "synthetic-private-folder", "other-tool");
    writeFileSync(other, "#!/bin/sh\nexit 0\n");
    chmodSync(other, 0o755);
    const result = await postRequest(realTool, (value) => verifyPinnedCommand(value, realpathSync(other), { env, platform: "linux" }));
    expect(result).toEqual({
      status: 409,
      error: `Command '${realTool}' resolves to a different executable than the approved request. Create a new request.`
    });
    expect(result.error.includes("other-tool")).toBe(false);
  });

  // Windows versions of the two cases above, using the win32 resolver on real temp
  // files. They run natively on Windows CI and through the win32 rules elsewhere.
  it("returns main's text for a missing absolute path under the win32 resolver", async () => {
    const missing = path.join(binDir, "sgw-synthetic-gone");
    const result = await postRequest(missing, (value) => resolveCommandExecutable(value, { env, platform: "win32" }));
    expect(result).toEqual({ status: 500, error: `Command executable is unavailable or not executable: ${missing}` });
  });

  it("returns main's text for a pinned-command mismatch under the win32 resolver", async () => {
    const winDir = path.join(scratch, "synthetic-private-folder", "win");
    const tool = path.join(winDir, "sgw-synthetic-tool.exe");
    const other = path.join(winDir, "other-tool.exe");
    mkdirSync(winDir, { recursive: true });
    writeFileSync(tool, "synthetic");
    writeFileSync(other, "synthetic");
    const result = await postRequest(tool, (value) => verifyPinnedCommand(value, realpathSync.native(other), { env, platform: "win32" }));
    expect(result).toEqual({
      status: 409,
      error: `Command '${tool}' resolves to a different executable than the approved request. Create a new request.`
    });
    expect(result.error.includes("other-tool")).toBe(false);
  });

  it("keeps the Windows launcher guidance", async () => {
    const result = await postRequest("tool.cmd", (value) => resolveCommandExecutable(value, { env: { PATH: "C:\\bin" }, platform: "win32" }));
    expect(result.error).toBe("Windows script launchers are not accepted for credential execution: tool.cmd");
  });

  it("keeps main's pinned Windows launcher text, path included", async () => {
    const pinned = "C:\\Users\\synthetic\\tools-a\\tool.cmd";
    const result = await postRequest("tool", (value) => verifyPinnedCommand(value, pinned, { env: { PATH: "C:\\bin" }, platform: "win32" }));
    expect(result).toEqual({ status: 500, error: `Windows script launchers are not accepted for credential execution: ${pinned}` });
  });

  it("still hides other plain errors that carry local paths", async () => {
    const result = await postRequest("sgw-synthetic-tool", () => {
      throw new Error(`EACCES opening ${path.join(binDir, "secret.lock")}`);
    });
    expect(result.status).toBe(500);
    expect(result.error.includes(binDir)).toBe(false);
    expect(result.error.includes("secret.lock")).toBe(false);
  });
});
