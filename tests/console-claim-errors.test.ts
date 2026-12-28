import { chmodSync, mkdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { PublicError } from "../src/public-error.js";
import { SecretStore } from "../src/store.js";

// Lets a test swap in its own pinned-command check, for example the real resolver
// run as win32, so the real claim path can be checked on any OS.
const swap = vi.hoisted(() => ({ pinnedError: undefined as Error | undefined, pinned: undefined as (() => string) | undefined }));
vi.mock("../src/command-path.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/command-path.js")>();
  return {
    ...real,
    verifyPinnedCommand(...args: Parameters<typeof real.verifyPinnedCommand>) {
      if (swap.pinnedError) throw swap.pinnedError;
      if (swap.pinned) return swap.pinned();
      return real.verifyPinnedCommand(...args);
    }
  };
});

let tmpHome = "";
let running: RunningConsoleServer | undefined;
let oldEnv: NodeJS.ProcessEnv;

beforeEach(async () => {
  oldEnv = { ...process.env };
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-claim-errors-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "claim errors passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  delete process.env.SGW_OP_CLI;
  swap.pinnedError = undefined;
  swap.pinned = undefined;
});

afterEach(async () => {
  if (running) {
    await running.close();
    running = undefined;
  }
  process.env = oldEnv;
  swap.pinnedError = undefined;
  swap.pinned = undefined;
  await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
});

function writeTool(file: string) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, "#!/bin/sh\nexit 0\n");
  chmodSync(file, 0o755);
}

async function call(pathName: string, body: unknown = {}) {
  const response = await fetch(new URL(pathName, running!.url), {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-SGW-Console-Token": running!.token },
    body: JSON.stringify(body)
  });
  return { status: response.status, payload: await response.json() as Record<string, unknown> };
}

// Approves a request for `command`, which is a symlink to toolA. The caller then
// changes what the symlink points to before the real claim runs.
async function approvedRequestFor(command: string, allowed: string[]) {
  running = await startConsoleServer({ port: 0 });
  const secret = await call("api/secrets", {
    name: "claim-errors",
    type: "api-token",
    value: "claim-errors-synthetic-value-1234567890",
    injectEnv: "SGW_SYNTH_TOKEN",
    allowedCommands: allowed
  });
  expect(secret.status).toBeLessThan(300);
  const request = await call("api/requests", {
    handle: secret.payload.handle,
    command,
    injectEnv: "SGW_SYNTH_TOKEN",
    reason: "Codex claim error regression"
  });
  expect(request.status).toBeLessThan(300);
  const approved = await call(`api/requests/${request.payload.id}/approve`);
  expect(approved.payload.state).toBe("approved");
  return request.payload.id as string;
}

describe.skipIf(process.platform === "win32")("console execute through the real claim", () => {
  it("returns the submitted command and main's status when the pinned target changed", async () => {
    const hidden = path.join(tmpHome, "synthetic-private-folder");
    const toolA = path.join(hidden, "a", "sgw-synthetic-tool");
    const toolB = path.join(hidden, "b", "sgw-synthetic-tool");
    const link = path.join(tmpHome, "submitted", "sgw-synthetic-tool");
    writeTool(toolA);
    writeTool(toolB);
    mkdirSync(path.dirname(link), { recursive: true });
    symlinkSync(toolA, link);

    const id = await approvedRequestFor(link, [link, realpathSync(toolA), realpathSync(toolB)]);
    rmSync(link);
    symlinkSync(toolB, link);

    const result = await call(`api/requests/${id}/execute`);
    expect(result.status).toBe(409);
    expect(result.payload.error).toBe(
      `Command '${link}' resolves to a different executable than the approved request. Create a new request.`
    );
    // The resolved targets came from the filesystem, not from the request.
    expect(String(result.payload.error)).not.toContain("synthetic-private-folder");

    const after = await call(`api/requests/${id}/execute`);
    expect(after.status).toBe(409);
  });

  // Main showed the pinned launcher path; it is local state the console user owns.
  it("shows main's full pinned Windows launcher path through the claim", async () => {
    const tool = path.join(tmpHome, "submitted", "sgw-synthetic-tool");
    writeTool(tool);
    const id = await approvedRequestFor(tool, [tool, realpathSync(tool)]);

    const { verifyPinnedCommand } = await vi.importActual<typeof import("../src/command-path.js")>("../src/command-path.js");
    const pinnedPath = "C:\\Users\\synthetic\\tools-a\\launcher.cmd";
    swap.pinned = () => verifyPinnedCommand("launcher", pinnedPath, { platform: "win32", env: { PATH: "C:\\bin" } });

    const result = await call(`api/requests/${id}/execute`);
    expect(result.payload.error).toBe(`Windows script launchers are not accepted for credential execution: ${pinnedPath}`);
    expect(result.status).toBe(500);
  });

  it("keeps an explicit PublicError status raised inside the claim", async () => {
    const tool = path.join(tmpHome, "submitted", "sgw-synthetic-tool");
    writeTool(tool);
    const id = await approvedRequestFor(tool, [tool, realpathSync(tool)]);
    // The text alone would map to 500; the old claim rebuilt the error and lost 422.
    swap.pinnedError = new PublicError("Synthetic resolver refusal.", 422);

    const result = await call(`api/requests/${id}/execute`);
    expect(result).toEqual({ status: 422, payload: { error: "Synthetic resolver refusal." } });
  });

  it("still hides plain errors raised inside the claim", async () => {
    const tool = path.join(tmpHome, "submitted", "sgw-synthetic-tool");
    writeTool(tool);
    const id = await approvedRequestFor(tool, [tool, realpathSync(tool)]);
    swap.pinnedError = new Error(`EACCES reading ${path.join(tmpHome, "synthetic-private-folder", "x.lock")}`);

    const result = await call(`api/requests/${id}/execute`);
    expect(result.status).toBe(500);
    expect(String(result.payload.error)).not.toContain("synthetic-private-folder");
    expect(String(result.payload.error)).not.toContain("x.lock");
  });

  it("shows main's full SGW_OP_CLI path when the 1Password CLI is missing", async () => {
    const configured = path.join(tmpHome, "synthetic-config", "bin", "op");
    process.env.SGW_OP_CLI = configured;
    running = await startConsoleServer({ port: 0 });

    const result = await call("api/onepassword/preview", { vault: "Dev", item: "synthetic-item" });
    expect(result).toEqual({ status: 500, payload: { error: `Command executable is unavailable or not executable: ${configured}` } });
  });

  it("shows main's full SGW_OP_CLI path when an approved 1Password request runs", async () => {
    const tool = path.join(tmpHome, "submitted", "sgw-synthetic-tool");
    writeTool(tool);
    const store = new SecretStore();
    const record = await store.addOnePasswordReference({
      name: "claim-errors-op",
      type: "api-token",
      reference: "op://Dev/synthetic-item/credential",
      policy: { injectEnv: "SGW_SYNTH_TOKEN", allowedCommands: [tool, realpathSync(tool)], maxOutputBytes: 4096 }
    });
    const configured = path.join(tmpHome, "synthetic-config", "bin", "op");
    process.env.SGW_OP_CLI = configured;
    running = await startConsoleServer({ port: 0 });

    const request = await call("api/requests", { handle: record.handle, command: tool, injectEnv: "SGW_SYNTH_TOKEN", reason: "Codex op claim" });
    expect(request.status).toBeLessThan(300);
    await call(`api/requests/${request.payload.id}/approve`);

    const result = await call(`api/requests/${request.payload.id}/execute`);
    expect(result.payload.error).toBe(`Command executable is unavailable or not executable: ${configured}`);
    expect(result.status).toBe(500);
  });

  it("still hides 1Password CLI output that is not a resolver error", async () => {
    const fakeOp = path.join(tmpHome, "synthetic-config", "bin", "op");
    mkdirSync(path.dirname(fakeOp), { recursive: true });
    writeFileSync(fakeOp, "#!/bin/sh\necho \"vault data from /Users/synthetic/private/op.sock\" >&2\nexit 3\n");
    chmodSync(fakeOp, 0o755);
    process.env.SGW_OP_CLI = fakeOp;
    running = await startConsoleServer({ port: 0 });

    const result = await call("api/onepassword/preview", { vault: "Dev", item: "synthetic-item" });
    expect(String(result.payload.error)).not.toContain("op.sock");
    expect(String(result.payload.error)).not.toContain("vault data");
  });
});
