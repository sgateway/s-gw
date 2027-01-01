import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";

const root = process.cwd();
const native = process.platform === "darwin" && spawnSync("swiftc", ["--version"], { stdio: "ignore" }).status === 0 ? describe : describe.skip;
let dir = "";
let binary = "";
let server: RunningConsoleServer;
let oldEnv: NodeJS.ProcessEnv;

native("native audit download", () => {
  beforeAll(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), "sgw-audit-download-"));
    binary = path.join(dir, "test");
    oldEnv = { ...process.env };
    process.env.SGW_HOME = path.join(dir, "store");
    process.env.SGW_RECOVERY_HOME = path.join(dir, "recovery");
    process.env.SGW_DISABLE_KEYCHAIN = "1";
    process.env.SGW_MASTER_PASSPHRASE = "synthetic test passphrase";
    server = await startConsoleServer({ port: 0, agentHomeDir: dir, agentPathEnv: dir });
    const compile = spawnSync("swiftc", ["-parse-as-library", path.join(root, "native/macos-app/Sources/SgwMac/Views/ConsoleWebAppView.swift"), path.join(root, "native/macos-app/Tests/AuditDownloadTests.swift"), "-o", binary], { encoding: "utf8" });
    if (compile.status !== 0) throw new Error(compile.stderr || compile.stdout);
  }, 180_000);
  afterAll(async () => {
    await server?.close();
    process.env = oldEnv;
    if (dir) await rm(dir, { recursive: true, force: true });
  });
  it("opens a save dialog for an audit export", async () => {
    const result = await new Promise<{ code: number | null; output: string }>((resolve) => {
      const child = spawn(binary, [server.url]);
      let output = "";
      child.stdout.on("data", chunk => { output += chunk; });
      child.stderr.on("data", chunk => { output += chunk; });
      child.on("close", code => resolve({ code, output }));
    });
    expect(result.output).toContain("AUDIT_DOWNLOAD_TESTS_OK");
    expect(result.code).toBe(0);
  }, 30_000);
});
