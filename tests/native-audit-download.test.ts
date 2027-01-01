import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";

const root = process.cwd();
const hasReactBuild = existsSync(path.join(root, "dist/console-ui/index.html"));
const native = hasReactBuild && process.platform === "darwin" && spawnSync("swiftc", ["--version"], { stdio: "ignore" }).status === 0 ? describe : describe.skip;
let dir = "";
let binary = "";
let server: RunningConsoleServer;
let oldEnv: NodeJS.ProcessEnv;

native("native audit download", () => {
  beforeAll(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), "sgw-audit-download-"));
    binary = path.join(dir, "test");
    oldEnv = { ...process.env };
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
  it("saves the console audit export and nothing else", async () => {
    for (const name of ["Synthetic alpha", "Synthetic beta"]) {
      const response = await fetch(`${server.url}api/secrets`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SGW-Console-Token": server.token },
        body: JSON.stringify({ name, type: "api-token", value: `test-value-${name}-1234567890` })
      });
      expect(response.ok).toBe(true);
    }
    const saves = path.join(dir, "saves");
    await mkdir(path.join(saves, "read-only"), { recursive: true });
    await chmod(path.join(saves, "read-only"), 0o555);
    await writeFile(path.join(saves, "existing.csv"), "old");
    const result = await new Promise<{ code: number | null; output: string }>((resolve) => {
      const child = spawn(binary, [server.url, saves]);
      let output = "";
      child.stdout.on("data", chunk => { output += chunk; });
      child.stderr.on("data", chunk => { output += chunk; });
      child.on("close", code => resolve({ code, output }));
    });
    expect(result.output).toContain("AUDIT_DOWNLOAD_TESTS_OK");
    expect(result.code).toBe(0);

    const answer = await fetch(`${server.url}api/audit.csv`, { headers: { "X-SGW-Console-Token": server.token } });
    const served = Buffer.from(await answer.arrayBuffer());
    expect(answer.status).toBe(200);
    expect(await readFile(path.join(saves, "saved.csv"))).toEqual(served);
    expect(await readFile(path.join(saves, "palette.csv"))).toEqual(served);
    expect(served.toString()).toContain("secret.added");
    expect(await readFile(path.join(saves, "existing.csv"))).toEqual(served);
    expect((await readdir(saves)).sort()).toEqual(["existing.csv", "palette.csv", "raced.csv", "read-only", "saved.csv"]);
    expect(await readdir(path.join(saves, "read-only"))).toEqual([]);
  }, 60_000);
});
