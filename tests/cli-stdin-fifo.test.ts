import { execFileSync, spawn } from "node:child_process";
import { createWriteStream } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const fifoIt = process.platform === "win32" ? it.skip : it;

function cliEnv(home: string): NodeJS.ProcessEnv {
  return { ...process.env, SGW_HOME: home, SGW_RECOVERY_HOME: `${home}-recovery`, SGW_TEST_MODE: "1", SGW_DISABLE_KEYCHAIN: "1", SGW_MASTER_PASSPHRASE: "synthetic-fifo-test-passphrase-123456" };
}

function addArgs(name: string): string[] {
  return [tsxCli, "src/cli.ts", "secret", "add", "--name", name, "--type", "api-token", "--value-stdin"];
}

describe("--value-stdin reading", () => {
  fifoIt("finishes when the writer of a named FIFO closes", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-fifo-"));
    try {
      const fifo = path.join(dir, "in.fifo");
      execFileSync("mkfifo", [fifo]);
      const secretValue = `fifo-${Date.now()}-synthetic-value-123456`;

      // The shell opens the FIFO for reading as the child's stdin, like `cmd < fifo`.
      const child = spawn("/bin/sh", ["-c", 'exec "$0" "$@" < "$SGW_FIFO"', process.execPath, ...addArgs("fifo secret")], {
        cwd: repoRoot,
        env: { ...cliEnv(path.join(dir, "home")), SGW_FIFO: fifo },
        stdio: ["ignore", "pipe", "pipe"]
      });
      let out = "";
      let err = "";
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => { err += d; });
      const exited = new Promise<number | null>((resolve) => child.on("close", resolve));
      const hung = new Promise<"hung">((resolve) => setTimeout(() => resolve("hung"), 20_000));

      const writer = createWriteStream(fifo);
      writer.end(`${secretValue}\n`);

      const result = await Promise.race([exited, hung]);
      if (result === "hung") {
        child.kill("SIGKILL");
      }
      expect(result).toBe(0);
      const added = JSON.parse(out);
      expect(added.handle).toMatch(/^s-gw:api-token:/);
      expect(out.includes(secretValue) || err.includes(secretValue)).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 40_000);

  it("still reads an ordinary piped stdin and strips one trailing newline", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-pipe-"));
    try {
      const out = execFileSync(process.execPath, addArgs("pipe secret"), {
        cwd: repoRoot,
        env: cliEnv(path.join(dir, "home")),
        input: "pipe-synthetic-value-123456\r\n",
        encoding: "utf8"
      });
      expect(JSON.parse(out).handle).toMatch(/^s-gw:api-token:/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 40_000);
});
