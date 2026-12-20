import { execFileSync, spawn } from "node:child_process";
import { chmod, mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const onWindows = process.platform === "win32";
const onMac = process.platform === "darwin";
const waitMs = 20_000;

const tmpDirs: string[] = [];
afterEach(async () => {
  for (const dir of tmpDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

async function makeTmp(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-stdin-"));
  tmpDirs.push(dir);
  return dir;
}

function cliEnv(dir: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    SGW_HOME: path.join(dir, "home"),
    SGW_RECOVERY_HOME: path.join(dir, "home-recovery"),
    SGW_TEST_HOME_ROOT: os.tmpdir(),
    SGW_TEST_MODE: "1",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_MASTER_PASSPHRASE: "synthetic-stdin-test-passphrase-123456"
  };
}

// Fake credential-store helper, so the literal add-keychain route never touches a real keychain.
async function writeFakeKeychainHelper(dir: string, dbPath: string): Promise<string> {
  const helper = path.join(dir, "fake-keychain-helper");
  await writeFile(helper, `#!/usr/bin/env node
const fs = require("fs");
const db = ${JSON.stringify(dbPath)};
const arg = (n) => { const i = process.argv.indexOf(n); return i < 0 ? "" : process.argv[i + 1] || ""; };
const key = arg("--service") + "\\u0000" + arg("--account");
const read = () => { try { return JSON.parse(fs.readFileSync(db, "utf8")); } catch { return {}; } };
const cmd = process.argv[2];
if (!arg("--service") || !arg("--account")) { process.exit(64); }
if (cmd === "get") {
  const all = read();
  if (!(key in all)) process.exit(44);
  process.stdout.write(all[key] + "\\n");
} else if (cmd === "set") {
  const all = read();
  all[key] = fs.readFileSync(0, "utf8");
  fs.writeFileSync(db, JSON.stringify(all));
} else if (cmd === "delete") {
  const all = read();
  delete all[key];
  fs.writeFileSync(db, JSON.stringify(all));
} else { process.exit(2); }
`);
  await chmod(helper, 0o755);
  return helper;
}

interface FifoRun {
  code: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
}

// Runs the real CLI entry with stdin redirected from a named FIFO. Chunks are written with a
// pause between them; the whole run is bounded and the child's process group is always killed.
async function runWithFifoStdin(
  cliArgs: string[],
  env: NodeJS.ProcessEnv,
  chunks: string[],
  pauseMs: number
): Promise<FifoRun> {
  const dir = await makeTmp();
  const fifo = path.join(dir, "in.fifo");
  execFileSync("mkfifo", [fifo]);

  // `exec ... < fifo` gives the CLI the FIFO as fd 0, like a user redirect.
  const child = spawn("/bin/sh", ["-c", 'exec "$0" "$@" < "$SGW_FIFO"', process.execPath, tsxCli, "src/cli.ts", ...cliArgs], {
    cwd: repoRoot,
    env: { ...env, SGW_FIFO: fifo },
    stdio: ["ignore", "pipe", "pipe"],
    detached: true
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  const exited = new Promise<number | null>((resolve) => child.on("close", resolve));

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    killGroup(child.pid);
  }, waitMs);

  const writer = await open(fifo, "w");
  try {
    for (let i = 0; i < chunks.length; i++) {
      if (i > 0) {
        await new Promise((resolve) => setTimeout(resolve, pauseMs));
      }
      await writer.write(chunks[i]);
    }
  } finally {
    await writer.close();
  }

  const code = await exited;
  clearTimeout(timer);
  killGroup(child.pid);
  return { code, timedOut, stdout, stderr };
}

function killGroup(pid: number | undefined): void {
  if (!pid) return;
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    // already gone
  }
}

describe("--value-stdin reading", () => {
  it.skipIf(onWindows)("secret add finishes when the writer of a named FIFO closes", async () => {
    const dir = await makeTmp();
    const secretValue = `fifo-${Date.now()}-synthetic-value-123456`;
    const run = await runWithFifoStdin(
      ["secret", "add", "--name", "fifo secret", "--type", "api-token", "--value-stdin"],
      cliEnv(dir),
      [`${secretValue}\n`],
      0
    );
    expect(run.timedOut).toBe(false);
    expect(run.code).toBe(0);
    expect(JSON.parse(run.stdout).handle).toMatch(/^s-gw:api-token:/);
    expect(run.stdout.includes(secretValue) || run.stderr.includes(secretValue)).toBe(false);
  }, 40_000);

  it.skipIf(!onMac)("secret add-keychain stores exactly the FIFO value (chunked, CRLF) via a fake helper", async () => {
    const dir = await makeTmp();
    const dbPath = path.join(dir, "fake-keychain.json");
    const helper = await writeFakeKeychainHelper(dir, dbPath);
    const env = {
      ...cliEnv(dir),
      SGW_KEYCHAIN_HELPER: helper,
      SGW_SECRET_KEYCHAIN_SERVICE: "com.s-gw.test.fifo"
    };
    delete env.SGW_DISABLE_KEYCHAIN;

    const secretValue = `Fifo-${Date.now()}-Synthetic/Value+123456`;
    const run = await runWithFifoStdin(
      ["secret", "add-keychain", "--name", "fifo keychain", "--type", "api-token", "--value-stdin"],
      env,
      [secretValue.slice(0, 10), secretValue.slice(10), "\r\n"],
      700
    );
    expect(run.timedOut).toBe(false);
    expect(run.code).toBe(0);
    const added = JSON.parse(run.stdout);
    expect(added.handle).toMatch(/^s-gw:api-token:/);
    expect(run.stdout.includes(secretValue) || run.stderr.includes(secretValue)).toBe(false);

    const stored = Object.values(JSON.parse(await readFile(dbPath, "utf8")) as Record<string, string>);
    expect(stored).toEqual([secretValue]);
  }, 40_000);

  it.skipIf(onWindows)("a FIFO that closes with no data still reports an empty secret", async () => {
    const dir = await makeTmp();
    const run = await runWithFifoStdin(
      ["secret", "add", "--name", "empty fifo", "--type", "api-token", "--value-stdin"],
      cliEnv(dir),
      [],
      0
    );
    expect(run.timedOut).toBe(false);
    expect(run.code).not.toBe(0);
    expect(run.stderr).toContain("Cannot add an empty secret");
  }, 40_000);

  it("still reads an ordinary piped stdin and strips one trailing CRLF", async () => {
    const dir = await makeTmp();
    const dbPath = path.join(dir, "fake-keychain.json");
    const secretValue = `Pipe-${Date.now()}-Synthetic/Value+123456`;
    const env = cliEnv(dir);
    // add-keychain with the fake helper lets macOS check the exact stored bytes.
    let command = "add";
    if (onMac) {
      env.SGW_KEYCHAIN_HELPER = await writeFakeKeychainHelper(dir, dbPath);
      env.SGW_SECRET_KEYCHAIN_SERVICE = "com.s-gw.test.pipe";
      delete env.SGW_DISABLE_KEYCHAIN;
      command = "add-keychain";
    }
    const out = execFileSync(process.execPath, [tsxCli, "src/cli.ts", "secret", command, "--name", "pipe secret", "--type", "api-token", "--value-stdin"], {
      cwd: repoRoot,
      env,
      input: `${secretValue}\r\n`,
      encoding: "utf8",
      timeout: waitMs
    });
    expect(JSON.parse(out).handle).toMatch(/^s-gw:api-token:/);
    expect(out.includes(secretValue)).toBe(false);
    if (onMac) {
      const stored = Object.values(JSON.parse(await readFile(dbPath, "utf8")) as Record<string, string>);
      expect(stored).toEqual([secretValue]);
    }
  }, 40_000);
});
