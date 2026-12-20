import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  GENERATE_CHARSETS,
  generateSecretValue,
  parseGenerateCharset,
  parseGenerateLength
} from "../src/secret-generate.js";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");

const cleanupDirs: string[] = [];

describe("secret value generation", () => {
  it("returns the requested length using only the chosen charset", () => {
    for (const name of Object.keys(GENERATE_CHARSETS) as Array<keyof typeof GENERATE_CHARSETS>) {
      const value = generateSecretValue(200, name);
      expect(value).toHaveLength(200);
      for (const ch of value) {
        expect(GENERATE_CHARSETS[name]).toContain(ch);
      }
    }
  });

  it("produces different values on each call", () => {
    expect(generateSecretValue(32, "alnum")).not.toBe(generateSecretValue(32, "alnum"));
  });

  it("uses every character of a small charset over many draws", () => {
    const seen = new Set(generateSecretValue(2000, "digits"));
    expect(seen.size).toBe(10);
  });

  it("defaults to 32 characters of alnum and validates input", () => {
    expect(parseGenerateLength(undefined)).toBe(32);
    expect(parseGenerateCharset(undefined)).toBe("alnum");
    for (const bad of ["7", "513", "abc", "-5", "12.5", "", "1e2"]) {
      expect(() => parseGenerateLength(bad)).toThrow(/--length/);
    }
    expect(() => parseGenerateCharset("emoji")).toThrow(/--charset/);
    expect(() => parseGenerateCharset("toString")).toThrow(/--charset/);
  });
});

describe("s-gw secret generate", () => {
  const dirs: string[] = cleanupDirs;
  afterEach(async () => {
    for (const dir of dirs.splice(0)) {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("stores a generated value, prints metadata only and injects it into an approved command", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-generate-"));
    dirs.push(dir);
    const env = {
      ...process.env,
      SGW_HOME: path.join(dir, "home"),
      SGW_RECOVERY_HOME: path.join(dir, "home-recovery"),
      SGW_TEST_HOME_ROOT: os.tmpdir(),
      SGW_TEST_MODE: "1",
      SGW_DISABLE_KEYCHAIN: "1",
      SGW_MASTER_PASSPHRASE: "synthetic-generate-test-passphrase-123456"
    };
    const cli = (args: string[]) => execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      timeout: 30_000
    });

    const out = cli([
      "secret", "generate",
      "--name", "generated hex",
      "--length", "40",
      "--charset", "hex",
      "--backend", "local",
      "--inject-env", "SGW_GENERATED_VALUE",
      "--allow-command", process.execPath
    ]);
    const meta = JSON.parse(out);
    expect(meta).toMatchObject({ name: "generated hex", type: "password", backend: "local", length: 40, charset: "hex" });
    expect(meta.handle).toMatch(/^s-gw:password:/);
    expect(Object.keys(meta).sort()).toEqual(["backend", "charset", "handle", "length", "name", "policy", "type"]);
    expect(meta.policy.injectEnv).toBe("SGW_GENERATED_VALUE");
    expect(out).not.toMatch(/[0-9a-f]{40}/);

    const request = JSON.parse(cli([
      "request", "env-command", meta.handle,
      "--command", process.execPath,
      "--inject-env", "SGW_GENERATED_VALUE",
      "--arg", "-e",
      "--arg", "const v = process.env.SGW_GENERATED_VALUE || ''; process.stdout.write(/^[0-9a-f]{40}$/.test(v) ? 'shape-ok' : 'shape-bad');",
      "--reason", "Synthetic generated secret use"
    ]));
    cli(["approve", request.id]);
    const executed = JSON.parse(cli(["execute", request.id]));
    expect(executed.exitCode).toBe(0);
    expect(executed.stdout).toBe("shape-ok");
  }, 60_000);

  it("rejects omitted values on explicit flags and bad inputs, storing nothing", async () => {
    const { cli, fails } = await isolatedCli();
    const attempts: string[][] = [
      ["--length"], ["--length="], ["--length", "3"], ["--length", "513"], ["--length", "1e2"],
      ["--charset"], ["--charset="], ["--charset", "nope"],
      ["--type", "bogus"], ["--type"], ["--inject-env"], ["--inject-env", "1bad"],
      ["--allow-command"], ["--allow-command", "--allow-command", process.execPath], ["--allow-command", "--allow-command=", "--inject-env", "X"],
      ["--allow-destination", "--allow-destination", "https://example.test"], ["--backend"], ["--backend", "vault"], ["--max-output-bytes", "0"]
    ];
    for (const extra of attempts) {
      const withBackend = extra[0] === "--backend" ? extra : ["--backend", "local", ...extra];
      expect(fails(["secret", "generate", "--name", "bad", ...withBackend], "s-gw error")).toBe(true);
    }
    expect(JSON.parse(cli(["secret", "list"]))).toEqual([]);
  }, 120_000);

  it("keeps defaults for absent flags and accepts the length boundaries", async () => {
    const { cli, dir } = await isolatedCli();
    const probe = path.join(dir, "probe.txt");
    const shapeOf = (handle: string, name: string) => {
      const request = JSON.parse(cli([
        "request", "env-command", handle, "--command", process.execPath, "--inject-env", "GEN_VALUE",
        "--arg", "-e", "--arg", `require('fs').writeFileSync(${JSON.stringify(probe + name)}, process.env.GEN_VALUE)`,
        "--reason", "synthetic"
      ]));
      cli(["approve", request.id]);
      cli(["execute", request.id]);
      return readFileSync(probe + name, "utf8");
    };
    for (const [name, flags, length] of [["d", [], 32], ["min", ["--length", "8"], 8], ["max", ["--length", "512"], 512]] as const) {
      const meta = JSON.parse(cli([
        "secret", "generate", "--name", name, "--backend", "local", "--inject-env", "GEN_VALUE",
        "--allow-command", process.execPath, ...flags
      ]));
      expect(meta.length).toBe(length);
      expect(meta.charset).toBe("alnum");
      expect(meta.type).toBe("password");
      const value = shapeOf(meta.handle, name);
      expect(value).toHaveLength(length);
      expect(value).toMatch(/^[A-Za-z0-9]+$/);
    }
  }, 120_000);

  it("denies a command that was not allowed and never shows the value in agent-visible output", async () => {
    const { cli, fails, dir } = await isolatedCli();
    const probe = path.join(dir, "probe.txt");
    const generated = cli([
      "secret", "generate", "--name", "scoped", "--backend", "local", "--inject-env", "GEN_VALUE",
      "--allow-command", process.execPath
    ]);
    const meta = JSON.parse(generated);
    expect(fails([
      "request", "env-command", meta.handle, "--command", "/usr/bin/env", "--inject-env", "GEN_VALUE", "--arg", "true"
    ], "not allowed")).toBeTruthy();

    const request = JSON.parse(cli([
      "request", "env-command", meta.handle, "--command", process.execPath, "--inject-env", "GEN_VALUE",
      "--arg", "-e", "--arg", `require('fs').writeFileSync(${JSON.stringify(probe)}, process.env.GEN_VALUE); process.stdout.write(process.env.GEN_VALUE)`,
      "--reason", "synthetic"
    ]));
    const approved = cli(["approve", request.id]);
    const executed = cli(["execute", request.id]);
    const value = readFileSync(probe, "utf8");
    expect(value).toHaveLength(32);
    for (const visible of [generated, JSON.stringify(request), approved, executed, cli(["requests"]), cli(["secret", "list"])]) {
      expect(visible.includes(value)).toBe(false);
    }
    expect(executed).toContain("<<SGW_SECRET:");
  }, 120_000);
});

describe("s-gw secret generate helper failures", () => {
  it.skipIf(process.platform !== "darwin")("never prints the generated value when the helper echoes it and fails", async () => {
    const { dir, env, tsx } = await isolatedCliEnv();
    const db = path.join(dir, "fake-keychain.json");
    const helper = path.join(dir, "fake-helper");
    await writeFile(helper, `#!/usr/bin/env node
const fs = require("fs");
const db = ${JSON.stringify(db)};
const arg = (n) => { const i = process.argv.indexOf(n); return i < 0 ? "" : process.argv[i + 1] || ""; };
const key = arg("--service") + "\\u0000" + arg("--account");
const read = () => { try { return JSON.parse(fs.readFileSync(db, "utf8")); } catch { return {}; } };
const cmd = process.argv[2];
if (cmd === "get") { const all = read(); if (!(key in all)) process.exit(44); process.stdout.write(all[key] + "\\n"); }
else if (cmd === "set") { const v = fs.readFileSync(0, "utf8"); const all = read(); all[key] = v; fs.writeFileSync(db, JSON.stringify(all)); fs.writeFileSync(db + ".last", v); process.stderr.write("partial write of " + v + "\\n"); process.exit(72); }
else if (cmd === "delete") { const all = read(); delete all[key]; fs.writeFileSync(db, JSON.stringify(all)); }
else process.exit(2);
`);
    await chmod(helper, 0o755);
    const childEnv = { ...env, SGW_KEYCHAIN_HELPER: helper, SGW_SECRET_KEYCHAIN_SERVICE: "com.s-gw.test.cli" };
    delete (childEnv as Record<string, string | undefined>).SGW_DISABLE_KEYCHAIN;
    const result = spawnSync(process.execPath, [tsx, "src/cli.ts", "secret", "generate", "--name", "echoing", "--backend", "keychain"], {
      cwd: repoRoot, env: childEnv, encoding: "utf8", timeout: 30_000
    });
    expect(result.status).not.toBe(0);
    const value = readFileSync(`${db}.last`, "utf8");
    expect(value).toHaveLength(32);
    expect(`${result.stdout}${result.stderr}`.includes(value)).toBe(false);
    expect(result.stderr).toContain("[redacted]");
    expect(JSON.parse(readFileSync(db, "utf8"))).toEqual({});
  }, 60_000);
});

async function isolatedCliEnv() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-generate-fail-"));
  cleanupDirs.push(dir);
  const env = {
    ...process.env,
    SGW_HOME: path.join(dir, "home"),
    SGW_RECOVERY_HOME: path.join(dir, "home-recovery"),
    SGW_TEST_HOME_ROOT: os.tmpdir(),
    SGW_TEST_MODE: "1",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_MASTER_PASSPHRASE: "synthetic-generate-test-passphrase-123456"
  };
  return { dir, env, tsx: tsxCli };
}

async function isolatedCli() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-generate-cli-"));
  cleanupDirs.push(dir);
  const env = {
    ...process.env,
    SGW_HOME: path.join(dir, "home"),
    SGW_RECOVERY_HOME: path.join(dir, "home-recovery"),
    SGW_TEST_HOME_ROOT: os.tmpdir(),
    SGW_TEST_MODE: "1",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_MASTER_PASSPHRASE: "synthetic-generate-test-passphrase-123456"
  };
  const cli = (args: string[]) => execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
    cwd: repoRoot, env, encoding: "utf8", timeout: 30_000
  });
  const fails = (args: string[], expected: string) => {
    try {
      cli(args);
      return false;
    } catch (error) {
      return String((error as { stderr?: string }).stderr).includes(expected);
    }
  };
  return { cli, fails, dir };
}
