import { execFileSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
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
  const dirs: string[] = [];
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

  it("rejects bad lengths and charsets without storing anything", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-generate-bad-"));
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
    const attempt = (args: string[]) => {
      try {
        execFileSync(process.execPath, [tsxCli, "src/cli.ts", "secret", "generate", "--name", "bad", "--backend", "local", ...args], {
          cwd: repoRoot, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000
        });
        return "";
      } catch (error) {
        return String((error as { stderr?: string }).stderr);
      }
    };
    expect(attempt(["--length", "3"])).toContain("--length");
    expect(attempt(["--charset", "nope"])).toContain("--charset");
    const listed = JSON.parse(execFileSync(process.execPath, [tsxCli, "src/cli.ts", "secret", "list"], {
      cwd: repoRoot, env, encoding: "utf8", timeout: 30_000
    }));
    expect(listed).toEqual([]);
  }, 60_000);
});
