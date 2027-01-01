import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prepareGuardedRun, resolveGuardLauncher } from "../src/guard.js";
import { SecretStore } from "../src/store.js";

let tmpHome = "";
const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");

function fakeGithubToken(): string {
  return ["gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"].join("");
}

function fakeOpenAiToken(suffix: string): string {
  return ["sk", "-proj-", "abcdefghijklmnopqrstuvwxyz1234567890", suffix].join("");
}

beforeEach(async () => {
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-guard-test-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "guard test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
});

afterEach(async () => {
  delete process.env.SGW_HOME;
  delete process.env.SGW_RECOVERY_HOME;
  delete process.env.SGW_MASTER_PASSPHRASE;
  delete process.env.SGW_DISABLE_KEYCHAIN;
  if (tmpHome) {
    await rm(tmpHome, { recursive: true, force: true });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
  }
});

describe("guard mode", () => {
  it("preserves overlap as before and masks an isolated repeat in the launched child", async () => {
    const store = new SecretStore(tmpHome);
    await store.init();
    const a = "abcdefghijklmnopqrstuvwx", b = "qrstuvwxyz0123456789ABCD";
    const union = a + b.slice(8);
    for (const persist of [false, true]) {
      const prepared = await prepareGuardedRun(store, {
        agent: "codex", command: process.execPath,
        env: { MEMO: `${union}\n${a}\nTOKEN=${a}\nTOKEN=${b}`, PATH: "/usr/bin:/bin" }, persist
      });
      const child = execFileSync(process.execPath, ["-e", "process.stdout.write(process.env.MEMO)"], { env: prepared.env, encoding: "utf8" });
      const lines = child.split("\n");
      expect(lines[0]).toBe(union);
      expect(lines[1]).toMatch(/^<<SGW_SECRET:/);
      expect(lines[2]).toBe(`TOKEN=${lines[1]}`);
      expect(lines[3]).toMatch(/^TOKEN=<<SGW_SECRET:/);
    }
  });
  it("marks duplicate detected settings while preserving the latest binding and child handles", async () => {
    const store = new SecretStore(tmpHome);
    const raw = fakeOpenAiToken("_duplicate");
    const prepared = await prepareGuardedRun(store, {
      agent: "codex", command: process.execPath, persist: true,
      env: { FIRST_TOKEN: raw, SECOND_TOKEN: raw, PATH: "/usr/bin:/bin" }
    });
    const handles = await store.listHandles();
    expect(handles).toHaveLength(1);
    expect(handles[0].duplicateSettings).toEqual(["FIRST_TOKEN", "SECOND_TOKEN"]);
    expect(handles[0].policy.injectEnv).toBe("SECOND_TOKEN");
    const child = execFileSync(process.execPath, ["-e", "process.stdout.write(JSON.stringify([process.env.FIRST_TOKEN, process.env.SECOND_TOKEN]))"], {
      env: prepared.env, encoding: "utf8"
    });
    expect(child).not.toContain(raw);
    const values = JSON.parse(child);
    expect(values).toEqual([`<<SGW_SECRET:${handles[0].handle}>>`, `<<SGW_SECRET:${handles[0].handle}>>`]);
  });

  it("replaces credential-looking environment values with SGW handles before launch", async () => {
    const store = new SecretStore(tmpHome);
    await store.init();
    const raw = fakeOpenAiToken("_guard");

    const prepared = await prepareGuardedRun(store, {
      agent: "codex",
      command: process.execPath,
      args: ["-e", "console.log(process.env.OPENAI_API_KEY)"],
      env: {
        OPENAI_API_KEY: raw,
        PATH: "/usr/bin:/bin"
      },
      persist: true
    });

    expect(prepared.env.OPENAI_API_KEY).toMatch(/^<<SGW_SECRET:s-gw:api-token:/);
    expect(prepared.env.OPENAI_API_KEY).not.toContain(raw);
    expect(prepared.plan.scrubbedEnv).toHaveLength(1);
    expect(prepared.plan.scrubbedEnv[0].name).toBe("OPENAI_API_KEY");
    expect(prepared.env.PATH).toBe("/usr/bin:/bin");

    const handles = await store.listHandles();
    expect(handles).toHaveLength(1);
    expect(handles[0].source).toBe("guard-env:codex:OPENAI_API_KEY");
    expect(handles[0].policy.injectEnv).toBe("OPENAI_API_KEY");
  });

  it("dry-run uses preview handles and does not persist the environment secret", async () => {
    const store = new SecretStore(tmpHome);
    await store.init();
    const raw = fakeGithubToken();

    const prepared = await prepareGuardedRun(store, {
      agent: "claude-code",
      command: process.execPath,
      env: {
        GITHUB_TOKEN: raw,
        PATH: "/usr/bin:/bin"
      },
      persist: false
    });

    expect(JSON.stringify(prepared.plan)).not.toContain(raw);
    expect(prepared.env.GITHUB_TOKEN).toMatch(/^<<SGW_SECRET:s-gw:preview:api-token:/);
    expect(await store.listHandles()).toHaveLength(0);
  });

  it("drops the s-gw master passphrase before launching a guarded agent", async () => {
    const store = new SecretStore(tmpHome);
    await store.init();

    const prepared = await prepareGuardedRun(store, {
      agent: "codex",
      command: process.execPath,
      env: {
        SGW_MASTER_PASSPHRASE: "guard-master-should-not-leak",
        SGW_GUARD_INSTRUCTIONS: "stale instructions",
        PATH: "/usr/bin:/bin"
      },
      persist: false
    });

    expect(prepared.env.SGW_MASTER_PASSPHRASE).toBeUndefined();
    expect(prepared.env.SGW_GUARD_INSTRUCTIONS).not.toContain("stale instructions");
    expect(prepared.env.SGW_GUARD_INSTRUCTIONS).toContain("s-gw guard mode is active");
    expect(JSON.stringify(prepared)).not.toContain("guard-master-should-not-leak");
  });

  it("CLI dry-run keeps raw secrets out of stdout", () => {
    const raw = fakeOpenAiToken("_cli");
    const out = execFileSync(
      process.execPath,
      [
        tsxCli,
        "src/cli.ts",
        "guard",
        "run",
        "codex",
        "--dry-run",
        "--command",
        process.execPath,
        "--",
        "-v"
      ],
      {
        cwd: repoRoot,
        env: {
          ...process.env,
          SGW_HOME: tmpHome,
          SGW_RECOVERY_HOME: `${tmpHome}-recovery`,
          SGW_MASTER_PASSPHRASE: "guard cli passphrase",
          SGW_DISABLE_KEYCHAIN: "1",
          OPENAI_API_KEY: raw
        },
        encoding: "utf8"
      }
    );

    expect(out).not.toContain(raw);
    const plan = JSON.parse(out);
    expect(plan.agent.id).toBe("codex");
    expect(plan.scrubbedEnv.some((item: { name: string }) => item.name === "OPENAI_API_KEY")).toBe(true);
    expect(plan.args).toEqual(["-v"]);
    expect(plan.dryRun).toBe(true);
  });

  it("launches canonical npm cmd shims without a command shell", async () => {
    const binDir = path.join(tmpHome, "npm bin");
    const target = path.join(binDir, "node_modules", "guard-fixture", "run.js");
    const shim = path.join(binDir, "guard-fixture.cmd");
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n", "utf8");
    await writeFile(shim, npmNodeCmdShim("node_modules\\guard-fixture\\run.js"), "utf8");

    const hostileArgs = [
      "plain",
      "& echo injected",
      "| whoami",
      "%PATH%",
      "!PROMPT!",
      "^&",
      "$(touch should-not-run)",
      "quote\"and\\slash"
    ];
    const launcher = resolveGuardLauncher("guard-fixture", hostileArgs, {
      platform: "win32",
      cwd: tmpHome,
      env: { Path: binDir, PATHEXT: ".EXE;.CMD" }
    });

    expect(launcher.command).toBe(process.execPath);
    expect(launcher.args[0]).toBe(await realpath(target));
    expect(JSON.parse(execFileSync(launcher.command, launcher.args, { encoding: "utf8" }))).toEqual(hostileArgs);
  });

  it("accepts canonical project-local npm cmd shims within node_modules", async () => {
    const modules = path.join(tmpHome, "node_modules");
    const binDir = path.join(modules, ".bin");
    const target = path.join(modules, "guard-fixture", "run.cjs");
    const shim = path.join(binDir, "guard-fixture.cmd");
    await mkdir(path.dirname(target), { recursive: true });
    await mkdir(binDir, { recursive: true });
    await writeFile(target, "process.stdout.write('local');\n", "utf8");
    await writeFile(shim, npmNodeCmdShim("..\\guard-fixture\\run.cjs"), "utf8");

    const launcher = resolveGuardLauncher(shim, [], { platform: "win32" });
    expect(execFileSync(launcher.command, launcher.args, { encoding: "utf8" })).toBe("local");
  });

  it("refuses arbitrary Windows script launchers", async () => {
    const cmd = path.join(tmpHome, "unsafe.cmd");
    const bat = path.join(tmpHome, "unsafe.bat");
    const ps1 = path.join(tmpHome, "unsafe.ps1");
    const py = path.join(tmpHome, "unsafe.py");
    await writeFile(cmd, "@echo off\r\necho unsafe %*\r\n", "utf8");
    await writeFile(bat, "@echo off\r\necho unsafe %*\r\n", "utf8");
    await writeFile(ps1, "Write-Output unsafe\r\n", "utf8");
    await writeFile(py, "print('unsafe')\n", "utf8");

    expect(() => resolveGuardLauncher(cmd, ["& whoami"], { platform: "win32" }))
      .toThrow("not a canonical npm Node.js .cmd shim");
    expect(() => resolveGuardLauncher(bat, ["& whoami"], { platform: "win32" }))
      .toThrow("will not launch script");
    expect(() => resolveGuardLauncher(ps1, [], { platform: "win32" }))
      .toThrow("will not launch script");
    expect(() => resolveGuardLauncher(py, [], { platform: "win32" }))
      .toThrow("will not launch non-native executable");
  });

  it("fails closed for unresolved Windows commands and scripts", () => {
    const missing = path.join(tmpHome, "missing-agent.cmd");
    expect(() => resolveGuardLauncher(missing, [], { platform: "win32", env: { PATH: "" } }))
      .toThrow(/will not launch unresolved script/i);
    expect(() => resolveGuardLauncher("missing-agent", [], { platform: "win32", env: { PATH: "" } }))
      .toThrow(/could not resolve executable/i);
    expect(() => resolveGuardLauncher("missing-agent.ps1", [], { platform: "win32", env: { PATH: "" } }))
      .toThrow(/will not launch unresolved script/i);
  });

  it("keeps explicit Windows executables shell-free", async () => {
    const executable = path.join(tmpHome, "agent.exe");
    const args = ["& whoami", "%PATH%", "quoted value"];
    await writeFile(executable, "fixture", "utf8");

    expect(resolveGuardLauncher(executable, args, { platform: "win32" })).toEqual({
      command: executable,
      args
    });
  });
});

function npmNodeCmdShim(relativeTarget: string): string {
  return [
    "@ECHO off",
    "GOTO start",
    ":find_dp0",
    "SET dp0=%~dp0",
    "EXIT /b",
    ":start",
    "SETLOCAL",
    "CALL :find_dp0",
    "",
    'IF EXIST "%dp0%\\node.exe" (',
    '  SET "_prog=%dp0%\\node.exe"',
    ") ELSE (",
    '  SET "_prog=node"',
    "  SET PATHEXT=%PATHEXT:;.JS;=;%",
    ")",
    "",
    `endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\${relativeTarget}" %*`,
    ""
  ].join("\r\n");
}
