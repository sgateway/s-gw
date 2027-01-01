import { execFileSync, spawn, type ExecFileSyncOptionsWithStringEncoding } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import ts from "typescript";
import { KNOWN_COMMANDS, suggestCommands, unknownCommandMessage } from "../src/command-suggest.js";
import { CURRENT_VERSION } from "../src/version.js";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");

function runCliSync(args: string[], options: ExecFileSyncOptionsWithStringEncoding): string {
  return execFileSync(process.execPath, [tsxCli, ...args], options);
}

function isolatedCliEnv(root: string): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    TMPDIR: os.tmpdir(),
    TEMP: os.tmpdir(),
    TMP: os.tmpdir(),
    HOME: root,
    USERPROFILE: root,
    XDG_CONFIG_HOME: path.join(root, "config"),
    SGW_HOME: path.join(root, "state"),
    SGW_RECOVERY_HOME: path.join(root, "recovery"),
    SGW_TEST_HOME_ROOT: root,
    SGW_TEST_MODE: "1",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_DISABLE_UPDATE_CHECK: "1"
  };
}

function fakeAwsAccessKey(): string {
  return ["A", "KIA", "IOSFODNN7EXAMPLE"].join("");
}

describe("command suggestions", () => {
  it("covers the public command branches in the main dispatcher", async () => {
    const source = ts.createSourceFile("cli.ts", await readFile(path.join(repoRoot, "src/cli.ts"), "utf8"), ts.ScriptTarget.Latest, true);
    const main = source.statements.find((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === "main");
    expect(main?.body).toBeDefined();
    for (const statement of main!.body!.statements) {
      if (!ts.isIfStatement(statement)) continue;
      const values: Record<string, string[]> = { first: [], second: [], third: [] };
      const visit = (node: ts.Node) => {
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken && ts.isIdentifier(node.left) && ts.isStringLiteral(node.right)) {
          values[node.left.text]?.push(node.right.text);
        }
        ts.forEachChild(node, visit);
      };
      visit(statement.expression);
      for (const first of values.first.filter((value) => !value.startsWith("__") && !value.startsWith("-"))) {
        if (!values.second.length || values.second.some((value) => value.startsWith("-"))) {
          expect(KNOWN_COMMANDS.some((command) => command === first || command.startsWith(`${first} `)), first).toBe(true);
          continue;
        }
        for (const second of values.second) {
          const variants = values.third.length ? values.third.map((third) => `${first} ${second} ${third}`) : [`${first} ${second}`];
          for (const command of variants) expect(KNOWN_COMMANDS, command).toContain(command);
        }
      }
    }
  });

  it("covers subcommands handled outside the main dispatcher", async () => {
    const source = ts.createSourceFile("cli.ts", await readFile(path.join(repoRoot, "src/cli.ts"), "utf8"), ts.ScriptTarget.Latest, true);
    const handlers: Record<string, string[]> = {
      handleServiceCommand: ["service"],
      handleMenuBarCommand: ["menubar", "helper"],
      handleOnePasswordCommand: ["onepassword"],
      handleSshCommand: ["ssh"],
      handleAwsCommand: ["aws"],
      handleApprovalCommand: ["approval"],
      handleApprovalPolicyCommand: ["approval policy", "approval policies"],
      handleAppCommand: ["app"],
      handleGuardCommand: ["guard"]
    };
    for (const [name, prefixes] of Object.entries(handlers)) {
      const fn = source.statements.find((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === name);
      expect(fn?.body, name).toBeDefined();
      const visit = (node: ts.Node) => {
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken && ts.isIdentifier(node.left) && node.left.text === "action" && ts.isStringLiteral(node.right)) {
          for (const prefix of prefixes) {
            const command = `${prefix} ${node.right.text}`;
            expect(KNOWN_COMMANDS.some((candidate) => candidate === command || candidate.startsWith(`${command} `)), command).toBe(true);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(fn!.body!);
    }
    const browserSource = ts.createSourceFile("browser-enrollment-cli.ts", await readFile(path.join(repoRoot, "src/browser-enrollment-cli.ts"), "utf8"), ts.ScriptTarget.Latest, true);
    const browser = browserSource.statements.find((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && node.name?.text === "handleBrowserEnrollmentCommand");
    expect(browser?.body).toBeDefined();
    const visitBrowser = (node: ts.Node) => {
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken && ts.isIdentifier(node.left) && ts.isStringLiteral(node.right)) {
        const prefix = node.left.text === "sub" ? "browser-enrollment" : node.left.text === "target" ? "browser-enrollment policy" : undefined;
        if (prefix) {
          const command = `${prefix} ${node.right.text}`;
          expect(KNOWN_COMMANDS.some((candidate) => candidate === command || candidate.startsWith(`${command} `)), command).toBe(true);
        }
      }
      ts.forEachChild(node, visitBrowser);
    };
    visitBrowser(browser!.body!);
  });

  it.each([
    ["allow-command", "secret allow-command"],
    ["allow-destination", "secret allow-destination"],
    ["set-inject-env", "secret set-inject-env"],
    ["add-keychain", "secret add-keychain"],
    ["env-command", "run env-command"]
  ])("includes %s in the catalog", (_verb, command) => {
    expect(KNOWN_COMMANDS).toContain(command);
  });

  it("keeps issue and browser enrollment commands after combining changes", () => {
    for (const command of ["issues add", "issues list", "issues show", "issues status", "issues link", "issues recheck", "issues export", "issues submit", "issue recheck", "browser-enrollment uninstall-host"]) {
      expect(KNOWN_COMMANDS).toContain(command);
    }
    const input = "synthetic-private-value-123";
    expect(unknownCommandMessage(["issues", "lisst", input])).not.toContain(input);
  });

  it("suggests the missing noun and a misspelled subcommand", () => {
    expect(suggestCommands(["allow-command", "synthetic-handle"])[0]).toBe("secret allow-command");
    expect(suggestCommands(["secret", "allow-comand", "synthetic-handle"])[0]).toBe("secret allow-command");
  });

  it("does not put positional input into the error or affect the suggestion", () => {
    const sensitive = "synthetic-private-value-123";
    const message = unknownCommandMessage(["secret", "allow-comand", sensitive]);
    expect(message).not.toContain(sensitive);
    expect(message).not.toContain("allow-comand");
    expect(message).toContain("s-gw secret allow-command");
    expect(unknownCommandMessage(["allow-command", sensitive])).not.toContain(sensitive);
    expect(suggestCommands(["allow-command", "x".repeat(500)])[0]).toBe("secret allow-command");
  });
  it("maps a one-letter status typo to status", () => {
    expect(suggestCommands(["statu"])).toContain("status");
  });

  it("maps a pluralized secrets list to secret list", () => {
    expect(suggestCommands(["secrets", "list"])).toContain("secret list");
  });

  it("maps an update typo to the release check", () => {
    expect(suggestCommands(["updat", "check"])).toContain("update check");
  });

  it("lists subcommands when the noun is right but the verb is missing", () => {
    const out = suggestCommands(["secret"]);
    expect(out).toContain("secret add");
    expect(out).toContain("secret list");
  });

  it("matches the verb even when a positional arg is typed after it", () => {
    expect(suggestCommands(["aproove", "abc123"])).toContain("approve");
    expect(suggestCommands(["deni", "req-1"])).toContain("deny");
    expect(suggestCommands(["exicute", "req-1"])).toContain("execute");
  });

  it("disambiguates request (singular) toward requests", () => {
    expect(suggestCommands(["request"])).toContain("requests");
  });

  it("returns nothing for total nonsense so the message falls back to help", () => {
    expect(suggestCommands(["totalnonsense"])).toEqual([]);
    expect(unknownCommandMessage(["totalnonsense"])).toContain("Run `s-gw help`");
  });

  it("never suggests a command that is not in the known set", () => {
    for (const candidate of suggestCommands(["secret"])) {
      expect(KNOWN_COMMANDS).toContain(candidate);
    }
  });

  it("builds an actionable unknown-command message", () => {
    const msg = unknownCommandMessage(["statu"]);
    expect(msg).toMatch(/^Unknown command\./);
    expect(msg).toContain("s-gw status");
    expect(msg).toContain("s-gw help");
  });
});

describe("desktop instance identity command", () => {
  it("prints a stable identity without initializing the secret store", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "sgw-desktop-instance-key-"));
    const home = path.join(root, "home");
    const sgwHome = path.join(root, "state", ".s-gw");
    const recoveryHome = path.join(root, "state", ".s-gw-recovery");
    const env = {
      ...process.env,
      HOME: home,
      SGW_DISABLE_UPDATE_CHECK: "1",
      SGW_HOME: sgwHome,
      SGW_RECOVERY_HOME: recoveryHome,
      SGW_TEST_HOME_ROOT: root,
      SGW_TEST_MODE: "1"
    };

    try {
      await mkdir(home, { recursive: true });
      const first = JSON.parse(runCliSync(["src/cli.ts", "__desktop-instance-key"], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));
      const second = JSON.parse(runCliSync(["src/cli.ts", "__desktop-instance-key"], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(first).toEqual(second);
      expect(Object.keys(first)).toEqual(["instanceKey"]);
      expect(first.instanceKey).toMatch(/^[a-f0-9]{64}$/);
      expect(existsSync(sgwHome)).toBe(false);
      expect(existsSync(recoveryHome)).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("CLI unknown-command behavior (end to end)", () => {
  it.each([
    ["allow-command", "synthetic-private-handle"],
    ["secret", "allow-comand", "synthetic-private-handle"]
  ])("suggests the intended command without printing positional input: %s", async (...args) => {
    const root = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-suggestion-"));
    try {
      runCliSync(["src/cli.ts", ...args], {
        cwd: repoRoot,
        env: isolatedCliEnv(root),
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });
      throw new Error("Expected the CLI to reject the unknown command");
    } catch (error) {
      const err = error as { status?: number; stderr?: string };
      expect(err.status).toBe(1);
      expect(err.stderr).toContain("s-gw secret allow-command");
      expect(err.stderr).not.toContain("synthetic-private-handle");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("handles suggestions and sensitive input without touching the real store", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-suggestion-cases-"));
    const env = isolatedCliEnv(root);
    const run = (args: string[]) => {
      try {
        return { status: 0, stdout: runCliSync(["src/cli.ts", ...args], { cwd: repoRoot, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }), stderr: "" };
      } catch (error) {
        const err = error as { status?: number; stdout?: string; stderr?: string };
        return { status: err.status, stdout: err.stdout || "", stderr: err.stderr || "" };
      }
    };
    const secret = "synthetic-private-value-123";
    try {
      expect(run(["browser-enrollment", "enable"]).status).toBe(0);
      for (const args of [[secret], ["browser-enrollment", secret], ["browser-enrollment", "policy", secret]]) {
        const result = run(args);
        expect(result.status).toBe(1);
        expect(result.stdout + result.stderr).not.toContain(secret);
      }
      for (const args of [
        ["run", secret, "--dry-run"], ["guard", "run", secret, "--dry-run"],
        ["agent", "show", secret], ["agent", "mcp-snippet", secret]
      ]) {
        const result = run(args);
        expect(result.status).toBe(1);
        expect(result.stderr).toContain("Unknown agent.");
        expect(result.stdout + result.stderr).not.toContain(secret);
      }
      for (const [args, expected] of [
        [["service", "statuz"], "service status"],
        [["update", "chek"], "update check"],
        [["app", "openn"], "app open"],
        [["menubar", "statuz"], "menubar status"],
        [["helper", "statuz"], "helper status"],
        [["onepassword", "statuz"], "onepassword status"],
        [["ssh", "requst"], "ssh request"],
        [["aws", "reqest"], "aws request"],
        [["guard", "docter"], "guard doctor"],
        [["approval", "polciy", "list"], "approval policy list"],
        [["store", "backpu"], "store backup"],
        [["stor", "backup"], "store backup"],
        [["helpe", "stop"], "helper stop"],
        [["request", "cleanup"], "requests cleanup"],
        [["request", "cleanu"], "requests cleanup"],
        [["policy", "list"], "approval policy list"],
        [["keychain", "repai"], "unlock keychain repair"],
        [["browser-enrollment", "policy", "lis"], "browser-enrollment policy list"]
      ] as Array<[string[], string]>) {
        const result = run(args);
        expect(result.status).toBe(1);
        expect(result.stderr).toContain(`Did you mean: s-gw ${expected}`);
      }
      const ambiguous = run(["run", "env-comand", "--dry-run"]);
      const guard = run(["guard", "run", "env-comand", "--dry-run"]);
      expect(ambiguous.status).toBe(guard.status);
      expect(ambiguous.stderr).toBe(guard.stderr);
      const validRun = run(["run", "codex", "--dry-run", "--command", process.execPath]);
      const validGuard = run(["guard", "run", "codex", "--dry-run", "--command", process.execPath]);
      expect(validRun.status).toBe(0);
      expect(JSON.parse(validRun.stdout)).toEqual(JSON.parse(validGuard.stdout));
      expect(run(["run", "claude-code", "--dry-run", "--command", process.execPath]).status).toBe(0);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }, 60_000);

  it.each(["--help", "-h"])("prints setup help for %s without running setup", async (helpFlag) => {
    const root = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-setup-help-"));
    const home = path.join(root, "home");
    const sgwHome = path.join(root, "state", ".s-gw");
    const recoveryHome = path.join(root, "state", ".s-gw-recovery");
    const applicationsDir = path.join(root, "Applications");
    const trapDir = path.join(root, "bin");
    const sideEffectMarker = path.join(root, "service-or-ui-command-ran");

    try {
      await mkdir(home, { recursive: true });
      await mkdir(trapDir, { recursive: true });
      if (process.platform !== "win32") {
        const trap = `#!/bin/sh\nprintf '%s\\n' "$0" >> '${sideEffectMarker}'\nexit 97\n`;
        for (const command of ["launchctl", "open", "systemctl"]) {
          const commandPath = path.join(trapDir, command);
          await writeFile(commandPath, trap, { mode: 0o755 });
          await chmod(commandPath, 0o755);
        }
      }

      const output = runCliSync(["src/cli.ts", "setup", helpFlag], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HOME: home,
          PATH: `${trapDir}${path.delimiter}${process.env.PATH || ""}`,
          SGW_APPLICATIONS_DIR: applicationsDir,
          SGW_DISABLE_KEYCHAIN: "1",
          SGW_DISABLE_ONEPASSWORD_BACKUP: "1",
          SGW_DISABLE_PROCESS_AGENT_DETECTION: "1",
          SGW_DISABLE_UPDATE_CHECK: "1",
          SGW_HOME: sgwHome,
          SGW_MASTER_PASSPHRASE: "synthetic-setup-help-passphrase",
          SGW_RECOVERY_HOME: recoveryHome,
          SGW_SKIP_MAC_APP_CLI_REGISTRATION: "1",
          SGW_TEST_HOME_ROOT: root,
          SGW_TEST_MODE: "1"
        },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });

      expect(output).toContain("Usage: s-gw setup [options]");
      expect(output).toContain("-h, --help");
      expect(existsSync(sgwHome)).toBe(false);
      expect(existsSync(recoveryHome)).toBe(false);
      expect(existsSync(applicationsDir)).toBe(false);
      expect(existsSync(path.join(home, "Library", "LaunchAgents"))).toBe(false);
      expect(existsSync(sideEffectMarker)).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("reports update status without requiring local store setup", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-update-"));
    try {
      const result = JSON.parse(runCliSync(["src/cli.ts", "update", "check"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          SGW_HOME: home,
          SGW_RECOVERY_HOME: `${home}-recovery`,
          SGW_DISABLE_UPDATE_CHECK: "1"
        },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(result).toMatchObject({
        checked: false,
        currentVersion: CURRENT_VERSION,
        available: false
      });
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  });

  it("updates and auto-arranges approval policies, and documents both commands", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-policy-"));
    const recoveryHome = `${home}-recovery`;
    const cargoTarget = `${home}-cargo`;
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: recoveryHome,
      CARGO_TARGET_DIR: cargoTarget,
      SGW_AGENT_NAME: "Codex",
      SGW_MASTER_PASSPHRASE: "cli-policy-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1",
      SGW_DISABLE_ONEPASSWORD_BACKUP: "1"
    };
    const run = (args: string[]) => runCliSync(["src/cli.ts", ...args], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    });

    try {
      const broad = JSON.parse(run([
        "approval",
        "policy",
        "add",
        "--name",
        "Codex broad ask",
        "--decision",
        "ask",
        "--priority",
        "10",
        "--agent",
        "Codex"
      ]));
      const specific = JSON.parse(run([
        "approval",
        "policy",
        "add",
        "--name",
        "Codex AWS allow",
        "--decision",
        "allow",
        "--priority",
        "20",
        "--agent",
        "Codex",
        "--binding",
        "SGW_CLI_POLICY=s-gw:api-token:cli",
        "--expires-at",
        "2030-01-01T00:00:00.000Z"
      ]));

      let emptyUpdateError: { stderr?: string } | undefined;
      try {
        run(["approval", "policy", "update", "--id", specific.id]);
      } catch (error) {
        emptyUpdateError = error as { stderr?: string };
      }
      expect(emptyUpdateError?.stderr).toContain("at least one change");

      const updated = JSON.parse(run([
        "approval",
        "policy",
        "update",
        "--id",
        specific.id,
        "--name",
        "Codex AWS deny",
        "--decision",
        "deny",
        "--command",
        "aws",
        "--resolved-command",
        realpathSync.native(process.execPath),
        "--clear-expiry"
      ]));
      expect(updated).toMatchObject({
        id: specific.id,
        name: "Codex AWS deny",
        decision: "deny"
      });
      expect(updated.conditions).toMatchObject({
        agents: ["codex"],
        commands: ["aws"],
        resolvedCommands: [realpathSync.native(process.execPath)],
        envBindings: [{ handle: "s-gw:api-token:cli", injectEnv: "SGW_CLI_POLICY" }]
      });
      expect(updated.expiresAt).toBeUndefined();

      const anyCommand = JSON.parse(run([
        "approval",
        "policy",
        "update",
        "--id",
        specific.id,
        "--decision",
        "allow",
        "--any-command"
      ]));
      expect(anyCommand.conditions.commands).toEqual([]);
      expect(anyCommand.conditions.resolvedCommands).toEqual([]);

      let conflictingScopeError: { stderr?: string } | undefined;
      try {
        run([
          "approval",
          "policy",
          "update",
          "--id",
          specific.id,
          "--any-command",
          "--command",
          "aws"
        ]);
      } catch (error) {
        conflictingScopeError = error as { stderr?: string };
      }
      expect(conflictingScopeError?.stderr).toContain("cannot be combined");

      const arranged = JSON.parse(run(["approval", "policy", "arrange"]));
      expect(arranged.reordered).toBeGreaterThan(0);
      expect(arranged.rules.map((rule: { id: string }) => rule.id)).toEqual([specific.id, broad.id]);

      const listed = JSON.parse(run(["approval", "policy", "list"]));
      expect(listed.map((rule: { id: string }) => rule.id)).toEqual([specific.id, broad.id]);

      const help = run(["help"]);
      expect(help).toContain("s-gw approval policy update --id POLICY_ID");
      expect(help).toContain("s-gw approval policy arrange");
      expect(help).toContain("--resolved-command /path/to/tool");
      expect(help).toContain("--any-command");
      expect(help).toContain("s-gw approve-policy REQUEST_ID");

      const secret = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "scoped CLI policy",
        "--type",
        "api-token",
        "--value-stdin",
        "--inject-env",
        "SGW_CLI_SCOPED_POLICY",
        "--allow-command",
        process.execPath
      ], {
        cwd: repoRoot,
        env,
        input: "scoped-cli-policy-secret-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));
      const request = JSON.parse(run([
        "request",
        "env-command",
        secret.handle,
        "--command",
        process.execPath,
        "--inject-env",
        "SGW_CLI_SCOPED_POLICY",
        "--arg",
        "--version"
      ]));
      expect(request.state).toBe("pending");

      const policyApproval = JSON.parse(run(["approve-policy", request.id]));
      expect(policyApproval.created).toBe(true);
      expect(policyApproval.request).toMatchObject({
        id: request.id,
        state: "approved",
        approvalSource: "policy"
      });
      expect(policyApproval.rule).toMatchObject({
        decision: "allow",
        conditions: {
          handles: [secret.handle],
          agents: ["codex"],
          commands: [process.execPath],
          resolvedCommands: [realpathSync.native(process.execPath)]
        }
      });
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(recoveryHome, { recursive: true, force: true });
      await rm(cargoTarget, { recursive: true, force: true });
    }
  }, process.platform === "win32" ? 30_000 : 15_000);

  it("keeps CLI add without --any-command fail-closed while explicit --any-command approves", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-any-command-"));
    const recoveryHome = `${home}-recovery`;
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: recoveryHome,
      SGW_AGENT_NAME: "Codex",
      SGW_MASTER_PASSPHRASE: "cli any-command test passphrase",
      SGW_DISABLE_KEYCHAIN: "1",
      SGW_DISABLE_ONEPASSWORD_BACKUP: "1"
    };
    const run = (args: string[], input?: string) => runCliSync(["src/cli.ts", ...args], {
      cwd: repoRoot,
      env,
      input,
      encoding: "utf8",
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"]
    });

    try {
      const secret = JSON.parse(run([
        "secret",
        "add",
        "--name",
        "CLI any-command scope",
        "--type",
        "api-token",
        "--value-stdin",
        "--inject-env",
        "SGW_CLI_ANY_COMMAND",
        "--allow-command",
        process.execPath
      ], "cli-any-command-secret-value-123456789"));
      const policyArgs = [
        "--decision",
        "allow",
        "--handle",
        secret.handle,
        "--agent",
        "Codex",
        "--action-kind",
        "env_command"
      ];
      const incomplete = JSON.parse(run([
        "approval",
        "policy",
        "add",
        "--name",
        "Incomplete command scope",
        ...policyArgs
      ]));
      expect(incomplete.conditions).not.toHaveProperty("commands");
      expect(incomplete.conditions).not.toHaveProperty("resolvedCommands");

      const requestArgs = [
        "request",
        "env-command",
        secret.handle,
        "--command",
        process.execPath,
        "--inject-env",
        "SGW_CLI_ANY_COMMAND",
        "--arg",
        "--version"
      ];
      expect(JSON.parse(run(requestArgs)).state).toBe("pending");

      run(["approval", "policy", "disable", "--id", incomplete.id]);
      const explicit = JSON.parse(run([
        "approval",
        "policy",
        "add",
        "--name",
        "Explicit any command",
        ...policyArgs,
        "--any-command"
      ]));
      expect(explicit.conditions.commands).toEqual([]);
      expect(explicit.conditions.resolvedCommands).toEqual([]);
      expect(JSON.parse(run(requestArgs))).toMatchObject({
        state: "approved",
        approvalSource: "policy"
      });
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(recoveryHome, { recursive: true, force: true });
    }
  }, 15_000);

  it("exits non-zero and prints a suggestion to stderr for a typo", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-typo-"));
    let stderr = "";
    let code = 0;
    try {
      runCliSync(["src/cli.ts", "statu"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          SGW_HOME: home,
          SGW_RECOVERY_HOME: `${home}-recovery`,
          SGW_DISABLE_KEYCHAIN: "1"
        },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });
    } catch (error) {
      const err = error as { status?: number; stderr?: string };
      code = err.status ?? 0;
      stderr = err.stderr ?? "";
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }

    expect(code).toBe(1);
    expect(stderr).toContain("s-gw error: Unknown command.");
    expect(stderr).toContain("Did you mean: s-gw status");
  });

  it("explains an already-in-use console port instead of dumping a raw listen error", async () => {
    // Occupy a port so `s-gw console` can't bind it — mirrors a fresh user who
    // ran `s-gw setup`/`s-gw start` (which leave a console daemon) and then
    // tries the foreground `s-gw console`.
    const occupier = createServer((_req, res) => res.end("busy"));
    const port = await new Promise<number>((resolve) => {
      occupier.listen(0, "127.0.0.1", () => resolve((occupier.address() as AddressInfo).port));
    });
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-port-"));

    let stderr = "";
    let code = 0;
    try {
      runCliSync(["src/cli.ts", "console", "--port", String(port), "--no-open"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          SGW_HOME: home,
          SGW_RECOVERY_HOME: `${home}-recovery`,
          SGW_DISABLE_KEYCHAIN: "1",
          SGW_MASTER_PASSPHRASE: "throwaway-eaddr-test"
        },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });
    } catch (error) {
      const err = error as { status?: number; stderr?: string };
      code = err.status ?? 0;
      stderr = err.stderr ?? "";
    } finally {
      await new Promise<void>((resolve) => occupier.close(() => resolve()));
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }

    expect(code).toBe(1);
    expect(stderr).toContain(`Port ${port} on 127.0.0.1 is already in use`);
    expect(stderr).toContain("already running");
    expect(stderr).toContain("s-gw stop");
    // The friendly message must replace, not include, the raw Node listen error.
    expect(stderr).not.toContain("EADDRINUSE");
  });

  it("prints a reachable URL and warns when the console is bound to a hostname", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-hostbind-"));
    const child = spawn(process.execPath, [tsxCli, "src/cli.ts", "console", "--host", "console.example", "--port", "0", "--no-open"], {
      cwd: repoRoot,
      env: {
        ...process.env,
        NODE_OPTIONS: `--require ${path.join(repoRoot, "tests", "fixtures", "dns-loopback-alias.cjs")}`,
        SGW_TEST_DNS_ALIAS: "console.example",
        SGW_HOME: home,
        SGW_RECOVERY_HOME: `${home}-recovery`,
        SGW_DISABLE_KEYCHAIN: "1",
        SGW_MASTER_PASSPHRASE: "throwaway-hostbind-test"
      },
      stdio: ["ignore", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += String(chunk); });
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });

    try {
      const consoleUrl = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`console did not start: ${stderr}`)), 60_000);
        child.stdout.on("data", () => {
          const match = /s-gw console running at (\S+)/.exec(stdout);
          if (match) {
            clearTimeout(timer);
            resolve(match[1]);
          }
        });
        child.on("exit", () => reject(new Error(`console exited: ${stderr}`)));
      });

      expect(consoleUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/$/);
      expect(stderr).toContain("--host console.example is a hostname");
      expect(stderr).toContain(consoleUrl);

      const page = await fetch(consoleUrl);
      expect(page.status).toBe(200);
      const health = await fetch(`${consoleUrl}api/health`);
      expect((await health.json()).ok).toBe(true);
    } finally {
      child.kill("SIGTERM");
      await new Promise((resolve) => child.once("close", resolve));
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 90_000);

  it("preserves hyphenated --arg values and secondary env bindings in env-command requests", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-args-"));
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-arg-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    try {
      const secret = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "aws secret",
        "--type",
        "credential",
        "--value-stdin",
        "--inject-env",
        "AWS_SECRET_ACCESS_KEY",
        "--allow-command",
        process.execPath
      ], {
        cwd: repoRoot,
        env,
        input: "aws-secret-cli-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const access = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "aws access",
        "--type",
        "access-key",
        "--value-stdin",
        "--inject-env",
        "AWS_ACCESS_KEY_ID",
        "--allow-command",
        process.execPath
      ], {
        cwd: repoRoot,
        env,
        input: fakeAwsAccessKey(),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const request = JSON.parse(runCliSync([
        "src/cli.ts",
        "request",
        "env-command",
        secret.handle,
        "--command",
        process.execPath,
        "--inject-env",
        "AWS_SECRET_ACCESS_KEY",
        "--with-env",
        `AWS_ACCESS_KEY_ID=${access.handle}`,
        "--arg",
        "ec2",
        "--arg",
        "describe-instances",
        "--arg",
        "--region",
        "--arg",
        "us-west-2",
        "--arg=--output",
        "--arg",
        "json",
        "--timeout-ms",
        "1800000"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(request.action.args).toEqual([
        "ec2",
        "describe-instances",
        "--region",
        "us-west-2",
        "--output",
        "json"
      ]);
      expect(request.action.env).toEqual([{ handle: access.handle, injectEnv: "AWS_ACCESS_KEY_ID" }]);
      expect(request.action.resolvedCommand).toBe(realpathSync.native(process.execPath));
      expect(request.action.timeoutMs).toBe(1_800_000);
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  });

  it("executes the next approved request through a stable command shape", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-next-"));
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-next-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    try {
      const secretValue = "execute-next-secret-value-123456789";
      const secret = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "execute next",
        "--type",
        "credential",
        "--value-stdin",
        "--inject-env",
        "SGW_NEXT_TOKEN",
        "--allow-command",
        process.execPath
      ], {
        cwd: repoRoot,
        env,
        input: `${secretValue}\r\n`,
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const request = JSON.parse(runCliSync([
        "src/cli.ts",
        "request",
        "env-command",
        secret.handle,
        "--command",
        process.execPath,
        "--inject-env",
        "SGW_NEXT_TOKEN",
        "--arg",
        "-e",
        "--arg",
        "console.log(process.env.SGW_NEXT_TOKEN); console.error('length=' + Buffer.byteLength(process.env.SGW_NEXT_TOKEN || ''))"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      runCliSync(["src/cli.ts", "approve", request.id], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });

      const executed = JSON.parse(runCliSync([
        "src/cli.ts",
        "execute-next",
        "--handle",
        secret.handle
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(executed.requestId).toBe(request.id);
      expect(executed.summary.stdout).not.toContain(secretValue);
      expect(executed.summary.stdout).toContain(`<<SGW_SECRET:${secret.handle}>>`);
      expect(executed.summary.stderr).toContain(`length=${Buffer.byteLength(secretValue)}`);
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 30_000);

  it("wraps the AWS-dev handle pair behind a first-class request/run shortcut", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-aws-"));
    const wrapper = path.join(home, process.platform === "win32" ? "aws-wrapper.exe" : "aws-wrapper");
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-aws-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    if (process.platform === "win32") {
      const source = path.join(home, "aws-wrapper.cs");
      await writeFile(source, `
using System;

public static class FakeAwsWrapper {
  public static int Main(string[] args) {
    Console.WriteLine("access=" + (Environment.GetEnvironmentVariable("SGW_AWS_DEV_ACCESS_KEY_ID") ?? ""));
    Console.WriteLine("secret=" + (Environment.GetEnvironmentVariable("SGW_AWS_DEV_CREDENTIAL") ?? ""));
    Console.WriteLine("args=" + string.Join(" ", args));
    return 0;
  }
}
`);
      const systemRoot = process.env.SystemRoot || process.env.WINDIR;
      if (!systemRoot) throw new Error("Windows test requires SystemRoot or WINDIR.");
      const powershell = path.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
      const compileScript = [
        "$ErrorActionPreference = 'Stop'",
        "Add-Type -Path $env:SGW_FAKE_AWS_SOURCE -OutputAssembly $env:SGW_FAKE_AWS_OUTPUT -OutputType ConsoleApplication"
      ].join("\n");
      execFileSync(powershell, [
        "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-EncodedCommand", Buffer.from(compileScript, "utf16le").toString("base64")
      ], {
        env: { ...process.env, SGW_FAKE_AWS_SOURCE: source, SGW_FAKE_AWS_OUTPUT: wrapper },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 20_000
      });
    } else {
      await writeFile(wrapper, [
        "#!/bin/sh",
        "printf 'access=%s\\n' \"$SGW_AWS_DEV_ACCESS_KEY_ID\"",
        "printf 'secret=%s\\n' \"$SGW_AWS_DEV_CREDENTIAL\"",
        "printf 'args=%s\\n' \"$*\""
      ].join("\n"));
      await chmod(wrapper, 0o700);
    }

    try {
      const secret = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "AWS-dev",
        "--type",
        "credential",
        "--value-stdin",
        "--inject-env",
        "SGW_AWS_DEV_CREDENTIAL",
        "--allow-command",
        wrapper
      ], {
        cwd: repoRoot,
        env,
        input: "aws-secret-shortcut-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const access = JSON.parse(runCliSync([
        "src/cli.ts",
        "secret",
        "add",
        "--name",
        "AWS-dev-access-key-id",
        "--type",
        "credential",
        "--value-stdin",
        "--inject-env",
        "SGW_AWS_DEV_ACCESS_KEY_ID",
        "--allow-command",
        wrapper
      ], {
        cwd: repoRoot,
        env,
        input: fakeAwsAccessKey(),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const plan = JSON.parse(runCliSync([
        "src/cli.ts",
        "aws",
        "plan",
        "--wrapper",
        wrapper
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));
      expect(plan.secretHandle).toBe(secret.handle);
      expect(plan.accessKeyHandle).toBe(access.handle);
      expect(plan.wrapper).toBe(wrapper);
      expect(plan.sampleRunCommand).toBe(
        `s-gw aws run --secret-handle ${secret.handle} --access-handle ${access.handle} --wrapper ${wrapper} -- sts get-caller-identity`
      );

      expect(() => runCliSync(["src/cli.ts", "aws", "--version"], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      })).toThrow(/does not run the AWS CLI/);

      const request = JSON.parse(runCliSync([
        "src/cli.ts",
        "aws",
        "request",
        "--wrapper",
        wrapper,
        "--",
        "sts",
        "get-caller-identity"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(request.approvalRequired).toBe(true);
      expect(request.localApprovalCommand).toContain("--duration 8h");
      expect(request.localRunCommand).toBe(`s-gw execute ${request.request.id}`);
      expect(request.repeatCommand).toBe(
        `s-gw aws run --secret-handle ${secret.handle} --access-handle ${access.handle} --wrapper ${wrapper} -- sts get-caller-identity`
      );
      expect(request.request.handle).toBe(secret.handle);
      expect(request.request.action.env).toEqual([{ handle: access.handle, injectEnv: "SGW_AWS_DEV_ACCESS_KEY_ID" }]);
      expect(request.request.action.command).toBe(wrapper);
      expect(request.request.action.args).toEqual(["sts", "get-caller-identity"]);

      runCliSync([
        "src/cli.ts",
        "approve",
        request.request.id,
        "--mode",
        "timed-session",
        "--duration",
        "8h",
        "--agent-scope",
        "any-agent"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });

      const beforeRun = await readFile(path.join(home, "store.json"), "utf8");
      const run = JSON.parse(runCliSync([
        "src/cli.ts",
        "aws",
        "run",
        "--wrapper",
        wrapper,
        "--",
        "sts",
        "get-caller-identity"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(run.approvalRequired).toBe(false);
      expect(run.reusableAuthorization).toMatchObject({ kind: "grant" });
      expect(run.summary.stdout).toContain(`<<SGW_SECRET:${secret.handle}>>`);
      expect(run.summary.stdout).toContain(`<<SGW_SECRET:${access.handle}>>`);
      expect(run.summary.stdout).not.toContain("aws-secret-shortcut-value-123456789");
      expect(run.summary.stdout).not.toContain(fakeAwsAccessKey());
      expect(run.summary.stdout).toContain("args=sts get-caller-identity");
      expect(await readFile(path.join(home, "store.json"), "utf8")).toBe(beforeRun);

      const changedArgs = JSON.parse(runCliSync([
        "src/cli.ts",
        "aws",
        "run",
        "--wrapper",
        wrapper,
        "--",
        "ec2",
        "describe-instances",
        "--region",
        "us-west-2"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(changedArgs.approvalRequired).toBe(true);
      expect(changedArgs.request.state).toBe("pending");
      expect(changedArgs.request.action.args).toEqual([
        "ec2",
        "describe-instances",
        "--region",
        "us-west-2"
      ]);

      const raw = runCliSync([
        "src/cli.ts",
        "aws",
        "run",
        "--raw",
        "--wrapper",
        wrapper,
        "--",
        "sts",
        "get-caller-identity"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      });

      expect(raw).toContain(`<<SGW_SECRET:${secret.handle}>>`);
      expect(raw).toContain(`<<SGW_SECRET:${access.handle}>>`);
      expect(raw).toContain("args=sts get-caller-identity");
      expect(raw).not.toContain("aws-secret-shortcut-value-123456789");
      expect(raw).not.toContain(fakeAwsAccessKey());
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 60_000);

  it("requires an explicit AWS wrapper when credential policies share more than one", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-aws-wrapper-"));
    const firstWrapper = path.join(home, "project-a-aws");
    const secondWrapper = path.join(home, "project-b-aws");
    const unapprovedWrapper = path.join(home, "other-aws");
    const wrapperRuns = path.join(home, "wrapper-runs.log");
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-aws-wrapper-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    try {
      for (const wrapperPath of [firstWrapper, secondWrapper, unapprovedWrapper]) {
        await writeFile(wrapperPath, `#!/bin/sh\nprintf '%s\\n' invoked >> '${wrapperRuns}'\nexit 0\n`);
        await chmod(wrapperPath, 0o700);
      }

      const secret = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS secret",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_SECRET_ACCESS_KEY",
        "--allow-command", firstWrapper,
        "--allow-command", secondWrapper
      ], {
        cwd: repoRoot,
        env,
        input: "aws-secret-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const access = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS access key id",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_ACCESS_KEY_ID",
        "--allow-command", firstWrapper,
        "--allow-command", secondWrapper
      ], {
        cwd: repoRoot,
        env,
        input: fakeAwsAccessKey(),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const beforeAmbiguousRuns = await readFile(path.join(home, "store.json"), "utf8");
      for (let attempt = 0; attempt < 2; attempt += 1) {
        expect(() => runCliSync([
          "src/cli.ts", "aws", "run",
          "--secret-handle", secret.handle,
          "--access-handle", access.handle,
          "--", "sts", "get-caller-identity"
        ], {
          cwd: repoRoot,
          env,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"]
        })).toThrow(/Multiple AWS wrappers/);
      }
      expect(await readFile(path.join(home, "store.json"), "utf8")).toBe(beforeAmbiguousRuns);
      expect(await readFile(wrapperRuns, "utf8").catch(() => "")).toBe("");

      expect(() => runCliSync([
        "src/cli.ts", "aws", "plan",
        "--secret-handle", secret.handle,
        "--access-handle", access.handle
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      })).toThrow(/Multiple AWS wrappers/);

      expect(() => runCliSync([
        "src/cli.ts", "aws", "plan",
        "--secret-handle", secret.handle,
        "--access-handle", access.handle,
        "--wrapper", unapprovedWrapper
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      })).toThrow(/not allowed by both credential handles/);

      const plan = JSON.parse(runCliSync([
        "src/cli.ts", "aws", "plan",
        "--secret-handle", secret.handle,
        "--access-handle", access.handle,
        "--wrapper", secondWrapper
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(plan.wrapper).toBe(secondWrapper);
      expect(plan.sampleRequestCommand).toContain(`--secret-handle ${secret.handle}`);
      expect(plan.sampleRequestCommand).toContain(`--access-handle ${access.handle}`);
      expect(plan.sampleRunCommand).toContain(`--wrapper ${secondWrapper}`);
      expect(plan.sampleRunCommand).toContain(`--secret-handle ${secret.handle}`);
      expect(plan.sampleRunCommand).toContain(`--access-handle ${access.handle}`);
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 15_000);

  it("uses the canonical shared AWS wrapper path", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-aws-wrapper-normalized-"));
    const wrapper = path.join(home, "aws");
    const equivalent = `${home}/./aws`;
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-aws-wrapper-normalized-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    try {
      await writeFile(wrapper, "#!/bin/sh\nexit 0\n");
      await chmod(wrapper, 0o700);

      const secret = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS secret with normalized wrapper",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_SECRET_ACCESS_KEY",
        "--allow-command", wrapper
      ], {
        cwd: repoRoot,
        env,
        input: "aws-secret-normalized-wrapper-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const access = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS access key with normalized wrapper",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_ACCESS_KEY_ID",
        "--allow-command", equivalent
      ], {
        cwd: repoRoot,
        env,
        input: fakeAwsAccessKey(),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const plan = JSON.parse(runCliSync([
        "src/cli.ts", "aws", "plan",
        "--secret-handle", secret.handle,
        "--access-handle", access.handle,
        "--wrapper", equivalent
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      }));

      expect(plan.wrapper).toBe(wrapper);
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 15_000);

  it("rejects AWS handles with no shared wrapper without creating a request", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "sgw-cli-aws-no-wrapper-"));
    const secretWrapper = path.join(home, "secret-aws");
    const accessWrapper = path.join(home, "access-aws");
    const env = {
      ...process.env,
      SGW_HOME: home,
      SGW_RECOVERY_HOME: `${home}-recovery`,
      SGW_MASTER_PASSPHRASE: "cli-aws-no-wrapper-test-passphrase",
      SGW_DISABLE_KEYCHAIN: "1"
    };

    try {
      for (const wrapperPath of [secretWrapper, accessWrapper]) {
        await writeFile(wrapperPath, "#!/bin/sh\nexit 0\n");
        await chmod(wrapperPath, 0o700);
      }

      const secret = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS secret without shared wrapper",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_SECRET_ACCESS_KEY",
        "--allow-command", secretWrapper
      ], {
        cwd: repoRoot,
        env,
        input: "aws-secret-no-shared-wrapper-value-123456789",
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const access = JSON.parse(runCliSync([
        "src/cli.ts", "secret", "add",
        "--name", "AWS access key without shared wrapper",
        "--type", "credential",
        "--value-stdin",
        "--inject-env", "AWS_ACCESS_KEY_ID",
        "--allow-command", accessWrapper
      ], {
        cwd: repoRoot,
        env,
        input: fakeAwsAccessKey(),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"]
      }));

      const before = await readFile(path.join(home, "store.json"), "utf8");
      expect(() => runCliSync([
        "src/cli.ts", "aws", "run",
        "--secret-handle", secret.handle,
        "--access-handle", access.handle,
        "--wrapper", secretWrapper,
        "--", "sts", "get-caller-identity"
      ], {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"]
      })).toThrow(/Update both handle policies to allow the same wrapper/);
      expect(await readFile(path.join(home, "store.json"), "utf8")).toBe(before);
    } finally {
      await rm(home, { recursive: true, force: true });
      await rm(`${home}-recovery`, { recursive: true, force: true });
    }
  }, 15_000);
});
