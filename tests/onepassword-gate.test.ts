import { spawnSync } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { executeReusablePermit } from "../src/executor.js";
import { buildEnvCommandAction } from "../src/gateway.js";
import { onePasswordStatus, readOnePasswordReference } from "../src/onepassword.js";
import { tokenForHandle } from "../src/scanner.js";
import { SecretStore } from "../src/store.js";

// Mirrors a local op gate: the visible `op` refuses every secret-bearing call
// and the real CLI lives beside it as `op.sgw-real`. Everything here is fake.
const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const fakeVault = "Example";
const GATE_MESSAGE = "Direct 1Password CLI access is blocked by the s-gw op gate.";
const fakeSecret = ["synthetic", "op", "secret", "value", "9f3c1a7e"].join("-");
const fakeNote = ["synthetic", "note", "value", "41d0"].join("-");

const scrubbedKeys = [
  "SGW_OP_CLI",
  "SGW_REAL_OP_PATH",
  "SGW_HOME",
  "SGW_RECOVERY_HOME",
  "SGW_MASTER_PASSPHRASE",
  "SGW_DISABLE_KEYCHAIN",
  "SGW_DISABLE_ONEPASSWORD_BACKUP",
  "SGW_DISABLE_PROCESS_AGENT_DETECTION",
  "SGW_DISABLE_UPDATE_CHECK",
  "OP_SERVICE_ACCOUNT_TOKEN",
  "CODEX_SHELL",
  "CODEX_INTERNAL_ORIGINATOR_OVERRIDE",
  "PATH",
  "HOME"
];

let root = "";
let binDir = "";
let sgwHome = "";
let savedEnv: Record<string, string | undefined> = {};

function opRef(item: string, field: string): string {
  return `op://${fakeVault}/${item}/${field}`;
}

beforeEach(async () => {
  savedEnv = {};
  for (const key of scrubbedKeys) savedEnv[key] = process.env[key];
  for (const key of scrubbedKeys) delete process.env[key];

  root = realpathSync.native(await mkdtemp(path.join(os.tmpdir(), "sgw-op-gate-")));
  binDir = path.join(root, "bin");
  sgwHome = path.join(root, "home", ".s-gw");
  await mkdir(binDir, { recursive: true });
  await mkdir(path.join(root, "home"), { recursive: true });
  await writeGateWrapper(path.join(binDir, "op"));
  await writeFakeRealOp(path.join(binDir, "op.sgw-real"));

  process.env.HOME = path.join(root, "home");
  process.env.PATH = gatedPath();
  process.env.SGW_HOME = sgwHome;
  process.env.SGW_RECOVERY_HOME = `${sgwHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "synthetic op gate passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_DISABLE_ONEPASSWORD_BACKUP = "1";
  process.env.SGW_DISABLE_PROCESS_AGENT_DETECTION = "1";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
});

afterEach(async () => {
  for (const key of scrubbedKeys) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
  }
  if (root) await rm(root, { recursive: true, force: true });
});

describe.skipIf(process.platform === "win32")("1Password behind a local op gate", () => {
  it("keeps blocking a direct agent op call", () => {
    const direct = spawnSync("op", ["item", "list", "--vault", fakeVault, "--format", "json"], {
      encoding: "utf8",
      env: { PATH: gatedPath(), HOME: process.env.HOME }
    });
    expect(direct.status).toBe(86);
    expect(direct.stderr).toContain(GATE_MESSAGE);
    expect(direct.stdout + direct.stderr).not.toContain(fakeSecret);

    const directRead = spawnSync("op", ["read", opRef("api", "credential")], {
      encoding: "utf8",
      env: { PATH: gatedPath(), HOME: process.env.HOME }
    });
    expect(directRead.status).toBe(86);
    expect(directRead.stdout + directRead.stderr).not.toContain(fakeSecret);
  });

  it("routes s-gw status and approved reads to the real CLI beside the gate", async () => {
    const status = onePasswordStatus();
    expect(status.available).toBe(true);
    expect(status.command).toBe(path.join(binDir, "op.sgw-real"));
    expect(status.version).toBe("2.99.0-fake-real");

    await expect(readOnePasswordReference(opRef("api", "credential"), "approved")).resolves.toBe(fakeSecret);
  });

  it("keeps unapproved reads on the gate", async () => {
    const failure = await readOnePasswordReference(opRef("api", "credential")).then(
      () => undefined,
      (error: unknown) => error
    );
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).toContain(GATE_MESSAGE);
    expectNoSecret((failure as Error).message);
  });

  it("keeps secret add-1password --verify on the gate", async () => {
    const result = runCli([
      "secret", "add-1password",
      "--name", "verify probe",
      "--type", "api-token",
      "--ref", opRef("api", "credential"),
      "--verify"
    ]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(GATE_MESSAGE);
    expectNoSecret(result.stdout + result.stderr);
    expect(existsSync(path.join(sgwHome, "store.json"))).toBe(false);
  }, 30_000);

  it("keeps onepassword capture on the gate", async () => {
    const result = runCli(
      ["onepassword", "capture", "--text-stdin", "--vault", fakeVault, "--name", "capture probe"],
      `OPENAI_API_KEY=${["sk", "-proj-", "gate_capture_probe_1234567890abcdef"].join("")}\n`
    );
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(GATE_MESSAGE);
    expect(result.stdout + result.stderr).not.toContain("gate_capture_probe_1234567890abcdef");
    expect(await new SecretStore().listHandles()).toHaveLength(0);
  }, 30_000);

  it("runs a previously approved 1Password-backed broker request", async () => {
    const store = new SecretStore();
    const record = await store.addOnePasswordReference({
      name: "gated api token",
      type: "api-token",
      reference: opRef("api", "credential"),
      policy: { injectEnv: "SGW_GATED_TOKEN", allowedCommands: [process.execPath] }
    });
    await store.addApprovalPolicyRule({
      name: "Allow gated 1Password execution",
      decision: "allow",
      conditions: {
        handles: [record.handle],
        commands: [process.execPath],
        resolvedCommands: [realpathSync.native(process.execPath)]
      }
    });
    const action = buildEnvCommandAction({
      command: process.execPath,
      args: ["-e", "console.log(process.env.SGW_GATED_TOKEN)"],
      injectEnv: "SGW_GATED_TOKEN"
    });

    const admission = await store.prepareOneShotExecution(record.handle, action, "Claude gated broker run");
    expect(admission.kind).toBe("reusable");
    if (admission.kind !== "reusable") throw new Error("Expected reusable one-shot admission.");
    const summary = await executeReusablePermit(store, admission.permit, { engine: "typescript" });

    expect(summary.stdout).toContain(tokenForHandle(record.handle));
    expect(summary.stdout).not.toContain(fakeSecret);
    expect(summary.stderr).not.toContain(GATE_MESSAGE);
  }, 30_000);

  it("imports without companions through the CLI", async () => {
    const result = runCli(["onepassword", "import", "--vault", fakeVault]);
    expect(result.status).toBe(0);
    expectNoSecret(result.stdout + result.stderr);

    const output = JSON.parse(result.stdout);
    expect(output.vault).toBe(fakeVault);
    expect(output.includeCompanions).toBe(false);
    expect(output.importedCount).toBe(2);
    expect(output.imported.map((item: { fieldLabel: string }) => item.fieldLabel)).toEqual(["credential", "password"]);

    const handles = await new SecretStore().listHandles();
    expect(handles).toHaveLength(2);
    expectNoSecret(await readFile(path.join(sgwHome, "store.json"), "utf8"));
  }, 30_000);

  it("imports companion fields when asked", async () => {
    const result = runCli(["onepassword", "import", "--vault", fakeVault, "--include-companions"]);
    expect(result.status).toBe(0);
    expectNoSecret(result.stdout + result.stderr);

    const output = JSON.parse(result.stdout);
    expect(output.includeCompanions).toBe(true);
    expect(output.importedCount).toBe(3);
    expect(output.imported.map((item: { fieldLabel: string }) => item.fieldLabel)).toEqual([
      "credential",
      "username",
      "password"
    ]);
    expect(await new SecretStore().listHandles()).toHaveLength(3);
  }, 30_000);

  it("lists candidates on a dry run and writes nothing", async () => {
    const result = runCli(["onepassword", "import", "--vault", fakeVault, "--dry-run", "--include-companions"]);
    expect(result.status).toBe(0);
    expectNoSecret(result.stdout + result.stderr);

    const output = JSON.parse(result.stdout);
    expect(output.candidates).toHaveLength(2);
    expect(output.candidates[0].companionFields).toHaveLength(1);
    expect(existsSync(path.join(sgwHome, "store.json"))).toBe(false);
  }, 30_000);

  it("keeps an existing handle's policy when the vault is imported again", async () => {
    const existing = await seedRetiredHandle();

    const result = runCli(["onepassword", "import", "--vault", fakeVault]);
    expect(result.status).toBe(0);
    expectNoSecret(result.stdout + result.stderr);

    const kept = await new SecretStore().getHandle(existing.handle);
    expect(kept?.policy).toEqual(existing.policy);

    const output = JSON.parse(result.stdout);
    expect(output.importedCount).toBe(2);
    expect(output.newCount).toBe(1);
    expect(output.existingCount).toBe(1);
    const byLabel = Object.fromEntries(output.imported.map((item: { fieldLabel: string }) => [item.fieldLabel, item]));
    expect(byLabel.credential.status).toBe("existing");
    expect(byLabel.credential.handle).toBe(existing.handle);
    expect(byLabel.password.status).toBe("new");

    // New handles still get today's defaults.
    expect(byLabel.credential.suggestedEnv).toBe("API_TOKEN");
    expect(byLabel.password.policy.injectEnv).toBeUndefined();
    expect(byLabel.password.policy.allowedCommands).toEqual([]);
    expect(byLabel.password.policy.maxOutputBytes).toBe(16_384);
  }, 30_000);

  it("changes only the policy fields given as flags on a re-import", async () => {
    const existing = await seedRetiredHandle();

    const result = runCli(["onepassword", "import", "--vault", fakeVault, "--item", "api", "--allow-command", "/usr/bin/env"]);
    expect(result.status).toBe(0);

    const kept = await new SecretStore().getHandle(existing.handle);
    expect(kept?.policy.allowedCommands).toEqual(["/usr/bin/env"]);
    expect(kept?.policy.injectEnv).toBe("RETIRED_SYNTHETIC_TOKEN");
    expect(kept?.policy.allowedDestinations).toEqual(["api.example.test"]);
    expect(kept?.policy.maxOutputBytes).toBe(4096);
  }, 30_000);

  it("imports a single item by title or id", async () => {
    const byTitle = runCli(["onepassword", "import", "--vault", fakeVault, "--item", "GitHub"]);
    expect(byTitle.status).toBe(0);
    const titleOutput = JSON.parse(byTitle.stdout);
    expect(titleOutput.importedCount).toBe(1);
    expect(titleOutput.imported[0].itemTitle).toBe("GitHub");
    expect(titleOutput.imported[0].status).toBe("new");

    const byId = runCli(["onepassword", "import", "--vault", fakeVault, "--item", "api", "--include-companions"]);
    expect(byId.status).toBe(0);
    const idOutput = JSON.parse(byId.stdout);
    expect(idOutput.imported.map((item: { fieldLabel: string }) => item.fieldLabel)).toEqual(["credential", "username"]);
    expect(await new SecretStore().listHandles()).toHaveLength(3);

    const missing = runCli(["onepassword", "import", "--vault", fakeVault, "--item", "nope"]);
    expect(missing.status).not.toBe(0);
    expect(missing.stderr).toContain("No 1Password item");
    expect(await new SecretStore().listHandles()).toHaveLength(3);
  }, 60_000);

  it("marks dry-run candidates as new or existing without writing", async () => {
    const existing = await seedRetiredHandle();
    const before = await readFile(path.join(sgwHome, "store.json"), "utf8");

    const result = runCli(["onepassword", "import", "--vault", fakeVault, "--dry-run", "--include-companions"]);
    expect(result.status).toBe(0);
    expectNoSecret(result.stdout + result.stderr);

    const output = JSON.parse(result.stdout);
    const api = output.candidates.find((candidate: { itemId: string }) => candidate.itemId === "api");
    const github = output.candidates.find((candidate: { itemId: string }) => candidate.itemId === "github");
    expect(api.status).toBe("existing");
    expect(api.existingHandle).toBe(existing.handle);
    expect(api.companionFields[0].status).toBe("new");
    expect(github.status).toBe("new");
    expect(await readFile(path.join(sgwHome, "store.json"), "utf8")).toBe(before);
  }, 30_000);

  it("fails without printing secrets when only the gate is installed", async () => {
    await rm(path.join(binDir, "op.sgw-real"));

    const result = runCli(["onepassword", "import", "--vault", fakeVault, "--include-companions"]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(GATE_MESSAGE);
    expectNoSecret(result.stdout + result.stderr);
    expect(existsSync(path.join(sgwHome, "store.json"))).toBe(false);

    const failure = await readOnePasswordReference(opRef("api", "credential")).then(
      () => undefined,
      (error: unknown) => error
    );
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).toContain(GATE_MESSAGE);
    expectNoSecret((failure as Error).message);
  }, 30_000);

  it("does not echo a secret when the real CLI itself fails", async () => {
    const failure = await readOnePasswordReference(opRef("missing", "credential"), "approved").then(
      () => undefined,
      (error: unknown) => error
    );
    expect(failure).toBeInstanceOf(Error);
    expect((failure as Error).message).toMatch(/isn't an item/);
    expectNoSecret((failure as Error).message);
  }, 30_000);
});

function gatedPath(): string {
  return [binDir, path.dirname(process.execPath), "/usr/bin", "/bin"].join(path.delimiter);
}

// Looks like a hand-tuned handle on a real store: retired env name, a command
// allowlist, a destination and a smaller output cap.
async function seedRetiredHandle() {
  const store = new SecretStore();
  const record = await store.addOnePasswordReference({
    name: "API credential",
    type: "api-token",
    reference: opRef("api", "credential"),
    policy: {
      injectEnv: "RETIRED_SYNTHETIC_TOKEN",
      allowedCommands: ["/usr/bin/true"],
      allowedDestinations: ["api.example.test"],
      maxOutputBytes: 4096
    }
  });
  const summary = await store.getHandle(record.handle);
  if (!summary) throw new Error("seeded handle is missing");
  return summary;
}

function expectNoSecret(text: string): void {
  expect(text).not.toContain(fakeSecret);
  expect(text).not.toContain(fakeNote);
}

function runCli(args: string[], input?: string) {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  delete env.NODE_OPTIONS;
  return spawnSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    env,
    input,
    timeout: 60_000
  });
}

async function writeGateWrapper(file: string): Promise<void> {
  await writeFile(file, `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args.length === 1 && (args[0] === "--version" || args[0] === "-v")) {
  process.stdout.write("2.99.0-fake-gate\\n");
  process.exit(0);
}
process.stderr.write(${JSON.stringify(`${GATE_MESSAGE}\n`)});
process.stderr.write("Use s-gw so credential requests go through its approval flow.\\n");
process.exit(86);
`);
  await chmod(file, 0o755);
}

async function writeFakeRealOp(file: string): Promise<void> {
  const items = {
    api: {
      id: "api",
      title: "API Token",
      category: "API_CREDENTIAL",
      fields: [
        { id: "username", label: "username", type: "STRING", purpose: "USERNAME", value: "synthetic-user", reference: opRef("api", "username") },
        { id: "credential", label: "credential", type: "CONCEALED", value: fakeSecret, reference: opRef("api", "credential") }
      ]
    },
    github: {
      id: "github",
      title: "GitHub",
      category: "LOGIN",
      fields: [
        { id: "notesPlain", label: "notesPlain", type: "STRING", value: fakeNote },
        { id: "password", label: "password", type: "CONCEALED", purpose: "PASSWORD", value: fakeSecret, reference: opRef("github", "password") }
      ]
    }
  };
  await writeFile(file, `#!/usr/bin/env node
const args = process.argv.slice(2);
const items = ${JSON.stringify(items)};
const vault = ${JSON.stringify(fakeVault)};
const out = (value) => { process.stdout.write(typeof value === "string" ? value : JSON.stringify(value)); process.exit(0); };
if (args[0] === "--version") out("2.99.0-fake-real\\n");
if (args[0] === "item" && args[1] === "list" && args.includes(vault)) {
  out(Object.values(items).map((item) => ({ id: item.id, title: item.title, category: item.category })));
}
if (args[0] === "item" && args[1] === "get" && items[args[2]]) out(items[args[2]]);
if (args[0] === "read") {
  const match = /^op:\\/\\/[^/]+\\/([^/]+)\\/(.+)$/.exec(args[1] || "");
  const item = match && items[match[1]];
  const field = item && item.fields.find((entry) => entry.id === match[2]);
  if (field) out(field.value);
  process.stderr.write('[ERROR] "' + (match ? match[1] : "?") + "\\" isn't an item in the vault.\\n");
  process.exit(1);
}
process.stderr.write("unexpected op call: " + args.join(" ") + "\\n");
process.exit(2);
`);
  await chmod(file, 0o755);
}
