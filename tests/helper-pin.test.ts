import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, readFileSync, writeFileSync } from "node:fs";
import { chmod, mkdir, mkdtemp, open, readFile, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildApprovalSummary } from "../src/approval-summary.js";
import {
  assertPinnedHelperSupported,
  MAX_PINNED_HELPER_BYTES,
  normalizeSha256,
  pinnedHelperDir,
  stagePinnedHelper
} from "../src/helper-pin.js";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const dirs: string[] = [];
afterEach(async () => {
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const script = (marker: string) => `#!/bin/sh\nprintf '%s:%s' ${marker} "$HELPER_VALUE"\n`;

async function workspace() {
  const dir = await realpath(await mkdtemp(path.join(os.tmpdir(), "sgw-pin-")));
  dirs.push(dir);
  const helper = path.join(dir, "helper.sh");
  await writeFile(helper, script("v1"), { mode: 0o755 });
  const env = {
    ...process.env,
    SGW_HOME: path.join(dir, "home"),
    SGW_RECOVERY_HOME: path.join(dir, "home-recovery"),
    SGW_TEST_HOME_ROOT: os.tmpdir(),
    SGW_TEST_MODE: "1",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_DISABLE_PROCESS_AGENT_DETECTION: "1",
    SGW_MASTER_PASSPHRASE: "synthetic-helper-pin-passphrase-123456"
  };
  const cli = (args: string[], input?: string) => execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
    cwd: repoRoot, env, encoding: "utf8", input, timeout: 30_000
  });
  const fails = (args: string[]) => {
    try {
      cli(args);
      return "";
    } catch (error) {
      return String((error as { stderr?: string }).stderr);
    }
  };
  const addHandle = (extra: string[]) => JSON.parse(cli([
    "secret", "add", "--name", "pin test", "--type", "api-token", "--value-stdin",
    "--inject-env", "HELPER_VALUE", "--allow-command", helper, ...extra
  ], "pin-synthetic-secret-value-123456")).handle as string;
  const request = (handle: string, extra: string[] = []) => JSON.parse(cli([
    "request", "env-command", handle, "--command", helper, "--inject-env", "HELPER_VALUE", "--reason", "synthetic", ...extra
  ]));
  return { dir, helper, env, cli, fails, addHandle, request };
}

describe("helper SHA-256 pin: staging", () => {
  it("accepts a matching digest, rejects a changed file and runs the staged bytes after replacement", async () => {
    const { dir, helper } = await workspace();
    const home = path.join(dir, "stage-home");
    await mkdir(home, { mode: 0o700 });
    const digest = sha(script("v1"));

    const staged = stagePinnedHelper(home, helper, digest);
    expect(path.dirname(staged)).toBe(pinnedHelperDir(home));
    expect(readFileSync(staged, "utf8")).toBe(script("v1"));
    expect(lstatSync(staged).mode & 0o022).toBe(0);

    // The approved path is replaced after validation; the staged copy still holds the approved bytes.
    writeFileSync(helper, script("EVIL"));
    expect(execFileSync(staged, { env: { HELPER_VALUE: "x" }, encoding: "utf8" })).toBe("v1:x");
    expect(() => stagePinnedHelper(home, helper, digest)).toThrow(/no longer matches/);

    // A tampered cached copy is replaced, not trusted.
    writeFileSync(helper, script("v1"));
    chmodSync(staged, 0o700);
    writeFileSync(staged, script("TAMPERED"));
    const again = stagePinnedHelper(home, helper, digest);
    expect(readFileSync(again, "utf8")).toBe(script("v1"));
  });

  it("refuses symlinked, oversized and malformed inputs and fails closed on Windows", async () => {
    const { dir, helper } = await workspace();
    const home = path.join(dir, "stage-home");
    await mkdir(home, { mode: 0o700 });
    const link = path.join(dir, "link.sh");
    execFileSync("ln", ["-s", helper, link]);
    expect(() => stagePinnedHelper(home, link, sha(script("v1")))).toThrow();

    const big = path.join(dir, "big");
    const handle = await open(big, "w", 0o755);
    await handle.truncate(MAX_PINNED_HELPER_BYTES + 1);
    await handle.close();
    expect(() => stagePinnedHelper(home, big, "a".repeat(64))).toThrow(/at most/);

    expect(() => normalizeSha256("abc")).toThrow(/64 hexadecimal/);
    expect(normalizeSha256(`SHA256:${"AB".repeat(32)}`)).toBe("ab".repeat(32));
    expect(() => assertPinnedHelperSupported("win32")).toThrow(/not supported on Windows/);

    await chmod(home, 0o755);
    expect(() => stagePinnedHelper(home, helper, sha(script("v1")))).not.toThrow(); // home itself may be wider; the pin dir is private
  });
});

describe("helper SHA-256 pin: CLI flows", () => {
  it("keeps unpinned handles and requests exactly as before", async () => {
    const { cli, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const req = request(handle);
    expect(req.action.commandSha256).toBeUndefined();
    cli(["approve", req.id]);
    expect(JSON.parse(cli(["execute", req.id])).stdout).toContain("v1:");
  });

  it("binds a handle pin through admission, execution and file changes", async () => {
    const { helper, cli, fails, addHandle, request } = await workspace();
    const digest = sha(script("v1"));
    const handle = addHandle(["--allow-command-sha256", `${helper}=${digest}`]);
    expect(JSON.parse(cli(["secret", "list"])).find((h: { handle: string }) => h.handle === handle).policy.commandSha256[helper]).toBe(digest);

    const req = request(handle);
    expect(req.action.commandSha256).toBe(digest);
    cli(["approve", req.id]);
    expect(JSON.parse(cli(["execute", req.id])).stdout).toContain("v1:");

    // Replace the file after approval: execution must refuse, and a new request cannot be created.
    const second = request(handle);
    cli(["approve", second.id]);
    writeFileSync(helper, script("EVIL"));
    const refused = fails(["execute", second.id]);
    expect(refused).toMatch(/no longer matches its approved SHA-256|does not match/);
    expect(fails(["request", "env-command", handle, "--command", helper, "--inject-env", "HELPER_VALUE"])).toContain("pinned SHA-256");
  });

  it("does not let a stale grant or a request digest match modified bytes", async () => {
    const { helper, cli, fails, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const digest = sha(script("v1"));
    const pinned = request(handle, ["--command-sha256", digest]);
    expect(pinned.action.commandSha256).toBe(digest);
    cli(["approve", pinned.id, "--mode", "always"]);

    // Same digest asked again: auto-approved by the grant while bytes match.
    expect(request(handle, ["--command-sha256", digest]).state).toBe("approved");

    writeFileSync(helper, script("v2"));
    expect(fails(["request", "env-command", handle, "--command", helper, "--inject-env", "HELPER_VALUE", "--command-sha256", digest])).toContain("does not match");
    // Unpinned request on the changed file has a different action key, so the pinned grant does not apply.
    expect(request(handle).state).toBe("pending");
    // The new bytes need their own approval.
    const fresh = request(handle, ["--command-sha256", sha(script("v2"))]);
    expect(fresh.state).toBe("pending");
  });

  it("matches digest policies only for the approved bytes and shows the digest on the card", async () => {
    const { helper, cli, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const digest = sha(script("v1"));
    cli([
      "approval", "policy", "add", "--name", "digest rule", "--decision", "allow", "--handle", handle,
      "--resolved-command", helper, "--command-sha256", digest
    ]);
    const matched = request(handle);
    expect(matched.state).toBe("approved");
    expect(matched.action.commandSha256).toBe(digest);

    writeFileSync(helper, script("v2"));
    const changed = request(handle);
    expect(changed.state).toBe("pending");
    expect(changed.action.commandSha256).toBe(sha(script("v2")));

    const summary = await buildApprovalSummary(changed, { handles: [] });
    expect(summary.helperSha256).toBe(sha(script("v2")));
    const preview = (await buildApprovalSummary(changed, {
      handles: [],
      scopedPolicy: () => ({ ok: true, agent: "x", conditions: { commandSha256s: [sha(script("v2"))], resolvedCommands: [helper], commands: [helper] } })
    })).decisions.alwaysAllow;
    expect(preview.rows.some((row) => row.label === "Helper SHA-256" || row.value.includes(sha(script("v2"))))).toBe(true);
  });
});
