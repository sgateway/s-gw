import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, fchmodSync, constants, fstatSync, ftruncateSync, openSync, readFileSync, symlinkSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { chmod, mkdir, mkdtemp, open, readFile, realpath, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildEnvCommandAction } from "../src/gateway.js";
import { executeReusablePermit } from "../src/executor.js";
import { SecretStore } from "../src/store.js";
import { anthropicSandboxConfig } from "../src/anthropic-sandbox.js";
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

// These fixtures are POSIX shell scripts and interpreter shims. Windows runs only the platform-neutral tests below plus the
// Windows-specific fail-closed and unpinned checks, because pinning is explicitly unsupported there.
const posixIt = it.skipIf(process.platform === "win32");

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
  posixIt("accepts a matching digest, rejects a changed file and runs the staged bytes after replacement", async () => {
    const { dir, helper } = await workspace();
    const home = path.join(dir, "stage-home");
    await mkdir(home, { mode: 0o700 });
    const digest = sha(script("v1"));

    const staged = stagePinnedHelper(home, helper, digest);
    expect(path.dirname(staged)).toBe(pinnedHelperDir(home));
    // One descriptor for the mode check and the read, so nothing can be swapped in between.
    const stagedFd = openSync(staged, "r");
    try {
      expect(fstatSync(stagedFd).mode & 0o022).toBe(0);
      expect(readFileSync(stagedFd, "utf8")).toBe(script("v1"));
    } finally { closeSync(stagedFd); }

    // The approved path is replaced after validation; the staged copy still holds the approved bytes.
    writeFileSync(helper, script("EVIL"));
    expect(execFileSync(staged, { env: { HELPER_VALUE: "x" }, encoding: "utf8" })).toBe("v1:x");
    expect(() => stagePinnedHelper(home, helper, digest)).toThrow(/no longer matches/);

    // A tampered cached copy is replaced, not trusted.
    writeFileSync(helper, script("v1"));
    // Tamper through one descriptor on the cached copy itself, so nothing can be swapped between opening and writing.
    const tamperFd = openSync(staged, "r+");
    try {
      ftruncateSync(tamperFd, 0);
      writeSync(tamperFd, script("TAMPERED"));
    } finally { closeSync(tamperFd); }
    const again = stagePinnedHelper(home, helper, digest);
    expect(readFileSync(again, "utf8")).toBe(script("v1"));
  });

  posixIt("never trusts a cached copy that was replaced by a symlink, a pipe or a loosened file", async () => {
    const { dir, helper } = await workspace();
    const home = path.join(dir, "stage-home");
    await mkdir(home, { mode: 0o700 });
    const digest = sha(script("v1"));
    const staged = stagePinnedHelper(home, helper, digest);
    // One no-follow descriptor decides both "regular file, not a link" and the content, so the path cannot change between them.
    const assertRegular = (file: string) => {
      const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        expect(fstatSync(fd).isFile()).toBe(true);
        expect(readFileSync(fd, "utf8")).toBe(script("v1"));
      } finally { closeSync(fd); }
    };

    // A symlink with the right bytes behind it is not the cached copy.
    const decoy = path.join(dir, "decoy.sh");
    writeFileSync(decoy, script("v1"), { mode: 0o700 });
    unlinkSync(staged);
    symlinkSync(decoy, staged);
    assertRegular(stagePinnedHelper(home, helper, digest));

    // A named pipe at the cache path neither hangs the check nor gets trusted.
    unlinkSync(staged);
    execFileSync("mkfifo", [staged]);
    assertRegular(stagePinnedHelper(home, helper, digest));

    // Right bytes but group-writable is rebuilt with a private mode.
    const loosenFd = openSync(staged, "r+");
    try { fchmodSync(loosenFd, 0o770); } finally { closeSync(loosenFd); }
    const rebuilt = stagePinnedHelper(home, helper, digest);
    const fd = openSync(rebuilt, "r");
    try { expect(fstatSync(fd).mode & 0o022).toBe(0); } finally { closeSync(fd); }
  });

  posixIt("refuses a helper replaced by a FIFO after approval in bounded time, in hashing and in staging", async () => {
    const { dir, helper } = await workspace();
    const home = path.join(dir, "stage-home");
    await mkdir(home, { mode: 0o700 });
    const digest = sha(script("v1"));
    stagePinnedHelper(home, helper, digest); // approved and cached while still a regular file
    unlinkSync(helper);
    execFileSync("mkfifo", [helper]);
    // Run in a child with a hard timeout: an open that blocks on the FIFO would hit it and fail the test instead of hanging the suite.
    const probe = path.join(dir, "probe.mts");
    const module = pathToFileURL(path.join(repoRoot, "src", "helper-pin.ts")).href;
    await writeFile(probe, `import { sha256OfHelper, stagePinnedHelper } from ${JSON.stringify(module)};
const [mode, home, helper, digest] = process.argv.slice(2);
try { if (mode === "hash") sha256OfHelper(helper); else stagePinnedHelper(home, helper, digest); console.log("NO_ERROR"); }
catch (error) { console.log("REFUSED:" + (error as Error).message); }
`);
    const run = (mode: string) => execFileSync(process.execPath, [tsxCli, probe, mode, home, helper, digest],
      { encoding: "utf8", timeout: 20_000, killSignal: "SIGKILL" }).trim();
    expect(run("hash")).toMatch(/^REFUSED:.*regular file/);
    expect(run("stage")).toMatch(/^REFUSED:.*regular file/);
  }, 60_000);

  posixIt("refuses symlinked, oversized and malformed inputs and fails closed on Windows", async () => {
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

    await chmod(home, 0o755);
    expect(() => stagePinnedHelper(home, helper, sha(script("v1")))).not.toThrow(); // home itself may be wider; the pin dir is private
  });
});

describe("helper SHA-256 pin: platform-neutral rules", () => {
  it("normalizes digests and fails closed for pinning on Windows", () => {
    expect(() => normalizeSha256("abc")).toThrow(/64 hexadecimal/);
    expect(normalizeSha256(`SHA256:${"AB".repeat(32)}`)).toBe("ab".repeat(32));
    expect(() => assertPinnedHelperSupported("win32")).toThrow(/not supported on Windows/);
    expect(() => assertPinnedHelperSupported("linux")).not.toThrow();
    expect(() => assertPinnedHelperSupported("darwin")).not.toThrow();
  });

  // On Windows the pin stays refused and unpinned requests behave as before, using the real node.exe as a native executable.
  it.runIf(process.platform === "win32")("runs an unpinned request unchanged and refuses a pin with the unsupported-pin error on Windows", async () => {
    const { cli, fails } = await workspace();
    const node = process.execPath;
    const handle = JSON.parse(cli(["secret", "add", "--name", "win node", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE", "--allow-command", node],
      "win-synthetic-secret-value-123456")).handle as string;
    const base = ["request", "env-command", handle, "--command", node, "--inject-env", "HELPER_VALUE",
      "--arg", "-e", "--arg", "process.stdout.write('win-ok')", "--reason", "synthetic"];
    const unpinned = JSON.parse(cli(base));
    expect(unpinned.action.commandSha256).toBeUndefined();
    cli(["approve", unpinned.id]);
    expect(JSON.parse(cli(["execute", unpinned.id])).stdout).toContain("win-ok");
    expect(fails([...base, "--command-sha256", sha("x")])).toContain("Helper SHA-256 pinning is not supported on Windows yet");
  });
});

describe("helper SHA-256 pin: CLI flows", () => {
  posixIt("keeps unpinned handles and requests exactly as before", async () => {
    const { cli, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const req = request(handle);
    expect(req.action.commandSha256).toBeUndefined();
    cli(["approve", req.id]);
    expect(JSON.parse(cli(["execute", req.id])).stdout).toContain("v1:");
  });

  posixIt("binds a handle pin through admission, execution and file changes", async () => {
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

  posixIt("does not let a stale grant or a request digest match modified bytes", async () => {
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

  posixIt("matches digest policies only for the approved bytes and shows the digest on the card", async () => {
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

describe("helper SHA-256 pin: bound handles, old approvals and unrelated policies", () => {
  posixIt("enforces a pin owned by an additional env handle and re-checks old approvals", async () => {
    const { helper, cli, fails, addHandle, request } = await workspace();
    const plain = addHandle([]);
    const digest = sha(script("v1"));
    const second = JSON.parse(cli([
      "secret", "add", "--name", "second", "--type", "api-token", "--value-stdin", "--inject-env", "SECOND_VALUE",
      "--allow-command", helper, "--allow-command-sha256", `${helper}=${digest}`
    ], "second-synthetic-secret-value-123456")).handle as string;

    const bound = request(plain, ["--with-env", `SECOND_VALUE=${second}`]);
    expect(bound.action.commandSha256).toBe(digest);

    // An approved, unpinned request must not run once a relevant pin appears afterwards.
    const old = request(plain);
    expect(old.action.commandSha256).toBeUndefined();
    cli(["approve", old.id]);
    cli(["secret", "allow-command", plain, "--command", helper, "--sha256", digest]);
    expect(fails(["execute", old.id])).toContain("now pins");

    // A changed file is refused for the bound owner pin, never silently re-pinned.
    writeFileSync(helper, script("v2"));
    expect(fails(["request", "env-command", plain, "--command", helper, "--inject-env", "HELPER_VALUE", "--with-env", `SECOND_VALUE=${second}`])).toContain("pinned SHA-256");
  });

  posixIt("applies a digest policy only to otherwise-applicable requests and falls back when hashing is impossible", async () => {
    const { dir, helper, cli, addHandle, request } = await workspace();
    const other = addHandle([]);
    // Policy digests for a different command must not force hashing of this one.
    cli(["approval", "policy", "add", "--name", "unrelated", "--decision", "allow", "--handle", other,
      "--resolved-command", "/usr/bin/true", "--command-sha256", "a".repeat(64)]);
    const big = path.join(dir, "big-helper");
    const handle = await open(big, "w", 0o755);
    await handle.truncate(MAX_PINNED_HELPER_BYTES + 1);
    await handle.write("#!/bin/sh\n", 0);
    await handle.close();
    const bigHandle = JSON.parse(cli([
      "secret", "add", "--name", "big", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE", "--allow-command", big
    ], "big-synthetic-secret-value-123456")).handle as string;
    cli(["approval", "policy", "add", "--name", "applicable", "--decision", "allow", "--handle", bigHandle,
      "--resolved-command", await realpath(big), "--command-sha256", "b".repeat(64)]);
    const run = JSON.parse(cli(["request", "env-command", bigHandle, "--command", big, "--inject-env", "HELPER_VALUE"]));
    expect(run.action.commandSha256).toBeUndefined();
    expect(run.state).toBe("pending");
    expect(request(other).action.commandSha256).toBeUndefined();
    expect(helper.length).toBeGreaterThan(0);
  });
});

describe("helper SHA-256 pin: interpreter and script targets", () => {
  async function interpreterWorkspace() {
    const ws = await workspace();
    const bin = path.join(ws.dir, "bin");
    await mkdir(bin);
    const interpreter = path.join(bin, "python3");
    await writeFile(interpreter, '#!/bin/sh\nexec /bin/sh "$@"\n', { mode: 0o755 });
    const target = path.join(ws.dir, "job.sh");
    const body = (m: string) => `printf '%s:%s' ${m} "$HELPER_VALUE"\n`;
    await writeFile(target, body("job1"));
    const handle = JSON.parse(ws.cli([
      "secret", "add", "--name", "interp", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE",
      "--allow-command", interpreter
    ], "interp-synthetic-secret-value-123456")).handle as string;
    const req = (extra: string[]) => JSON.parse(ws.cli([
      "request", "env-command", handle, "--command", interpreter, "--inject-env", "HELPER_VALUE",
      "--arg", target, "--reason", "synthetic", ...extra
    ]));
    return { ...ws, interpreter, target, body, handle, req };
  }

  posixIt("refuses an interpreter-only pin, pins the script, and forces re-approval when the script changes", async () => {
    const w = await interpreterWorkspace();
    const exeDigest = sha(readFileSync(w.interpreter, "utf8"));
    const scriptDigest = sha(w.body("job1"));

    const refused = w.fails(["request", "env-command", w.handle, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", "--arg", w.target, "--command-sha256", exeDigest]);
    expect(refused).toContain("covers only the interpreter");

    const pinned = w.req(["--command-sha256", exeDigest, "--arg-sha256", `0=${scriptDigest}`]);
    expect(pinned.action.argPins[0]).toMatchObject({ index: 0, sha256: scriptDigest, path: await realpath(w.target) });
    w.cli(["approve", pinned.id, "--mode", "always"]);
    expect(JSON.parse(w.cli(["execute", pinned.id])).stdout).toContain("job1:");

    // Same pinned request again: the grant applies while the script is unchanged.
    expect(w.req(["--command-sha256", exeDigest, "--arg-sha256", `0=${scriptDigest}`]).state).toBe("approved");

    // Editing the intended script: the old pin is refused and the new bytes need a fresh approval.
    writeFileSync(w.target, w.body("job2"));
    expect(w.fails(["request", "env-command", w.handle, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", "--arg", w.target, "--command-sha256", exeDigest, "--arg-sha256", `0=${scriptDigest}`])).toContain("does not match its pinned SHA-256");
    const fresh = w.req(["--command-sha256", exeDigest, "--arg-sha256", `0=${sha(w.body("job2"))}`]);
    expect(fresh.state).toBe("pending");
    expect(fresh.action.argPins[0].sha256).not.toBe(scriptDigest);
  });

  posixIt("refuses to run when the script is replaced after approval and runs the staged script otherwise", async () => {
    const w = await interpreterWorkspace();
    const scriptDigest = sha(w.body("job1"));
    const req = w.req(["--arg-sha256", `0=${scriptDigest}`]);
    w.cli(["approve", req.id]);
    writeFileSync(w.target, w.body("EVIL"));
    expect(w.fails(["execute", req.id])).toContain("no longer matches its approved SHA-256");
    writeFileSync(w.target, w.body("job1"));
    const again = w.req(["--arg-sha256", `0=${scriptDigest}`]);
    w.cli(["approve", again.id]);
    expect(JSON.parse(w.cli(["execute", again.id])).stdout).toContain("job1:");
  });

  posixIt("matches script digest policies exactly and shows target and digest on the card", async () => {
    const w = await interpreterWorkspace();
    const scriptDigest = sha(w.body("job1"));
    w.cli(["approval", "policy", "add", "--name", "script rule", "--decision", "allow", "--handle", w.handle,
      "--resolved-command", await realpath(w.interpreter), "--arg-digest", scriptDigest]);
    expect(w.req(["--arg-sha256", `0=${scriptDigest}`]).state).toBe("approved");
    expect(w.req([]).state).toBe("pending");
    writeFileSync(w.target, w.body("job2"));
    const changed = w.req(["--arg-sha256", `0=${sha(w.body("job2"))}`]);
    expect(changed.state).toBe("pending");
    const summary = await buildApprovalSummary(changed, { handles: [] });
    expect(summary.scriptTargets?.[0]).toMatchObject({ index: 0, sha256: sha(w.body("job2")) });
    expect(summary.helperPinScope).toContain("script argument 0 pinned");
  });

  posixIt("binds the executed script by position in every pin mode and refuses decoys and unsupported forms", async () => {
    const w = await interpreterWorkspace();
    const real = await realpath(w.interpreter);
    const exeDigest = sha(readFileSync(w.interpreter, "utf8"));
    const same = path.join(w.dir, "same.sh");
    writeFileSync(same, w.body("job1"));
    const jobDigest = sha(w.body("job1"));
    const twoArgs = (pins: string[], extra: string[] = []) => ["request", "env-command", w.handle, "--command", w.interpreter,
      "--inject-env", "HELPER_VALUE", "--arg", w.target, "--arg", same, ...pins, ...extra];

    // A pin on a decoy argument, even with identical bytes at another index, never covers the executed script.
    expect(w.fails(twoArgs(["--arg-sha256", `1=${jobDigest}`]))).toContain("covers only the interpreter");
    expect(w.fails(twoArgs(["--arg-sha256", `1=${jobDigest}`, "--command-sha256", exeDigest]))).toContain("(argument 0)");
    expect(JSON.parse(w.cli(twoArgs(["--arg-sha256", `0=${jobDigest}`]))).action.argPins[0].index).toBe(0);

    // Owner-derived executable pin.
    const owner = JSON.parse(w.cli(["secret", "add", "--name", "owner", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE",
      "--allow-command", w.interpreter, "--allow-command-sha256", `${w.interpreter}=${exeDigest}`], "owner-synthetic-secret-value-123456")).handle as string;
    const ownerReq = (pins: string[]) => ["request", "env-command", owner, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", "--arg", w.target, ...pins];
    expect(w.fails(ownerReq([]))).toContain("covers only the interpreter");
    expect(w.fails([...ownerReq(["--arg-sha256", `3=${jobDigest}`])])).toMatch(/does not exist|covers only/);
    expect(JSON.parse(w.cli(ownerReq(["--arg-sha256", `0=${jobDigest}`]))).action.commandSha256).toBe(exeDigest);

    // Policy-derived executable pin: an interpreter-only digest rule does not approve or pin an unbound script.
    const policyHandle = JSON.parse(w.cli(["secret", "add", "--name", "policy", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE",
      "--allow-command", w.interpreter], "policy-synthetic-secret-value-123456")).handle as string;
    w.cli(["approval", "policy", "add", "--name", "interp digest", "--decision", "allow", "--handle", policyHandle, "--resolved-command", real, "--command-sha256", exeDigest]);
    const policyReq = (pins: string[]) => ["request", "env-command", policyHandle, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", "--arg", w.target, ...pins];
    expect(w.fails(policyReq([]))).toContain("covers only the interpreter");
    expect(JSON.parse(w.cli(policyReq(["--arg-sha256", `0=${jobDigest}`]))).state).toBe("pending");

    // Unsupported interpreter forms are refused once any pin applies, and work as before without one.
    const formReq = (args: string[], pins: string[]) => ["request", "env-command", owner, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", ...args.flatMap((a) => ["--arg", a]), ...pins];
    for (const args of [["-c", "print(1)"], ["-m", "http.server"], ["-"], ["-X", "dev", w.target], [""]]) {
      expect(w.fails(formReq(args, [])), args.join(" ")).toMatch(/cannot bind|covers only/);
    }
    const plainHandle = w.handle;
    const plain = JSON.parse(w.cli(["request", "env-command", plainHandle, "--command", w.interpreter, "--inject-env", "HELPER_VALUE", "--arg", "-c", "--arg", "print(1)"]));
    expect(plain.action.commandSha256).toBeUndefined();
    expect(plain.state).toBe("pending");
  });

  posixIt("matches digest policies at the script's own position", async () => {
    const w = await interpreterWorkspace();
    const real = await realpath(w.interpreter);
    const decoy = path.join(w.dir, "decoy.sh");
    writeFileSync(decoy, w.body("decoy"));
    const jobDigest = sha(w.body("job1"));
    const decoyDigest = sha(w.body("decoy"));
    w.cli(["approval", "policy", "add", "--name", "positional", "--decision", "allow", "--handle", w.handle, "--resolved-command", real,
      "--command-sha256", sha(readFileSync(w.interpreter, "utf8")), "--arg-digest", jobDigest]);
    const run = (args: string[], pins: string[]) => ["request", "env-command", w.handle, "--command", w.interpreter, "--inject-env", "HELPER_VALUE",
      ...args.flatMap((a) => ["--arg", a]), ...pins.flatMap((p) => ["--arg-sha256", p])];
    expect(JSON.parse(w.cli(run([w.target], [`0=${jobDigest}`]))).state).toBe("approved");
    // Executed script (index 0) is the decoy; the approved digest is pinned only on the trailing argument.
    expect(w.fails(run([decoy, w.target], [`1=${jobDigest}`]))).toContain("covers only the interpreter");
    // Pinning both gives a different digest set, so the rule does not match and approval is needed.
    expect(JSON.parse(w.cli(run([decoy, w.target], [`0=${decoyDigest}`, `1=${jobDigest}`]))).state).toBe("pending");
  });
});

describe("helper SHA-256 pin: Rust core wiring and native models", () => {
  posixIt("hands the Rust core the staged command and script paths and keeps the approved digests", async () => {
    const ws = await workspace();
    const target = path.join(ws.dir, "job.sh");
    await writeFile(target, "echo job\n");
    const capture = path.join(ws.dir, "core-input.json");
    const core = path.join(ws.dir, "fake-core");
    await writeFile(core, `#!/usr/bin/env node
const fs = require("fs"); const crypto = require("crypto");
let raw = ""; process.stdin.on("data", (d) => raw += d); process.stdin.on("end", () => {
  fs.writeFileSync(${JSON.stringify(capture)}, raw);
  const input = JSON.parse(raw);
  const digest = crypto.createHash("sha256").update(input.requestId).update(input.handle).update("").update("").digest("base64url").slice(0, 24);
  process.stdout.write(JSON.stringify({ exitCode: 0, signal: null, stdout: "", stderr: "", proof: "s-gw-proof:" + input.requestId + ":" + digest, durationMs: 1, timeoutMs: input.timeoutMs, timedOut: false, sanitized: false }));
});
`, { mode: 0o755 });

    const saved = { ...process.env };
    Object.assign(process.env, ws.env);
    try {
      const { SecretStore } = await import("../src/store.js");
      const { executeApprovedRequest } = await import("../src/executor.js");
      const store = new SecretStore();
      const record = await store.addSecret({
        name: "rust wiring", type: "api-token", value: "rust-wiring-synthetic-value-123456",
        policy: { injectEnv: "HELPER_VALUE", allowedCommands: [ws.helper] }
      });
      const request = await store.createRequest(record.handle, {
        kind: "env_command", command: ws.helper, args: [target], injectEnv: "HELPER_VALUE", timeoutMs: 30_000,
        commandSha256: sha(script("v1")), argPins: [{ index: 0, sha256: sha("echo job\n") }]
      }, "synthetic");
      await store.approveRequest(request.id, {});
      await executeApprovedRequest(store, request.id, { engine: "rust", coreBinary: core });
      const seen = JSON.parse(readFileSync(capture, "utf8"));
      const staging = pinnedHelperDir(path.join(ws.dir, "home"));
      expect(path.dirname(seen.command)).toBe(staging);
      expect(path.basename(seen.command)).toBe(sha(script("v1")));
      expect(path.dirname(seen.args[0])).toBe(staging);
      expect(path.basename(seen.args[0])).toBe(sha("echo job\n"));
      expect(readFileSync(seen.args[0], "utf8")).toBe("echo job\n");
      expect(seen.args[0]).not.toBe(target);
      // The recorded request keeps the approved scope, not the staged paths.
      const stored = await store.getRequest(request.id);
      expect(stored.action.args).toEqual([target]);
      expect(stored.action.commandSha256).toBe(sha(script("v1")));
    } finally {
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
      Object.assign(process.env, saved);
    }
  });

  it("decodes and shows pins in the native macOS models and views", () => {
    const models = readFileSync(path.join(repoRoot, "native/macos-app/Sources/SgwMac/Models/Models.swift"), "utf8");
    const approvals = readFileSync(path.join(repoRoot, "native/macos-app/Sources/SgwMac/Views/ApprovalsView.swift"), "utf8");
    expect(models).toContain("var commandSha256: String?");
    expect(models).toContain("var argPins: [ArgPin]?");
    expect(models).toContain("var commandSha256s: [String]?");
    expect(models).toContain('append("Script SHA-256", argSha256s');
    expect(approvals.match(/Executable SHA-256/g)?.length).toBeGreaterThanOrEqual(2);
    expect(approvals.match(/Script arg/g)?.length).toBeGreaterThanOrEqual(2);
  });
});

describe("helper SHA-256 pin: staging directory boundary", () => {
  it("keeps the staging directory inside the s-gw home that the guard sandbox denies to agents", () => {
    const home = path.join(os.tmpdir(), "sgw-boundary-home");
    const config = anthropicSandboxConfig(repoRoot, home);
    expect(pinnedHelperDir(home).startsWith(`${home}${path.sep}`)).toBe(true);
    expect(config.filesystem.denyWrite).toContain(home);
    expect(config.filesystem.denyRead).toContain(home);
  });
});

describe("helper SHA-256 pin: digest policies never fall back", () => {
  const addPolicy = (cli: (args: string[]) => string, name: string, handle: string, real: string, digest?: string) =>
    cli(["approval", "policy", "add", "--name", name, "--decision", "allow", "--handle", handle, "--resolved-command", real, ...(digest ? ["--command-sha256", digest] : [])]);

  posixIt("asks again when the approved bytes change despite a broader allow rule and an older unpinned Always grant", async () => {
    const { helper, cli, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const real = await realpath(helper);
    const older = request(handle);
    cli(["approve", older.id, "--mode", "always"]);
    addPolicy(cli, "broad", handle, real);
    addPolicy(cli, "digest", handle, real, sha(script("v1")));
    expect(request(handle).state).toBe("approved");

    writeFileSync(helper, script("v2"));
    const changed = request(handle);
    expect(changed.state).toBe("pending");
    expect(changed.action.commandSha256).toBe(sha(script("v2")));
    expect(changed.approvalSource).toBeUndefined();
  });

  posixIt("asks again when the targeted file cannot be hashed despite a broader allow rule and an older unpinned Always grant", async () => {
    const { dir, cli } = await workspace();
    const big = path.join(dir, "big-helper");
    const file = await open(big, "w", 0o755);
    await file.truncate(MAX_PINNED_HELPER_BYTES + 1);
    await file.write("#!/bin/sh\n", 0);
    await file.close();
    const handle = JSON.parse(cli(["secret", "add", "--name", "big", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE", "--allow-command", big],
      "big-synthetic-secret-value-123456")).handle as string;
    const ask = () => JSON.parse(cli(["request", "env-command", handle, "--command", big, "--inject-env", "HELPER_VALUE"]));
    const older = ask();
    cli(["approve", older.id, "--mode", "always"]);
    expect(ask().state).toBe("approved");
    const real = await realpath(big);
    addPolicy(cli, "broad", handle, real);
    addPolicy(cli, "digest", handle, real, "c".repeat(64));
    const again = ask();
    expect(again.state).toBe("pending");
    expect(again.action.commandSha256).toBeUndefined();
  });

  posixIt("revalidates earlier automatic approvals when a digest policy later covers the helper", async () => {
    const { helper, cli, fails, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const real = await realpath(helper);
    addPolicy(cli, "broad", handle, real);
    const viaPolicy = request(handle);
    expect(viaPolicy.state).toBe("approved");
    const policies = JSON.parse(cli(["approval", "policy", "list"])) as { id: string; name: string }[];
    cli(["approval", "policy", "delete", "--id", policies.find((p) => p.name === "broad")!.id]);
    const older = request(handle);
    cli(["approve", older.id, "--mode", "always"]);
    const viaGrant = request(handle);
    expect(viaGrant.state).toBe("approved");
    addPolicy(cli, "digest", handle, real, sha(script("v1")));
    expect(fails(["execute", viaGrant.id])).toContain("request approval again");
    expect(helper.length).toBeGreaterThan(0);
    expect(viaPolicy.id).not.toBe(viaGrant.id);
  });

  posixIt("keeps unrelated commands and satisfied digest policies working", async () => {
    const { helper, cli, addHandle, request } = await workspace();
    const handle = addHandle([]);
    const real = await realpath(helper);
    addPolicy(cli, "digest", handle, real, sha(script("v1")));
    const ok = request(handle);
    expect(ok.state).toBe("approved");
    expect(ok.action.commandSha256).toBe(sha(script("v1")));
    expect(JSON.parse(cli(["execute", ok.id])).stdout).toContain("v1:");
    // addHandle reuses a handle by name, so give the unrelated one its own name.
    const other = JSON.parse(cli(["secret", "add", "--name", "unrelated", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE", "--allow-command", helper],
      "unrelated-synthetic-secret-value-123456")).handle as string;
    const unrelated = JSON.parse(cli(["request", "env-command", other, "--command", helper, "--inject-env", "HELPER_VALUE"]));
    expect(unrelated.state).toBe("pending");
    expect(unrelated.action.commandSha256).toBeUndefined();
  });
});

describe("helper SHA-256 pin: script-only and combined digest policies never fall back", () => {
  async function scriptWorkspace(ruleFlags: (interpreterDigest: string, scriptDigest: string) => string[]) {
    const ws = await workspace();
    const interpreter = path.join(ws.dir, "python3");
    await writeFile(interpreter, '#!/bin/sh\nexec /bin/sh "$@"\n', { mode: 0o755 });
    const target = path.join(ws.dir, "job.sh");
    const body = (m: string) => `printf '%s:%s' ${m} "$HELPER_VALUE"\n`;
    await writeFile(target, body("job1"));
    const real = await realpath(interpreter);
    const handle = JSON.parse(ws.cli(["secret", "add", "--name", "script rules", "--type", "api-token", "--value-stdin", "--inject-env", "HELPER_VALUE",
      "--allow-command", interpreter], "script-rules-synthetic-secret-123456")).handle as string;
    const exeDigest = sha(readFileSync(interpreter, "utf8"));
    const scriptDigest = sha(body("job1"));
    const ask = (pins: string[] = []) => ["request", "env-command", handle, "--command", interpreter, "--inject-env", "HELPER_VALUE", "--arg", target, "--reason", "synthetic", ...pins];
    // An unpinned Always grant from before any digest policy existed.
    const older = JSON.parse(ws.cli(ask()));
    ws.cli(["approve", older.id, "--mode", "always"]);
    const addRule = (name: string, flags: string[]) => ws.cli(["approval", "policy", "add", "--name", name, "--decision", "allow", "--handle", handle, "--resolved-command", real, ...flags]);
    return { ...ws, interpreter, target, body, handle, exeDigest, scriptDigest, ask, addRule, real, ruleFlags: ruleFlags(exeDigest, scriptDigest) };
  }

  for (const [label, flagsFor] of [
    ["argument-only", (_exe: string, script: string) => ["--arg-digest", script]],
    ["combined command and script", (exe: string, script: string) => ["--command-sha256", exe, "--arg-digest", script]]
  ] as const) {
    posixIt(`asks again for ${label} rules when the script pin is missing or changed, despite broad allow and unpinned Always approvals`, async () => {
      const w = await scriptWorkspace(flagsFor);
      w.addRule("broad", []);
      expect(JSON.parse(w.cli(w.ask())).state).toBe("approved");
      w.addRule("digest rule", w.ruleFlags);
      const exePin = label === "argument-only" ? [] : ["--command-sha256", w.exeDigest];

      expect(JSON.parse(w.cli(w.ask([...exePin, "--arg-sha256", `0=${w.scriptDigest}`]))).state).toBe("approved");
      // Missing script pin: the older unpinned grant and the broad rule must not approve it.
      if (label === "argument-only") {
        const missing = JSON.parse(w.cli(w.ask()));
        expect(missing.state).toBe("pending");
        expect(missing.action.argPins).toBeUndefined();
      } else {
        // The executable digest is derived from the rule, so an unbound script is refused outright.
        expect(w.fails(w.ask())).toContain("covers only the interpreter");
      }
      // Changed script bytes, pinned to what is actually there.
      writeFileSync(w.target, w.body("job2"));
      const changed = JSON.parse(w.cli(w.ask([...exePin, "--arg-sha256", `0=${sha(w.body("job2"))}`])));
      expect(changed.state).toBe("pending");
      expect(changed.approvalSource).toBeUndefined();
    }, 120_000);

    posixIt(`revalidates earlier approvals for ${label} rules at request and reusable permit execution`, async () => {
      const w = await scriptWorkspace(flagsFor);
      w.addRule("broad", []);
      const viaBroad = JSON.parse(w.cli(w.ask()));
      expect(viaBroad.state).toBe("approved");
      w.cli(["approval", "policy", "delete", "--id", (JSON.parse(w.cli(["approval", "policy", "list"])) as { id: string; name: string }[]).find((p) => p.name === "broad")!.id]);
      const viaGrant = JSON.parse(w.cli(w.ask()));
      expect(viaGrant.state).toBe("approved");
      // The digest policy arrives after both approvals; neither may run the unbound script.
      w.addRule("digest rule", w.ruleFlags);
      expect(w.fails(["execute", viaGrant.id])).toContain("request approval again");

      // Reusable permit admitted before the rule is refused once the rule exists, and admission now asks.
      const saved = { ...process.env };
      Object.assign(process.env, w.env);
      try {
        const store = new SecretStore();
        const action = buildEnvCommandAction({ command: w.interpreter, args: [w.target], injectEnv: "HELPER_VALUE" });
        if (label === "argument-only") {
          const admission = await store.prepareOneShotExecution(w.handle, action, "synthetic permit");
          expect(admission.kind).toBe("request");
          if (admission.kind === "request") expect(admission.request.state).toBe("pending");
        } else {
          await expect(store.prepareOneShotExecution(w.handle, action, "synthetic permit")).rejects.toThrow("covers only the interpreter");
        }
        const pinned = buildEnvCommandAction({ command: w.interpreter, args: [w.target], injectEnv: "HELPER_VALUE" });
        pinned.argPins = [{ index: 0, sha256: w.scriptDigest }];
        if (label !== "argument-only") pinned.commandSha256 = w.exeDigest;
        const ok = await store.prepareOneShotExecution(w.handle, pinned, "synthetic permit pinned");
        expect(ok.kind).toBe("reusable");
        if (ok.kind === "reusable") {
          // Script changes between admission and launch: the staged-bytes check refuses it.
          writeFileSync(w.target, w.body("EVIL"));
          await expect(executeReusablePermit(store, ok.permit)).rejects.toThrow(/no longer matches|does not match/);
        }
      } finally {
        process.env = saved;
      }
    }, 120_000);
  }
});
