import { execFileSync } from "node:child_process";
import { chmod, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, symlink, utimes, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SecretStore, readRecoveryCandidate } from "../src/store.js";

const onMac = process.platform === "darwin";
let tmpHome = "";

beforeEach(async () => {
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-gen-store-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "local generate test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_DISABLE_ONEPASSWORD_BACKUP = "1";
});

afterEach(async () => {
  for (const key of ["SGW_MASTER_PASSPHRASE", "SGW_DISABLE_KEYCHAIN", "SGW_DISABLE_ONEPASSWORD_BACKUP", "SGW_KEYCHAIN_HELPER", "SGW_SECRET_KEYCHAIN_SERVICE"]) {
    delete process.env[key];
  }
  await rm(tmpHome, { recursive: true, force: true });
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
});

// Fake credential-store helper; creating `fail-set` next to the db makes every set exit non-zero.
async function useFakeKeychain(): Promise<string> {
  const dbPath = path.join(tmpHome, "fake-keychain.json");
  const helper = path.join(tmpHome, "fake-helper");
  await writeFile(helper, `#!/usr/bin/env node
const fs = require("fs");
const db = ${JSON.stringify(dbPath)};
const arg = (n) => { const i = process.argv.indexOf(n); return i < 0 ? "" : process.argv[i + 1] || ""; };
const key = arg("--service") + "\\u0000" + arg("--account");
const read = () => { try { return JSON.parse(fs.readFileSync(db, "utf8")); } catch { return {}; } };
const cmd = process.argv[2];
if (!arg("--service") || !arg("--account")) process.exit(64);
if (cmd === "get") { const all = read(); if (!(key in all)) process.exit(44); process.stdout.write(all[key] + "\\n"); }
else if (cmd === "set") {
  if (fs.existsSync(db + ".fail-set")) process.exit(70);
  const all = read(); all[key] = fs.readFileSync(0, "utf8"); fs.writeFileSync(db, JSON.stringify(all));
  if (fs.existsSync(db + ".fail-after-set")) { fs.writeFileSync(db + ".last-value", all[key]); process.stderr.write("partial write of " + all[key] + "\\n"); process.exit(72); }
} else if (cmd === "delete") { if (fs.existsSync(db + ".fail-delete")) process.exit(71); const all = read(); delete all[key]; fs.writeFileSync(db, JSON.stringify(all)); }
else process.exit(2);
`);
  await chmod(helper, 0o755);
  process.env.SGW_TEST_MODE = "1";
  process.env.SGW_KEYCHAIN_HELPER = helper;
  process.env.SGW_SECRET_KEYCHAIN_SERVICE = "com.s-gw.test.generate";
  delete process.env.SGW_DISABLE_KEYCHAIN;
  return dbPath;
}

async function keychainItems(dbPath: string): Promise<string[]> {
  try {
    return Object.values(JSON.parse(await readFile(dbPath, "utf8")) as Record<string, string>);
  } catch {
    return [];
  }
}

describe("SecretStore.generateSecret", () => {
  it("regenerates on a value collision and leaves the existing handle untouched", async () => {
    const store = new SecretStore();
    const existing = await store.addSecret({
      name: "existing token",
      type: "api-token",
      value: "collision-synthetic-value-0001",
      policy: { injectEnv: "EXISTING_TOKEN", allowedCommands: ["/usr/bin/true"] }
    });
    const before = JSON.stringify((await store.listHandles()).find((s) => s.handle === existing.handle));

    const values = ["collision-synthetic-value-0001", "fresh-synthetic-value-0002"];
    const created = await store.generateSecret({
      name: "generated",
      type: "password",
      backend: "local",
      makeValue: () => values.shift() as string,
      policy: { injectEnv: "GENERATED_VALUE", allowedCommands: ["/usr/bin/env"] }
    });

    expect(created.handle).not.toBe(existing.handle);
    expect(created.policy.injectEnv).toBe("GENERATED_VALUE");
    const listed = await store.listHandles();
    expect(listed).toHaveLength(2);
    expect(JSON.stringify(listed.find((s) => s.handle === existing.handle))).toBe(before);
  });

  it("keeps two concurrent generations that draw the same first value apart", async () => {
    const a = new SecretStore();
    const b = new SecretStore();
    const sequence = (second: string) => {
      const values = ["concurrent-same-first-value-1", second];
      return () => values.shift() as string;
    };
    const [first, second] = await Promise.all([
      a.generateSecret({ name: "one", type: "password", backend: "local", makeValue: sequence("concurrent-second-value-aaa") }),
      b.generateSecret({ name: "two", type: "password", backend: "local", makeValue: sequence("concurrent-second-value-bbb") })
    ]);
    expect(first.handle).not.toBe(second.handle);
    expect(await a.listHandles()).toHaveLength(2);
  });

  it("fails cleanly and stores nothing when every attempt collides", async () => {
    const store = new SecretStore();
    await store.addSecret({ name: "existing", type: "api-token", value: "always-collides-value-1" });
    await expect(store.generateSecret({
      name: "generated", type: "password", backend: "local", makeValue: () => "always-collides-value-1", maxAttempts: 3
    })).rejects.toThrow(/unique/);
    expect(await store.listHandles()).toHaveLength(1);
  });

  it("rejects bad inputs before storing anything", async () => {
    const store = new SecretStore();
    const make = () => "valid-synthetic-value-000001";
    await expect(store.generateSecret({ name: " ", type: "password", backend: "local", makeValue: make })).rejects.toThrow(/name/);
    await expect(store.generateSecret({ name: "n", type: "password", backend: "local", makeValue: make, policy: { injectEnv: "1bad" } })).rejects.toThrow(/environment variable/);
    await expect(store.generateSecret({ name: "n", type: "password", backend: "local", makeValue: make, policy: { allowedCommands: [" "] } })).rejects.toThrow(/Command grant/);
    await expect(store.generateSecret({ name: "n", type: "password", backend: "local", makeValue: make, policy: { maxOutputBytes: 0 } })).rejects.toThrow(/maxOutputBytes/);
    await expect(store.generateSecret({ name: "n", type: "password", backend: "local", makeValue: () => "" })).rejects.toThrow(/empty/);
    expect(await store.listHandles()).toHaveLength(0);
  });

  it.skipIf(!onMac)("stores a keychain-backed value through the fake helper", async () => {
    const dbPath = await useFakeKeychain();
    const store = new SecretStore();
    const created = await store.generateSecret({
      name: "keychain generated", type: "password", backend: "keychain", makeValue: () => "keychain-gen-synthetic-value-1"
    });
    expect(created.backend).toBe("keychain");
    expect(await keychainItems(dbPath)).toEqual(["keychain-gen-synthetic-value-1"]);
  });

  it.skipIf(!onMac)("leaves no credential item or handle when validation or the helper fails", async () => {
    const dbPath = await useFakeKeychain();
    const store = new SecretStore();
    await expect(store.generateSecret({
      name: "bad env", type: "password", backend: "keychain", makeValue: () => "never-stored-synthetic-1",
      policy: { injectEnv: "1bad" }
    })).rejects.toThrow();
    expect(await keychainItems(dbPath)).toEqual([]);

    await writeFile(`${dbPath}.fail-set`, "1");
    await expect(store.generateSecret({
      name: "helper fails", type: "password", backend: "keychain", makeValue: () => "never-stored-synthetic-2"
    })).rejects.toThrow();
    expect(await keychainItems(dbPath)).toEqual([]);
    expect(await store.listHandles()).toHaveLength(0);
  });

  // Pre-existing record plus its ledger bytes, so each case can prove nothing else changed.
  async function seededStore() {
    const store = new SecretStore();
    await store.addSecret({
      name: "existing", type: "api-token", value: "rollback-existing-value-0001",
      policy: { injectEnv: "EXISTING_TOKEN", allowedCommands: ["/usr/bin/true"] }
    });
    const ledgerPath = (store as unknown as { storePath: string }).storePath;
    return { store, ledgerPath, ledgerBefore: await readFile(ledgerPath), handlesBefore: JSON.stringify(await store.listHandles()) };
  }

  const generatedValue = "rollback-generated-synthetic-value-9";
  const generateKeychain = (store: SecretStore) => store.generateSecret({
    name: "rolled back", type: "password", backend: "keychain", makeValue: () => generatedValue,
    policy: { injectEnv: "NEW_VALUE", allowedCommands: ["/usr/bin/env"] }
  });

  it.skipIf(!onMac)("removes the credential item when the ledger write fails before commit", async () => {
    const dbPath = await useFakeKeychain();
    const { store, ledgerPath, ledgerBefore, handlesBefore } = await seededStore();
    const writes = vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never)
      .mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    expect(writes).toHaveBeenCalled();
    vi.restoreAllMocks();

    const message = (error as Error).message;
    expect(message).toContain("synthetic ledger write failure");
    expect(message).toContain("credential-store item was removed");
    expect(message).toContain("safe to retry");
    expect(message.includes(generatedValue)).toBe(false);
    expect(await keychainItems(dbPath)).toEqual([]);
    expect(Buffer.compare(await readFile(ledgerPath), ledgerBefore)).toBe(0);
    expect(JSON.stringify(await store.listHandles())).toBe(handlesBefore);
  });

  it.skipIf(!onMac)("keeps the value and handle when a failure comes after the ledger commit", async () => {
    const dbPath = await useFakeKeychain();
    const { store, handlesBefore } = await seededStore();
    const original = (SecretStore.prototype as unknown as Record<string, (...a: unknown[]) => Promise<void>>).writeUnlocked;
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockImplementation((async function (this: unknown, ...args: unknown[]) {
      await original.apply(this, args);
      throw new Error("synthetic post-commit failure");
    }) as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();

    const message = (error as Error).message;
    expect(message).toContain("was saved in the store");
    expect(message).toContain("Do not run generate again");
    expect(message).toContain("synthetic post-commit failure");
    expect(message.includes(generatedValue)).toBe(false);
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
    const handles = await store.listHandles();
    expect(handles).toHaveLength(2);
    expect(handles.filter((h) => h.name === "rolled back")).toHaveLength(1);
    expect(JSON.stringify(handles.filter((h) => h.name === "existing"))).toBe(JSON.stringify(JSON.parse(handlesBefore)));

    // Retry stays consistent: a new, distinct handle and value; the committed one is untouched.
    const retried = await store.generateSecret({ name: "retry", type: "password", backend: "keychain", makeValue: () => "rollback-retry-synthetic-value-7" });
    expect(retried.handle).not.toBe(handles.find((h) => h.name === "rolled back")?.handle);
    expect((await keychainItems(dbPath)).sort()).toEqual([generatedValue, "rollback-retry-synthetic-value-7"].sort());
  });

  it.skipIf(!onMac)("keeps the item when the ledger state cannot be verified", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    const originalRead = (SecretStore.prototype as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>).readUnlocked;
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    vi.spyOn(SecretStore.prototype as never, "readUnlocked" as never)
      .mockImplementationOnce((async function (this: unknown) { return originalRead.call(this); }) as never)
      .mockRejectedValue(new Error("synthetic unreadable ledger") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();

    const message = (error as Error).message;
    expect(message).toContain("could not prove");
    expect(message).not.toMatch(/remove (that|the) item|delete that item/);
    expect(message).toContain("com.s-gw.test.generate");
    expect(message.includes(generatedValue)).toBe(false);
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("removes an item a helper stored before reporting failure", async () => {
    const dbPath = await useFakeKeychain();
    const { store, ledgerPath, ledgerBefore, handlesBefore } = await seededStore();
    await writeFile(`${dbPath}.fail-after-set`, "1");
    const error = await generateKeychain(store).catch((e: Error) => e);
    expect(error).toBeInstanceOf(Error);
    const message = (error as Error).message;
    expect(message).toContain("partial write of [redacted]");
    expect(message.includes(generatedValue)).toBe(false);
    expect(((error as Error).cause as Error).message.includes(generatedValue)).toBe(false);
    expect(await readFile(`${dbPath}.last-value`, "utf8")).toBe(generatedValue);
    expect(await keychainItems(dbPath)).toEqual([]);
    expect(Buffer.compare(await readFile(ledgerPath), ledgerBefore)).toBe(0);
    expect(JSON.stringify(await store.listHandles())).toBe(handlesBefore);
  });

  it.skipIf(!onMac)("keeps the value when a recovery checkpoint was published before the ledger rename", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    // The checkpoint and pending control state are written before the pre-write backup, so a
    // read-only backups directory fails the write after publication and before the ledger rename.
    const backups = path.join(tmpHome, "backups");
    await mkdir(backups, { recursive: true });
    await chmod(backups, 0o500);
    let error: Error;
    try {
      error = await generateKeychain(store).then(() => new Error("unexpected success"), (e: Error) => e);
    } finally {
      await chmod(backups, 0o700);
    }

    const message = error.message;
    expect(message).toContain("A recovery copy names");
    expect(message).toContain("was kept");
    expect(message.includes(generatedValue)).toBe(false);
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);

    // Whether recovery restores the handle or not, the value was never deleted from under it.
    const reopened = new SecretStore();
    const handles = await reopened.listHandles();
    const restored = handles.find((h) => h.name === "rolled back");
    if (restored) {
      expect(await keychainItems(dbPath)).toEqual([generatedValue]);
    }
    expect(handles.some((h) => h.name === "existing")).toBe(true);
  });

  it.skipIf(!onMac)("reports the exact leftover item, without the value, when the rollback itself fails", async () => {
    const dbPath = await useFakeKeychain();
    const { store, handlesBefore } = await seededStore();
    await writeFile(`${dbPath}.fail-delete`, "1");
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never)
      .mockRejectedValue(new Error(`synthetic ledger failure echoing ${generatedValue}`) as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();

    const message = (error as Error).message;
    expect(message).toContain("could not be removed");
    expect(message).toContain("com.s-gw.test.generate");
    expect(message).toContain("No handle was saved");
    expect(message).toContain("[redacted]");
    expect(message.includes(generatedValue)).toBe(false);
    expect((error as Error).cause).toBeInstanceOf(Error);
    expect(((error as Error).cause as Error).message.includes(generatedValue)).toBe(false);
    expect(JSON.stringify(await store.listHandles())).toBe(handlesBefore);
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  // Writes a recovery candidate that names the handle just before the ledger write fails.
  function failAfterPublishing(candidatePath: (store: unknown) => Promise<void>) {
    return vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockImplementation((async (store: unknown) => {
      await candidatePath(store);
      throw new Error("synthetic ledger write failure");
    }) as never);
  }

  it.skipIf(!onMac)("keeps the value when a manual export directory names the handle", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    failAfterPublishing(async (draft) => {
      await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
      await writeFile(path.join(tmpHome, "backups", "manual", "export.json"), JSON.stringify(draft));
    });
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("A recovery copy names");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("treats an oversized or unreadable recovery candidate as uncertainty and keeps the value", async () => {
    for (const make of [
      async () => {
        await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
        const huge = await open(path.join(tmpHome, "backups", "manual", "huge.json"), "w");
        await huge.truncate(1024 * 1024 * 1024 + 1); // sparse, no real disk use
        await huge.close();
      },
      async () => {
        // A FIFO must be refused from its own descriptor without blocking the open.
        await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
        execFileSync("mkfifo", [path.join(tmpHome, "backups", "manual", "pipe.json")]);
      },
      async () => {
        await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
        await symlink("/nonexistent-target", path.join(tmpHome, "backups", "manual", "odd.json"));
      },
      async () => {
        const dir = path.join(tmpHome, "backups", "manual");
        await mkdir(dir, { recursive: true });
        await chmod(dir, 0o000);
      }
    ]) {
      const dbPath = await useFakeKeychain();
      const { store } = await seededStore();
      await make();
      vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
      const error = await generateKeychain(store).catch((e: Error) => e);
      vi.restoreAllMocks();
      await chmod(path.join(tmpHome, "backups", "manual"), 0o700).catch(() => undefined);
      const message = (error as Error).message;
      expect(message).toContain("could not prove");
      expect(message.includes(generatedValue)).toBe(false);
      expect(await keychainItems(dbPath)).toEqual([generatedValue]);
      await rm(tmpHome, { recursive: true, force: true });
      await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
      await mkdir(tmpHome, { recursive: true });
    }
  });

  it.skipIf(!onMac)("keeps the value when a candidate names the handle with JSON escapes", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    failAfterPublishing(async (draft) => {
      const raw = JSON.stringify(draft);
      const handle = (draft as { secrets: Array<{ handle: string; name: string }> }).secrets.find((x) => x.name === "rolled back")!.handle;
      const escaped = [...handle].map((ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`).join("");
      expect(raw).toContain(handle);
      await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
      await writeFile(path.join(tmpHome, "backups", "manual", "escaped.json"), raw.split(handle).join(escaped));
    });
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("A recovery copy names");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("keeps the value when a manual head.json is actually a ledger naming the handle", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    failAfterPublishing(async (draft) => {
      await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
      await writeFile(path.join(tmpHome, "backups", "manual", "head.json"), JSON.stringify(draft));
    });
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("A recovery copy names");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("does not exempt a pointer-shaped head.json outside the authoritative path", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
    await writeFile(path.join(tmpHome, "backups", "manual", "head.json"),
      JSON.stringify({ version: 1, checkpoint: "checkpoint-x.json", fingerprint: "b".repeat(64) }));
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("could not prove");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  // Rewrites the genuine external head.json (after the store has made it) and fails a generate.
  async function generateWithHead(rewrite: (pointer: Record<string, string>, dir: string) => Promise<string | undefined>) {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    const external = path.join(`${tmpHome}-recovery`, "control-plane");
    const namespace = (await readdir(external))[0];
    const dir = path.join(external, namespace);
    const headPath = path.join(dir, "head.json");
    const pointer = JSON.parse(await readFile(headPath, "utf8"));
    const replacement = await rewrite(pointer, dir);
    if (replacement !== undefined) await writeFile(headPath, replacement);
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    return { message: (error as Error).message, items: await keychainItems(dbPath) };
  }

  it.skipIf(!onMac)("ignores only a verified genuine head pointer", async () => {
    const out = await generateWithHead(async () => undefined);
    expect(out.message).toContain("credential-store item was removed");
    expect(out.items).toEqual([]);
  });

  it.skipIf(!onMac)("keeps the value for a malformed or mismatched head pointer", async () => {
    const cases: Array<(p: Record<string, string>) => string> = [
      (p) => JSON.stringify({ ...p, checkpoint: "" }),
      (p) => JSON.stringify({ ...p, checkpoint: "not-a-checkpoint.json" }),
      (p) => JSON.stringify({ ...p, fingerprint: "c".repeat(64) }),
      (p) => JSON.stringify({ ...p, checkpoint: "checkpoint-0000000000001-x-" + "d".repeat(64) + ".json" })
    ];

    for (const make of cases) {
      const out = await generateWithHead(async (pointer) => make(pointer));
      expect(out.message).toContain("could not prove");
      expect(out.items).toEqual([generatedValue]);
      await rm(tmpHome, { recursive: true, force: true });
      await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
      await mkdir(tmpHome, { recursive: true });
    }
  });

  it.skipIf(!onMac)("keeps the value when the named checkpoint's contents do not match its fingerprint", async () => {
    const out = await generateWithHead(async (pointer, dir) => {
      const fake = `checkpoint-0000000000002-forged-${"e".repeat(64)}.json`;
      await writeFile(path.join(dir, fake), await readFile(path.join(dir, pointer.checkpoint)));
      return JSON.stringify({ version: 1, checkpoint: fake, fingerprint: "e".repeat(64) });
    });
    expect(out.message).toContain("could not prove");
    expect(out.items).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("checks a valid ledger placed at the exact external head path", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    const external = path.join(`${tmpHome}-recovery`, "control-plane");
    const headPath = path.join(external, (await readdir(external))[0], "head.json");
    failAfterPublishing(async (draft) => {
      await writeFile(headPath, JSON.stringify(draft));
    });
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("A recovery copy names");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it.skipIf(!onMac)("the real external head pointer has the pointer-only shape and does not block cleanup", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    const recovery = `${tmpHome}-recovery`;
    const heads: string[] = [];
    const walk = async (dir: string): Promise<void> => {
      for (const entry of await readdir(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) await walk(full);
        else if (entry.name === "head.json") heads.push(full);
      }
    };
    await walk(recovery);
    expect(heads).toHaveLength(1);
    const pointer = JSON.parse(await readFile(heads[0], "utf8"));
    expect(Object.keys(pointer).sort()).toEqual(["checkpoint", "fingerprint", "version"]);

    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("credential-store item was removed");
    expect(await keychainItems(dbPath)).toEqual([]);
  });

  it.skipIf(!onMac)("cleans up when every candidate parses and none names the handle, ignoring a stale pending marker", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
    await writeFile(path.join(tmpHome, "backups", "manual", "unrelated.json"), await readFile((store as unknown as { storePath: string }).storePath));
    await writeFile(path.join(tmpHome, ".store-control.pending.json"), JSON.stringify({
      version: 1, nextFingerprint: "a".repeat(64), createdAt: new Date().toISOString()
    }));
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    const message = (error as Error).message;
    expect(message).toContain("credential-store item was removed");
    expect(message).not.toContain("recovery copy");
    expect(await keychainItems(dbPath)).toEqual([]);
  });

  it.skipIf(!onMac)("keeps the value when a candidate cannot be parsed", async () => {
    const dbPath = await useFakeKeychain();
    const { store } = await seededStore();
    await mkdir(path.join(tmpHome, "backups", "manual"), { recursive: true });
    await writeFile(path.join(tmpHome, "backups", "manual", "garbled.json"), "{ not json");
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    const error = await generateKeychain(store).catch((e: Error) => e);
    vi.restoreAllMocks();
    expect((error as Error).message).toContain("could not prove");
    expect(await keychainItems(dbPath)).toEqual([generatedValue]);
  });

  it("reports commit-aware outcomes for the local backend", async () => {
    const { store } = await seededStore();
    const local = () => store.generateSecret({ name: "local gen", type: "password", backend: "local", makeValue: () => generatedValue });

    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    let message = ((await local().catch((e: Error) => e)) as Error).message;
    vi.restoreAllMocks();
    expect(message).toContain("Nothing was stored; it is safe to retry");
    expect(message.includes(generatedValue)).toBe(false);

    // Unknown ledger state (unreadable after the failure): no retry-by-status advice, no removal advice.
    const originalRead = (SecretStore.prototype as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>).readUnlocked;
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockRejectedValue(new Error("synthetic ledger write failure") as never);
    vi.spyOn(SecretStore.prototype as never, "readUnlocked" as never)
      .mockImplementationOnce((async function (this: unknown) { return originalRead.call(this); }) as never)
      .mockRejectedValue(new Error("synthetic unreadable ledger") as never);
    message = ((await local().catch((e: Error) => e)) as Error).message;
    vi.restoreAllMocks();
    expect(message).toContain("could not prove");
    expect(message).toContain("Verify the authoritative store state");
    expect(message).not.toMatch(/ready|remove|delete/);

    const original = (SecretStore.prototype as unknown as Record<string, (...a: unknown[]) => Promise<void>>).writeUnlocked;
    vi.spyOn(SecretStore.prototype as never, "writeUnlocked" as never).mockImplementation((async function (this: unknown, ...args: unknown[]) {
      await original.apply(this, args);
      throw new Error(`synthetic post-commit failure echoing ${generatedValue}`);
    }) as never);
    message = ((await local().catch((e: Error) => e)) as Error).message;
    vi.restoreAllMocks();
    expect(message).toContain("was saved in the store");
    expect(message).toContain("Do not run generate again");
    expect(message.includes(generatedValue)).toBe(false);
    expect((await store.listHandles()).filter((h) => h.name === "local gen")).toHaveLength(1);
  });
});

describe("recovery candidate read consistency", () => {
  const identityOf = async (file: string) => {
    const info = await lstat(file);
    return { dev: Number(info.dev), ino: Number(info.ino), mtimeMs: Number(info.mtimeMs) };
  };
  async function withCandidate(run: (dir: string, file: string, seen: Awaited<ReturnType<typeof identityOf>>) => Promise<void>) {
    const dir = await mkdtemp(path.join(os.tmpdir(), "sgw-cand-"));
    try {
      const file = path.join(dir, "candidate.json");
      await writeFile(file, "{}");
      await run(dir, file, await identityOf(file));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  it("reads the file the inventory listed", async () => {
    await withCandidate(async (_dir, file, seen) => {
      expect(await readRecoveryCandidate(file, seen)).toBe("{}");
    });
  });

  it("treats a path replaced after the inventory as uncertain, whether by another file or a symlink", async () => {
    await withCandidate(async (dir, file, seen) => {
      const other = path.join(dir, "other.json");
      await writeFile(other, "{}");
      await rename(other, file);
      await expect(readRecoveryCandidate(file, seen)).rejects.toThrow(/not the file the inventory listed/);
    });
    await withCandidate(async (dir, file, seen) => {
      const target = path.join(dir, "target.json");
      await writeFile(target, "{}");
      await rm(file);
      await symlink(target, file);
      await expect(readRecoveryCandidate(file, seen)).rejects.toThrow();
    });
  });

  it("treats a file rewritten after the inventory as uncertain", async () => {
    await withCandidate(async (_dir, file, seen) => {
      const later = new Date(Date.now() + 60_000);
      await utimes(file, later, later);
      await expect(readRecoveryCandidate(file, seen)).rejects.toThrow(/not the file the inventory listed/);
    });
  });
});
