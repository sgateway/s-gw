import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SecretStore } from "../src/store.js";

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
} else if (cmd === "delete") { const all = read(); delete all[key]; fs.writeFileSync(db, JSON.stringify(all)); }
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
});
