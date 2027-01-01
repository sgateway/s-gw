import { chmod, copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { readOnePasswordReference, listOnePasswordSecretReferences } from "../src/onepassword.js";
import { SecretStore } from "../src/store.js";
import { buildEnvCommandAction } from "../src/gateway.js";
import { executeApprovedRequest } from "../src/executor.js";

let dir = "";
let oldOptions: string | undefined;
const secret = "madeup-é-€-🔐-end";

beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), "sgw-op-stream-"));
  const fake = path.join(dir, process.platform === "win32" ? "op.exe" : "op");
  await copyFile(process.execPath, fake);
  await chmod(fake, 0o755);
  const preload = path.join(dir, "fake.cjs");
  await writeFile(preload, `
const fs = require('node:fs');
if (fs.realpathSync(process.execPath) === fs.realpathSync(${JSON.stringify(fake)})) {
const args = [require('node:path').basename(process.argv[1] || ''), ...process.argv.slice(2)];
const log = process.env.OP_LOG;
if (log) fs.appendFileSync(log, 'x');
if (process.env.OP_FAIL_CODE) {
  fs.writeSync(1, Buffer.from(process.env.OP_BYTES || '', 'base64'));
  fs.writeSync(2, Buffer.from(process.env.OP_STDERR || '', 'base64'));
  process.exit(Number(process.env.OP_FAIL_CODE));
}
let output;
if (process.env.OP_ERROR) output = Buffer.from(process.env.OP_BYTES, 'base64');
else if (args[0] === 'item' && args[1] === 'list') output = JSON.stringify([{id:'item',title:'é-€-🔐'}, ...Array.from({length:1000},(_,i)=>({id:'other'+i,title:'Other '+i}))]);
else if (args[0] === 'item' && args[1] === 'get') output = JSON.stringify({id:'item',title:'é-€-🔐',fields:Array.from({length:1000},(_,i)=>({id:'p'+i,label:'password '+i,type:'CONCEALED',reference:'op://Example/é-€-🔐/p'+i}))});
else if (process.env.OP_LARGE) output = 'x' + 'é'.repeat(34000) + '\\n';
else output = Buffer.from(process.env.OP_BYTES, 'base64');
const b = Buffer.isBuffer(output) ? output : Buffer.from(output);
const split = Number(process.env.OP_SPLIT || 0);
const fd = process.env.OP_ERROR ? 2 : 1;
function writeAll(bytes) {
  let offset = 0;
  while (offset < bytes.length) {
    try { offset += fs.writeSync(fd, bytes, offset); }
    catch (error) { if (error.code !== 'EAGAIN') throw error; }
  }
}
if (split > 0 && split < b.length) {
  writeAll(b.subarray(0, split));
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  writeAll(b.subarray(split));
  process.exit(process.env.OP_ERROR ? 1 : 0);
} else { writeAll(b); process.exit(process.env.OP_ERROR ? 1 : 0); }
}
`);
  oldOptions = process.env.NODE_OPTIONS;
  process.env.NODE_OPTIONS = `--require=${JSON.stringify(preload)}`;
  process.env.SGW_OP_CLI = fake;
});

afterEach(async () => {
  for (const key of ["SGW_OP_CLI", "OP_BYTES", "OP_SPLIT", "OP_ERROR", "OP_LARGE", "OP_LOG", "OP_FAIL_CODE", "OP_STDERR", "SGW_MASTER_PASSPHRASE"]) delete process.env[key];
  if (oldOptions === undefined) delete process.env.NODE_OPTIONS;
  else process.env.NODE_OPTIONS = oldOptions;
  await rm(dir, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
});

it("reads every split within two, three and four byte characters", async () => {
  const bytes = Buffer.from(secret + "\n");
  process.env.OP_BYTES = bytes.toString("base64");
  for (const char of ["é", "€", "🔐"]) {
    const charBytes = Buffer.from(char);
    const start = bytes.indexOf(charBytes);
    for (let offset = 1; offset < charBytes.length; offset++) {
      process.env.OP_SPLIT = String(start + offset);
      expect(await readOnePasswordReference("op://Example/item/field")).toBe(secret);
    }
  }
});

it("reads large values and preserves line endings and invalid trailing bytes", async () => {
  process.env.OP_LARGE = "1";
  expect((await readOnePasswordReference("op://Example/item/field")) === "x" + "é".repeat(34000)).toBe(true);
  delete process.env.OP_LARGE;
  for (const bytes of [Buffer.from("plain\r\n"), Buffer.from("plain\n\n"), Buffer.from([0x61, 0xe2, 0x82])]) {
    process.env.OP_BYTES = bytes.toString("base64");
    expect(await readOnePasswordReference("op://Example/item/field")).toBe(bytes.toString("utf8").replace(/\r?\n$/, ""));
  }
});

it("decodes a split incomplete character at end of output", async () => {
  process.env.OP_BYTES = Buffer.from([0x61, 0xe2, 0x82]).toString("base64");
  process.env.OP_SPLIT = "2";
  expect(await readOnePasswordReference("op://Example/item/field")).toBe("a�");
});

it("reads large item JSON with split characters", async () => {
  const bytes = Buffer.from(JSON.stringify([{ id: "item", title: "é-€-🔐" }]));
  process.env.OP_SPLIT = String(bytes.indexOf(Buffer.from("€")) + 1);
  const refs = await listOnePasswordSecretReferences("Example", ["é-€-🔐"]);
  expect(refs).toHaveLength(1000);
  expect(refs.every((ref) => ref.itemTitle === "é-€-🔐" && ref.reference.includes("é-€-🔐"))).toBe(true);
});

it("reads split error text", async () => {
  const bytes = Buffer.from(secret);
  process.env.OP_BYTES = bytes.toString("base64");
  process.env.OP_SPLIT = String(bytes.indexOf(Buffer.from("🔐")) + 2);
  process.env.OP_ERROR = "1";
  await expect(readOnePasswordReference("op://Example/item/field")).rejects.toThrow(`1Password read failed: ${secret}`);
  await expect(listOnePasswordSecretReferences("Example")).rejects.toThrow(`1Password command failed: ${secret}`);
});

it.each([
  ["no explanation", "", " exited with code 4. Its output is not shown because it can hold the secret value."],
  ["a blank explanation", "  \n", " exited with code 4. Its output is not shown because it can hold the secret value."],
  ["the same text twice", `${secret}\n`, " exited with code 4. Its output is not shown because it can hold the secret value."],
  ["an explanation around it", `[ERROR] stopped at ${secret}: connection closed\n`, "[ERROR] stopped at [1Password value]: connection closed"],
  ["a separate explanation", "[ERROR] connection closed\n", "[ERROR] connection closed"]
])("reports a failed read with %s", async (name, stderr, detail) => {
  process.env.SGW_MASTER_PASSPHRASE = "test passphrase";
  process.env.OP_FAIL_CODE = "4";
  process.env.OP_BYTES = Buffer.from(`${secret}\n`).toString("base64");
  process.env.OP_STDERR = Buffer.from(stderr).toString("base64");
  const store = new SecretStore();
  const rec = await store.addOnePasswordReference({ name: `failed ${name}`, type: "credential", reference: `op://Example/${name}/field`, policy: { injectEnv: "SGW_T", allowedCommands: [process.execPath] } });
  const req = await store.createRequest(rec.handle, buildEnvCommandAction({ command: process.execPath, args: ["-e", "0"], injectEnv: "SGW_T" }), "test");
  await store.approveRequest(req.id);
  const failure = await executeApprovedRequest(store, req.id, { engine: "typescript" }).then(() => "no error", (error: Error) => error.message);
  expect(failure.startsWith("1Password read failed: ") && failure.endsWith(detail)).toBe(true);
  expect(failure.includes(secret)).toBe(false);
  expect((await store.getRequest(req.id)).error === failure).toBe(true);
  const audit = (await store.read()).audit.filter((entry) => entry.requestId === req.id);
  expect(audit.some((entry) => entry.message.endsWith(failure))).toBe(true);
  expect(JSON.stringify(audit).includes(secret)).toBe(false);
});

it("keeps the error text of a failed read that printed no value", async () => {
  process.env.OP_FAIL_CODE = "6";
  process.env.OP_STDERR = Buffer.from("[ERROR] not signed in\n").toString("base64");
  await expect(readOnePasswordReference("op://Example/item/field")).rejects.toThrow(/^1Password read failed: \[ERROR\] not signed in$/);
  delete process.env.OP_STDERR;
  await expect(readOnePasswordReference("op://Example/item/field")).rejects.toThrow(/ read failed\.$/);
});

it("caches the correct value for a reusable approval", async () => {
  process.env.SGW_MASTER_PASSPHRASE = "test passphrase";
  process.env.OP_LOG = path.join(dir, "calls");
  const bytes = Buffer.from(secret + "\n");
  process.env.OP_BYTES = bytes.toString("base64");
  process.env.OP_SPLIT = String(bytes.indexOf(Buffer.from("🔐")) + 2);
  const store = new SecretStore();
  const rec = await store.addOnePasswordReference({ name: "test", type: "credential", reference: "op://Example/item/field", policy: { injectEnv: "SGW_T", allowedCommands: [process.execPath] } });
  for (let i = 0; i < 2; i++) {
    const req = await store.createRequest(rec.handle, buildEnvCommandAction({ command: process.execPath, args: ["-e", `process.exit(process.env.SGW_T===${JSON.stringify(secret)}?0:9)`], injectEnv: "SGW_T" }), "test");
    if (req.state !== "approved") await store.approveRequest(req.id, { mode: "always" });
    const result = await executeApprovedRequest(store, req.id, { engine: "typescript" });
    expect(result.exitCode).toBe(0);
  }
  expect(await readFile(process.env.OP_LOG!, "utf8")).toBe("x");
});
