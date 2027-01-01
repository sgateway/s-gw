import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildHttpRequestAction, SGW_HTTP_COMMAND } from "../src/http-action.js";
import { buildSshSessionAction, SGW_SSH_SESSION_COMMAND } from "../src/ssh.js";
import { SecretStore } from "../src/store.js";

let home = "";
let prev: NodeJS.ProcessEnv;
const env = { SGW_DISABLE_PROCESS_AGENT_DETECTION: "1" };
const guess = { env };
const known = { agentName: "Cursor", env };
beforeEach(async () => {
  prev = { ...process.env };
  home = await mkdtemp(path.join(os.tmpdir(), "pr193-probe-"));
  Object.assign(process.env, { HOME: home, SGW_HOME: home, SGW_RECOVERY_HOME: `${home}-recovery`, SGW_MASTER_PASSPHRASE: "synthetic", SGW_DISABLE_KEYCHAIN: "1", SGW_DISABLE_ONEPASSWORD_BACKUP: "1", SGW_LOGIN_SESSION_ID: "synthetic-session" });
});
afterEach(async () => {
  process.env = prev;
  await rm(home, { recursive: true, force: true });
  await rm(`${home}-recovery`, { recursive: true, force: true });
});
async function fx(kind: "http" | "ssh") {
  const store = new SecretStore();
  const secret = await store.addSecret({ name: `synthetic ${kind}`, type: kind === "http" ? "api-token" : "private-key", value: "synthetic-only-value-123456789",
    policy: { injectEnv: "SYNTHETIC", allowedCommands: [kind === "http" ? SGW_HTTP_COMMAND : SGW_SSH_SESSION_COMMAND], allowedDestinations: ["example.invalid:443"] } });
  const action = kind === "http"
    ? { ...buildHttpRequestAction({ url: "https://example.invalid/", method: "GET", headers: {}, auth: { kind: "bearer" } } as any, 30_000, "SYNTHETIC"), workingDir: process.cwd() }
    : { ...buildSshSessionAction({ target: "fixture@example.invalid", injectEnv: "SYNTHETIC", workingDir: process.cwd() }), owned: true };
  return { store, secret, action };
}
async function runs(store: SecretStore, id: string) {
  expect((await store.claimApprovedRequest(id)).state).toBe("executing");
  await store.assertOwnedRequestAuthorized(id);
}
describe.each(["http", "ssh"] as const)("%s running check after a guessed-name approval", (kind) => {
  it("keeps the person-approved rule when another allow takes precedence before claim", async () => {
    const { store, secret, action } = await fx(kind);
    const request = await store.createRequest(secret.handle, action, "Cursor job", guess);
    expect(request.state).toBe("pending");
    const approved = await store.approveRequestWithScopedPolicy(request.id);
    await store.addApprovalPolicyRule({ name: "new allow", decision: "allow", priority: 0, conditions: { handles: [secret.handle], agents: ["Cursor"], actionKinds: [action.kind] } });
    expect(approved.request.approvalDecision).toBe("operator");
    await runs(store, request.id);
  });
  it("P0 control: generic allow alone", async () => {
    const { store, secret, action } = await fx(kind);
    await store.addApprovalPolicyRule({ name: "generic", decision: "allow", priority: 2, conditions: { handles: [secret.handle], actionKinds: [action.kind] } });
    await runs(store, (await store.createRequest(secret.handle, action, "Cursor job", guess)).id);
  });
  it("P1 generic allow below a named allow", async () => {
    const { store, secret, action } = await fx(kind);
    await store.addApprovalPolicyRule({ name: "named", decision: "allow", priority: 1, conditions: { handles: [secret.handle], agents: ["Cursor"], actionKinds: [action.kind] } });
    await store.addApprovalPolicyRule({ name: "generic", decision: "allow", priority: 2, conditions: { handles: [secret.handle], actionKinds: [action.kind] } });
    const r = await store.createRequest(secret.handle, action, "Cursor job", guess);
    expect(r.state).toBe("approved");
    await runs(store, r.id);
  });
  it("P2 automatic any-agent grant behind a same-agent grant", async () => {
    const { store, secret, action } = await fx(kind);
    await store.approveRequest((await store.createRequest(secret.handle, action, "x", known)).id, { mode: "always", agentScope: "same-agent" });
    const other = await store.createRequest(secret.handle, action, "x", { agentName: "Gemini", env });
    await store.approveRequest(other.id, { mode: "always", agentScope: "any-agent" });
    const r = await store.createRequest(secret.handle, action, "Cursor job", guess);
    expect(r.state).toBe("approved");
    await runs(store, r.id);
  });
  it("P3 person approves guessed request, any-agent, same-agent grant exists", async () => {
    const { store, secret, action } = await fx(kind);
    await store.approveRequest((await store.createRequest(secret.handle, action, "x", known)).id, { mode: "always", agentScope: "same-agent" });
    const r = await store.createRequest(secret.handle, action, "Cursor job", guess);
    expect(r.state).toBe("pending");
    await store.approveRequest(r.id, { mode: "always", agentScope: "any-agent" });
    await runs(store, r.id);
  });
  it("P4 person approves guessed request for a timed session, always same-agent grant exists", async () => {
    const { store, secret, action } = await fx(kind);
    await store.approveRequest((await store.createRequest(secret.handle, action, "x", known)).id, { mode: "always", agentScope: "same-agent" });
    const r = await store.createRequest(secret.handle, action, "Cursor job", guess);
    expect(r.state).toBe("pending");
    await store.approveRequest(r.id, { mode: "timed-session", durationMs: 3_600_000, agentScope: "same-agent" });
    await runs(store, r.id);
  });
});
