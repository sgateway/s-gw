import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildEnvCommandAction } from "../src/gateway.js";
import { SecretStore } from "../src/store.js";

let tmpHome = "";
const hour = 60 * 60 * 1000;

beforeEach(async () => {
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-settle-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "settle test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_DISABLE_ONEPASSWORD_BACKUP = "1";
  process.env.SGW_LOGIN_SESSION_ID = "settle-login";
});

afterEach(async () => {
  delete process.env.SGW_HOME;
  delete process.env.SGW_RECOVERY_HOME;
  delete process.env.SGW_MASTER_PASSPHRASE;
  delete process.env.SGW_DISABLE_KEYCHAIN;
  delete process.env.SGW_DISABLE_ONEPASSWORD_BACKUP;
  delete process.env.SGW_LOGIN_SESSION_ID;
  if (tmpHome) {
    await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  }
});

async function addWebexToken(store: SecretStore, name: string) {
  return store.addSecret({
    name,
    type: "api-token",
    value: `webex-${name}-token-1234567890abcdef`,
    policy: { injectEnv: "WEBEX_MCP_TOKEN", allowedCommands: [process.execPath] }
  });
}

// Mirrors the webex-operation list calls: same script, fresh args every time.
function listAction(n: number) {
  return buildEnvCommandAction({
    command: process.execPath,
    args: ["-e", "0", "list", `room-${n}`, `digest-${n}`],
    injectEnv: "WEBEX_MCP_TOKEN"
  });
}

function ask(store: SecretStore, handle: string, n: number, agentName: string) {
  return store.createRequest(handle, listAction(n), `${agentName} Webex Messaging: list`, { agentName });
}

async function backdate(requestId: string, agoMs: number, fields: string[]): Promise<void> {
  const storePath = path.join(tmpHome, "store.json");
  const raw = JSON.parse(await readFile(storePath, "utf8"));
  const request = raw.requests.find((item: { id: string }) => item.id === requestId);
  const stamp = new Date(Date.now() - agoMs).toISOString();
  for (const field of fields) {
    request[field] = stamp;
  }
  await writeFile(storePath, `${JSON.stringify(raw, null, 2)}\n`);
}

describe("settling pending requests after a reusable approval", () => {
  it("approves the other pending requests an 'always allow this request scope' policy covers", async () => {
    const store = new SecretStore();
    const covered = await addWebexToken(store, "covered");
    const other = await addWebexToken(store, "other");

    const clicked = await ask(store, covered.handle, 1, "Claude");
    const sameScopeA = await ask(store, covered.handle, 2, "Claude");
    const sameScopeB = await ask(store, covered.handle, 3, "Claude");
    const cursorAsk = await ask(store, covered.handle, 4, "Cursor");
    const otherHandle = await ask(store, other.handle, 5, "Claude");
    const stale = await ask(store, covered.handle, 6, "Claude");
    await backdate(stale.id, 30 * hour, ["createdAt", "updatedAt"]);

    const result = await store.approveRequestWithScopedPolicy(clicked.id);
    expect(result.created).toBe(true);
    expect(result.settled.map((item) => item.id).sort()).toEqual([sameScopeA.id, sameScopeB.id].sort());

    for (const id of [sameScopeA.id, sameScopeB.id]) {
      const request = await store.getRequest(id);
      expect(request.state).toBe("approved");
      expect(request.approvalSource).toBe("policy");
      expect(request.approvalPolicyRuleId).toBe(result.rule.id);
    }

    // The policy is scoped to Claude on this handle, so these stay with the operator.
    expect((await store.getRequest(cursorAsk.id)).state).toBe("pending");
    expect((await store.getRequest(otherHandle.id)).state).toBe("pending");
    // Expired requests are not approved after the fact.
    const staleAfter = await store.getRequest(stale.id);
    expect(staleAfter.state).toBe("failed");
    expect(staleAfter.approvedAt).toBeUndefined();

    const audit = await store.auditLog();
    const settledEvents = audit.filter((event) => event.type === "request.approved_by_policy" && event.requestId !== clicked.id);
    expect(settledEvents.map((event) => event.requestId).sort()).toEqual([sameScopeA.id, sameScopeB.id].sort());
  });

  it("settles a pending request covered by an all-agents grant but not by a this-agent grant", async () => {
    const store = new SecretStore();
    const token = await addWebexToken(store, "grant");

    const claudeAsk = await ask(store, token.handle, 7, "Claude");
    const cursorAsk = await ask(store, token.handle, 7, "Cursor");
    const codexAsk = await ask(store, token.handle, 8, "Codex");
    const codexSame = await ask(store, token.handle, 7, "Codex");
    expect(cursorAsk.state).toBe("pending");

    await store.approveRequest(claudeAsk.id, { mode: "timed-session", durationMs: hour, agentScope: "same-agent" });
    expect((await store.getRequest(cursorAsk.id)).state).toBe("pending");

    await store.approveRequest(cursorAsk.id, { mode: "login-session", agentScope: "any-agent" });
    const settled = await store.getRequest(codexSame.id);
    expect(settled.state).toBe("approved");
    expect(settled.approvalSource).toBe("grant");
    expect(settled.approvalGrantId).toBe((await store.getRequest(cursorAsk.id)).approvalGrantId);
    // Different arguments are a different action, so the grant does not cover it.
    expect((await store.getRequest(codexAsk.id)).state).toBe("pending");

    const audit = await store.auditLog();
    expect(audit.some((event) => event.type === "request.auto_approved" && event.requestId === codexSame.id)).toBe(true);
  });

  it("leaves other pending requests alone after a one-time approval", async () => {
    const store = new SecretStore();
    const token = await addWebexToken(store, "once");
    const first = await ask(store, token.handle, 9, "Claude");
    const second = await ask(store, token.handle, 9, "Cursor");

    await store.approveRequest(first.id, { mode: "per-transaction" });
    expect((await store.getRequest(second.id)).state).toBe("pending");
  });
});

describe("pending request expiry in request feeds", () => {
  it("drops pending requests older than the default TTL from listRequests and keeps the audit history", async () => {
    const store = new SecretStore();
    const token = await addWebexToken(store, "ttl");
    const old = await ask(store, token.handle, 10, "Claude");
    const fresh = await ask(store, token.handle, 11, "Claude");
    const approved = await ask(store, token.handle, 12, "Claude");
    await store.approveRequest(approved.id);
    await backdate(old.id, 270 * hour, ["createdAt", "updatedAt"]);
    await backdate(fresh.id, 23 * hour, ["createdAt", "updatedAt"]);
    await backdate(approved.id, 2 * hour, ["createdAt", "approvedAt"]);
    const auditBefore = (await store.auditLog()).length;

    const pending = await store.listRequests({ state: "pending" });
    expect(pending.map((item) => item.id)).toEqual([fresh.id]);

    const expired = await store.getRequest(old.id);
    expect(expired.state).toBe("failed");
    expect(expired.error).toMatch(/expired before approval/i);
    // Approved requests are left for an explicit cleanup.
    expect((await store.getRequest(approved.id)).state).toBe("approved");

    const audit = await store.auditLog();
    expect(audit.length).toBe(auditBefore + 1);
    expect(audit.some((event) => event.type === "request.created" && event.requestId === old.id)).toBe(true);
    expect(audit.at(-1)?.type).toBe("request.expired");
  });
});
