import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { requestAgentIdentity } from "../src/agent-context.js";
import { matchingBrowserEnrollmentRule, type BrowserEnrollmentRule } from "../src/browser-enrollment.js";
import { buildEnvCommandAction } from "../src/gateway.js";
import { buildHttpRequestAction, SGW_HTTP_COMMAND } from "../src/http-action.js";
import { buildSshSessionAction, SGW_SSH_SESSION_COMMAND } from "../src/ssh.js";
import { SecretStore } from "../src/store.js";

let home = "";
let previousEnv: NodeJS.ProcessEnv;
const workDir = process.cwd();
const isolated = { SGW_DISABLE_PROCESS_AGENT_DETECTION: "1" };
const reasonContext = { env: isolated };

beforeEach(async () => {
  previousEnv = { ...process.env };
  home = await mkdtemp(path.join(os.tmpdir(), "sgw-agent-attribution-"));
  process.env.HOME = home;
  process.env.SGW_HOME = home;
  process.env.SGW_RECOVERY_HOME = `${home}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "synthetic test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_DISABLE_ONEPASSWORD_BACKUP = "1";
  process.env.SGW_LOGIN_SESSION_ID = "synthetic-session";
});

afterEach(async () => {
  process.env = previousEnv;
  await rm(home, { recursive: true, force: true });
  await rm(`${home}-recovery`, { recursive: true, force: true });
});

async function fixture() {
  const store = new SecretStore();
  const secret = await store.addSecret({
    name: "synthetic attribution fixture", type: "api-token", value: "synthetic-only-value-123456789",
    policy: { injectEnv: "SYNTHETIC", allowedCommands: [process.execPath] }
  });
  const action = buildEnvCommandAction({ command: process.execPath, args: ["-e", "0"], injectEnv: "SYNTHETIC", workingDir: workDir });
  return { store, secret, action };
}

async function addRule(store: SecretStore, handle: string, decision: "allow" | "ask" | "deny", agents?: string[]) {
  return store.addApprovalPolicyRule({ name: `synthetic ${decision}`, decision, conditions: {
    handles: [handle], agents, commands: [], resolvedCommands: []
  } });
}

describe("agent name approval provenance", () => {
  it("retains named policy matching for configured, MCP, runtime and process sources", async () => {
    const { store, secret, action } = await fixture();
    await addRule(store, secret.handle, "allow", ["Cursor"]);
    const contexts = [
      { agentName: "Cursor", env: isolated },
      { mcpClientName: "Cursor", env: isolated },
      { env: { CURSOR_AGENT: "1", ...isolated } },
      { env: { SGW_AGENT_PROCESS_TREE: "/Applications/Cursor.app/Cursor" } }
    ];
    const expected = ["configured", "mcp-client", "runtime", "process"];
    for (let i = 0; i < contexts.length; i++) {
      const request = await store.createRequest(secret.handle, action, "Claude unrelated reason", contexts[i]);
      expect(request).toMatchObject({ agentName: "Cursor", agentSource: expected[i], state: "approved" });
    }
    const guessed = await store.createRequest(secret.handle, action, "Cursor synthetic reason", reasonContext);
    expect(guessed).toMatchObject({ agentName: "Cursor", agentSource: "reason", state: "pending" });
  });

  it.each(["deny", "ask"] as const)("keeps guessed-name %s matching", async (decision) => {
    const { store, secret, action } = await fixture();
    await addRule(store, secret.handle, decision, ["Cursor"]);
    const request = await store.createRequest(secret.handle, action, "Cursor synthetic reason", reasonContext);
    expect(request.state).toBe(decision === "deny" ? "denied" : "pending");
  });

  it("preserves generic rules and direct scoped policy consent", async () => {
    const { store, secret, action } = await fixture();
    const pending = await store.createRequest(secret.handle, action, "Cursor synthetic reason", reasonContext);
    const approved = await store.approveRequestWithScopedPolicy(pending.id);
    expect(approved.request.approvalDecision).toBe("operator");
    expect((await store.claimApprovedRequest(pending.id)).state).toBe("executing");
    expect((await store.createRequest(secret.handle, action, "Cursor synthetic reason", reasonContext)).state).toBe("pending");
    const generic = await addRule(store, secret.handle, "allow");
    const next = await store.createRequest(secret.handle, action, "Cursor synthetic reason", reasonContext);
    expect(next).toMatchObject({ state: "approved", approvalPolicyRuleId: generic.id });
  });

  it("preserves any-agent grants while excluding same-agent grants for guessed names", async () => {
    const { store, secret, action } = await fixture();
    const seeded = await store.createRequest(secret.handle, action, "Cursor reason", reasonContext);
    await store.approveRequest(seeded.id, { mode: "always", agentScope: "same-agent" });
    const guessed = await store.createRequest(secret.handle, action, "Cursor reason", reasonContext);
    expect(guessed.state).toBe("pending");
    const contexts = [
      { agentName: "Cursor", env: isolated },
      { mcpClientName: "Cursor", env: isolated },
      { env: { CURSOR_AGENT: "1", ...isolated } },
      { env: { SGW_AGENT_PROCESS_TREE: "/Applications/Cursor.app/Cursor" } }
    ];
    for (const context of contexts) {
      const known = await store.createRequest(secret.handle, action, "other", context);
      expect(known).toMatchObject({ state: "approved", approvalSource: "grant" });
    }
    await store.approveRequest(guessed.id, { mode: "always", agentScope: "any-agent" });
    const any = await store.createRequest(secret.handle, action, "Cursor reason", reasonContext);
    expect(any).toMatchObject({ state: "approved", approvalSource: "grant" });
  });

  it("rechecks automatic approvals but retains a legacy direct or ambiguous policy approval", async () => {
    const { store, secret, action } = await fixture();
    await addRule(store, secret.handle, "allow", ["Cursor"]);
    const automatic = await store.createRequest(secret.handle, action, "test", { agentName: "Cursor", env: isolated });
    const raw = JSON.parse(await readFile(store.storePath, "utf8"));
    const record = raw.requests.find((entry: { id: string }) => entry.id === automatic.id);
    record.agentSource = "reason";
    delete record.approvalDecision;
    await writeFile(store.storePath, JSON.stringify(raw));
    await expect(store.claimApprovedRequest(automatic.id)).rejects.toThrow(/policy/i);

    for (const kind of ["direct", "absent", "contradictory"]) {
      const request = await store.createRequest(secret.handle, action, "test", { agentName: "Cursor", env: isolated });
      const data = JSON.parse(await readFile(store.storePath, "utf8"));
      const entry = data.requests.find((item: { id: string }) => item.id === request.id);
      entry.agentSource = "reason";
      delete entry.approvalDecision;
      const event = data.audit.find((item: { requestId?: string; type: string }) => item.requestId === request.id && item.type === "request.auto_approved_by_policy");
      if (kind !== "contradictory") data.audit = data.audit.filter((item: { id: string }) => item.id !== event.id);
      if (kind !== "absent") data.audit.push({ ...event, id: `direct-${kind}`, type: "request.approved_by_policy", message: `Approved execution request ${request.id} with approval policy renamed.` });
      await writeFile(store.storePath, JSON.stringify(data));
      expect((await store.claimApprovedRequest(request.id)).state).toBe("executing");
    }
  });

  it("does not inspect a console launcher when the name is absent", () => {
    for (const value of [undefined, "", "   "]) {
      expect(requestAgentIdentity("Cursor requested this", { agentName: value, env: { SGW_AGENT_PROCESS_TREE: "Cursor" }, skipProcessDetection: true }))
        .toEqual({ name: "Cursor", source: "unknown" });
    }
    expect(requestAgentIdentity("request", { agentName: "Cursor", env: {}, skipProcessDetection: true })).toEqual({ name: "Cursor", source: "configured" });
  });

  it("preserves browser enrollment deny, ask and agent-agnostic rules", () => {
    const base = { id: "rule", name: "fixture", enabled: true, origins: ["https://example.invalid"], createdAt: "2026-01-01", updatedAt: "2026-01-01" };
    const intent = { origin: "https://example.invalid", agentName: "Cursor", agentSource: "reason" as const, fields: [] };
    const named = (decision: "allow" | "ask" | "deny"): BrowserEnrollmentRule => ({ ...base, decision, agents: ["Cursor"] });
    expect(matchingBrowserEnrollmentRule([named("allow")], intent, "2027-01-01")).toBeUndefined();
    expect(matchingBrowserEnrollmentRule([named("deny")], intent, "2027-01-01")?.decision).toBe("deny");
    expect(matchingBrowserEnrollmentRule([named("ask")], intent, "2027-01-01")?.decision).toBe("ask");
    expect(matchingBrowserEnrollmentRule([{ ...named("allow"), agents: [] }], intent, "2027-01-01")?.decision).toBe("allow");
  });

  it.each(["reason", "unknown", "manual", "invalid", "missing"])("rechecks established automatic grants with %s source", async (source) => {
    const { store, secret, action } = await fixture();
    const manual = await store.createRequest(secret.handle, action, "seed", { agentName: "Cursor", env: isolated });
    const consent = await store.approveRequest(manual.id, { mode: "always", agentScope: "same-agent" });
    const automatic = await store.createRequest(secret.handle, action, "seed", { agentName: "Cursor", env: isolated });
    const data = JSON.parse(await readFile(store.storePath, "utf8"));
    const entry = data.requests.find((item: { id: string }) => item.id === automatic.id);
    delete entry.approvalDecision;
    if (source === "missing") delete entry.agentSource;
    else entry.agentSource = source;
    await writeFile(store.storePath, JSON.stringify(data));
    await expect(store.claimApprovedRequest(automatic.id)).rejects.toThrow(/approval/i);
    expect((await store.claimApprovedRequest(consent.id)).state).toBe("executing");
  });

  it("does not transfer a named rule to another pending source during settlement", async () => {
    const { store, secret, action } = await fixture();
    const guessed = await store.prepareOneShotExecution(secret.handle, action, "Cursor reason", reasonContext);
    const configured = await store.prepareOneShotExecution(secret.handle, action, "Cursor reason", { agentName: "Cursor", env: isolated });
    if (guessed.kind !== "request" || configured.kind !== "request") throw new Error("Expected pending requests");
    expect(configured.request.id).not.toBe(guessed.request.id);
    await store.approveRequestWithScopedPolicy(configured.request.id);
    expect((await store.getRequest(guessed.request.id)).state).toBe("pending");
  });

  it("keeps an automatic approval bound to its original policy when another rule exists", async () => {
    const { store, secret, action } = await fixture();
    const original = await addRule(store, secret.handle, "allow", ["Cursor"]);
    const request = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    await store.deleteApprovalPolicyRule(original.id);
    await addRule(store, secret.handle, "allow");
    await expect(store.claimApprovedRequest(request.id)).rejects.toThrow(/policy/i);
  });


  it.each(["http", "ssh"] as const)("preserves executing %s checks while preventing an unstarted automatic approval", async (kind) => {
    const store = new SecretStore();
    const command = kind === "http" ? SGW_HTTP_COMMAND : SGW_SSH_SESSION_COMMAND;
    const secret = await store.addSecret({
      name: `synthetic ${kind}`, type: kind === "http" ? "api-token" : "private-key",
      value: "synthetic-only-value-123456789",
      policy: { injectEnv: "SYNTHETIC", allowedCommands: [command], allowedDestinations: ["example.invalid:443"] }
    });
    const action = kind === "http"
      ? { ...buildHttpRequestAction({ url: "https://example.invalid/", method: "GET", headers: {}, auth: { kind: "bearer" } }, 30_000, "SYNTHETIC"), workingDir: workDir }
      : { ...buildSshSessionAction({ target: "fixture@example.invalid", injectEnv: "SYNTHETIC", workingDir: workDir }), owned: true };
    const rule = await store.addApprovalPolicyRule({ name: "synthetic named", decision: "allow", conditions: { handles: [secret.handle], agents: ["Cursor"], actionKinds: [action.kind] } });
    const running = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const pendingStart = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const data = JSON.parse(await readFile(store.storePath, "utf8"));
    for (const item of data.requests.filter((entry: { id: string }) => [running.id, pendingStart.id].includes(entry.id))) item.agentSource = "reason";
    data.requests.find((item: { id: string }) => item.id === running.id).state = "executing";
    await writeFile(store.storePath, JSON.stringify(data));
    await expect(store.assertOwnedRequestAuthorized(running.id)).resolves.toBeUndefined();
    await expect(store.assertOwnedRequestAuthorized(pendingStart.id)).rejects.toThrow(/policy/i);
    const deny = await store.addApprovalPolicyRule({ name: "synthetic deny", decision: "deny", priority: 0, conditions: { handles: [secret.handle], agents: ["Cursor"], actionKinds: [action.kind] } });
    await expect(store.assertOwnedRequestAuthorized(running.id)).rejects.toThrow(/denied/i);
    await store.deleteApprovalPolicyRule(deny.id);
    await store.deleteApprovalPolicyRule(rule.id);
    await expect(store.assertOwnedRequestAuthorized(running.id)).rejects.toThrow(/policy/i);

    const manual = await store.createRequest(secret.handle, action, "Cursor fixture", reasonContext);
    const consent = await store.approveRequest(manual.id, { mode: "always", agentScope: "same-agent" });
    const granted = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const updated = JSON.parse(await readFile(store.storePath, "utf8"));
    const active = updated.requests.find((item: { id: string }) => item.id === granted.id);
    active.agentSource = "reason";
    active.state = "executing";
    await writeFile(store.storePath, JSON.stringify(updated));
    await expect(store.assertOwnedRequestAuthorized(granted.id)).resolves.toBeUndefined();
    await store.revokeApprovalGrant(consent.approvalGrantId!);
    await expect(store.assertOwnedRequestAuthorized(granted.id)).rejects.toThrow(/grant|approval/i);
  });


  it.each(["collision", "malformed", "wrong-id", "missing"])("retains legacy approval with %s audit evidence", async (kind) => {
    const { store, secret, action } = await fixture();
    await addRule(store, secret.handle, "allow", ["Cursor"]);
    const request = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const data = JSON.parse(await readFile(store.storePath, "utf8"));
    const entry = data.requests.find((item: { id: string }) => item.id === request.id);
    entry.agentSource = "reason";
    delete entry.approvalDecision;
    const event = data.audit.find((item: { requestId?: string; type: string }) => item.requestId === request.id && item.type === "request.auto_approved_by_policy");
    if (kind === "collision") event.message = event.message.replace(request.id, `${request.id}extra`);
    if (kind === "malformed") event.message = `Created execution request ${request.id} using approval policy .`;
    if (kind === "wrong-id") event.requestId = `${request.id}extra`;
    if (kind === "missing") data.audit = data.audit.filter((item: { id: string }) => item.id !== event.id);
    await writeFile(store.storePath, JSON.stringify(data));
    expect((await store.claimApprovedRequest(request.id)).state).toBe("executing");
  });


  it("recognizes a legacy pending-settlement event when the policy name contains a newline", async () => {
    const { store, secret, action } = await fixture();
    await addRule(store, secret.handle, "allow", ["Cursor"]);
    const request = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const data = JSON.parse(await readFile(store.storePath, "utf8"));
    const entry = data.requests.find((item: { id: string }) => item.id === request.id);
    entry.agentSource = "reason";
    delete entry.approvalDecision;
    const event = data.audit.find((item: { requestId?: string; type: string }) => item.requestId === request.id && item.type === "request.auto_approved_by_policy");
    event.type = "request.approved_by_policy";
    event.message = `Approved pending request ${request.id} with approval policy fixture\nname after request req_fixture was approved.`;
    await writeFile(store.storePath, JSON.stringify(data));
    await expect(store.claimApprovedRequest(request.id)).rejects.toThrow(/policy/i);
  });


  it("preserves a legacy grant approval when its audit also contains direct policy consent", async () => {
    const { store, secret, action } = await fixture();
    const manual = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    await store.approveRequest(manual.id, { mode: "always", agentScope: "same-agent" });
    const request = await store.createRequest(secret.handle, action, "fixture", { agentName: "Cursor", env: isolated });
    const data = JSON.parse(await readFile(store.storePath, "utf8"));
    const entry = data.requests.find((item: { id: string }) => item.id === request.id);
    entry.agentSource = "reason";
    delete entry.approvalDecision;
    const event = data.audit.find((item: { requestId?: string; type: string }) => item.requestId === request.id && item.type === "request.auto_approved");
    data.audit.push({ ...event, id: "direct-contradiction", type: "request.approved_by_policy", message: `Approved execution request ${request.id} with approval policy fixture.` });
    await writeFile(store.storePath, JSON.stringify(data));
    expect((await store.claimApprovedRequest(request.id)).state).toBe("executing");
  });

});
