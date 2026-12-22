import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { nativeClientFromCommands, useProcessDecisionChannel } from "../src/decision-actor.js";
import { decisionActorLabel } from "../src/decision-label.js";
import { buildEnvCommandAction } from "../src/gateway.js";
import { SecretStore } from "../src/store.js";

const synthetic = ["sk", "-proj-", "decisionactorsyntheticvalue000"].join("");
const envKeys = ["SGW_HOME", "SGW_RECOVERY_HOME", "SGW_MASTER_PASSPHRASE", "SGW_DISABLE_KEYCHAIN", "SGW_SECRET_BACKEND", "SGW_AGENT_PROCESS_TREE", "SGW_DISABLE_UPDATE_CHECK"];
let saved: Record<string, string | undefined> = {};
let tmpHome = "";
let running: RunningConsoleServer | undefined;

beforeEach(async () => {
  saved = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-decision-actor-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "decision actor test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
  process.env.SGW_AGENT_PROCESS_TREE = "/bin/zsh -l";
});

afterEach(async () => {
  if (running) {
    await running.close();
    running = undefined;
  }
  useProcessDecisionChannel("library");
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
});

async function storeWithPendingRequest() {
  const store = new SecretStore();
  await store.init();
  const secret = await store.addSecret({
    name: "decision actor token",
    type: "api-token",
    value: synthetic,
    policy: { injectEnv: "DECISION_TOKEN", allowedCommands: [process.execPath] }
  });
  const action = buildEnvCommandAction({ command: process.execPath, args: ["-e", "0"], injectEnv: "DECISION_TOKEN" });
  const request = await store.createRequest(secret.handle, action, "Codex decision actor request");
  return { store, secret, action, request };
}

describe("decision actor detection", () => {
  it("recognizes the native surfaces that run the CLI", () => {
    expect(nativeClientFromCommands(["/Applications/s-gw.app/Contents/MacOS/s-gw"])).toBe("macos-app");
    expect(nativeClientFromCommands(["/Applications/s-gw Menu Bar.app/Contents/MacOS/s-gw-menu-bar-helper --port 8718"])).toBe("menu-bar");
    expect(nativeClientFromCommands(["/usr/bin/s-gw-desktop"])).toBe("desktop-app");
    expect(nativeClientFromCommands(["/bin/zsh -l", "/Applications/Terminal.app/Contents/MacOS/Terminal"])).toBeUndefined();
    // A native app far up the tree did not run this command.
    expect(nativeClientFromCommands(["sh", "bash", "zsh", "/Applications/s-gw.app/Contents/MacOS/s-gw"])).toBeUndefined();
  });

  it("labels actors for tables and keeps old events blank", () => {
    expect(decisionActorLabel(undefined)).toBe("");
    expect(decisionActorLabel({ channel: "cli" })).toBe("CLI");
    expect(decisionActorLabel({ channel: "cli", agent: "Claude" })).toBe("CLI, agent detected: Claude");
    expect(decisionActorLabel({ channel: "native-app", client: "menu-bar" })).toBe("Menu bar via CLI");
    expect(decisionActorLabel({ channel: "console-api", client: "http-client" })).toBe("Console API (non-browser client)");
    expect(decisionActorLabel({ channel: "grant", agent: "Codex" })).toBe("Grant, agent detected: Codex");
  });
});

describe("decision actor recording", () => {
  it("records the CLI channel, agent and uid on a manual approval", async () => {
    process.env.SGW_AGENT_PROCESS_TREE = "/bin/zsh -l\n/usr/local/bin/claude";
    useProcessDecisionChannel("cli");
    const { store, request } = await storeWithPendingRequest();

    const approved = await store.approveRequest(request.id);
    expect(approved.decidedBy).toMatchObject({ channel: "cli", agent: "Claude", pid: process.pid });
    if (typeof process.getuid === "function") expect(approved.decidedBy?.uid).toBe(process.getuid());

    const event = (await store.auditLog()).find((item) => item.type === "request.approved");
    expect(event?.actor).toMatchObject({ channel: "cli", agent: "Claude" });
  });

  it("records a native app that ran the CLI", async () => {
    process.env.SGW_AGENT_PROCESS_TREE = "/Applications/s-gw.app/Contents/MacOS/s-gw";
    useProcessDecisionChannel("cli");
    const { store, request } = await storeWithPendingRequest();

    const denied = await store.denyRequest(request.id);
    expect(denied.decidedBy).toMatchObject({ channel: "native-app", client: "macos-app" });
    const event = (await store.auditLog()).find((item) => item.type === "request.denied");
    expect(decisionActorLabel(event?.actor)).toBe("macOS app via CLI");
  });

  it("marks reusable grant approvals and approval setting changes", async () => {
    useProcessDecisionChannel("cli");
    const { store, secret, action, request } = await storeWithPendingRequest();
    await store.approveRequest(request.id, { mode: "always", agentScope: "any-agent" });

    const next = await store.createRequest(secret.handle, action, "Codex decision actor request");
    expect(next.state).toBe("approved");
    expect(next.decidedBy?.channel).toBe("grant");

    await store.setApprovalSettings({ mode: "per-transaction", durationMs: 60_000 });
    const audit = await store.auditLog();
    expect(audit.find((item) => item.type === "approval.grant.created")?.actor?.channel).toBe("cli");
    expect(audit.find((item) => item.type === "request.auto_approved")?.actor?.channel).toBe("grant");
    expect(audit.find((item) => item.type === "approval.settings.updated")?.actor?.channel).toBe("cli");
    // Events that are not decisions stay as they were.
    expect(audit.find((item) => item.type === "request.created")?.actor).toBeUndefined();
  });

  it("records console API approvals per HTTP request and exports them in the CSV", async () => {
    useProcessDecisionChannel("cli");
    const { store, request } = await storeWithPendingRequest();
    running = await startConsoleServer({ port: 0, store, token: "decision-actor-console-token-0001" });
    const headers = { "x-sgw-console-token": running.token, "content-type": "application/json", "user-agent": "synthetic-client/1.0" };

    const response = await fetch(`${running.url}api/requests/${request.id}/approve`, { method: "POST", headers, body: "{}" });
    expect(response.status).toBe(200);
    const approved = await response.json();
    expect(approved.decidedBy).toMatchObject({ channel: "console-api", client: "http-client", userAgent: "synthetic-client/1.0" });
    expect(approved.decidedBy.agent).toBeUndefined();

    const csv = await (await fetch(`${running.url}api/audit.csv`, { headers })).text();
    const [header, ...rows] = csv.trim().split("\n");
    expect(header).toBe('"time","event","handle","request","message","decided_via"');
    expect(rows.find((row) => row.includes("request.approved"))).toContain("Console API (non-browser client)");
    expect(rows.find((row) => row.includes("request.created"))?.endsWith(',""')).toBe(true);
  });

  it("reads stores written before actors existed", async () => {
    const { store, request } = await storeWithPendingRequest();
    const raw = JSON.parse(await readFile(store.storePath, "utf8"));
    expect(raw.requests.find((item: { id: string }) => item.id === request.id).decidedBy).toBeUndefined();
    const reopened = new SecretStore();
    const listed = await reopened.listRequests();
    expect(listed.find((item) => item.id === request.id)?.state).toBe("pending");
  });
});
