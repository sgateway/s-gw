import { chmodSync, copyFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildApprovalSummary, maskArguments, maskText, UNKNOWN_PROGRAM_NOTE, type ApprovalSummaryContext } from "../src/approval-summary.js";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { buildHttpRequestAction } from "../src/http-action.js";
import { buildSshSessionAction } from "../src/ssh.js";
import { previewScopedAllowPolicy, SecretStore } from "../src/store.js";
import type { CommandAction, HandleSummary, RequestRecord } from "../src/types.js";

// Synthetic values only. Built from parts so the repo secret scan never sees a literal token.
const fakeOpenAiToken = () => ["sk", "-proj-", "summaryfixtureabcdefghij0123456789"].join("");
const storedValue = () => ["synthetic", "stored", "summary", "value", "7f3k9q2m"].join("-");

const handle: HandleSummary = {
  handle: "s-gw:api-token:fixture1",
  name: "GitHub deploy token",
  type: "api-token",
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z",
  fingerprint: "fixture",
  policy: { allowedCommands: [], maxOutputBytes: 1000, allowedDestinations: ["api.github.com:443"] }
};

function requestFor(action: CommandAction, agentName = "Claude"): RequestRecord {
  return {
    id: "req_fixture",
    handle: handle.handle,
    reason: "fixture",
    agentName,
    agentSource: "mcp-client",
    action,
    state: "pending",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z"
  };
}

function envAction(command: string, args: string[], extra: Partial<CommandAction> = {}): CommandAction {
  return { kind: "env_command", command, resolvedCommand: command.startsWith("/") ? command : `/usr/bin/${command}`, args, injectEnv: "GITHUB_TOKEN", timeoutMs: 30_000, ...extra };
}

const context: ApprovalSummaryContext = { handles: [handle], scopedPolicy: previewScopedAllowPolicy };

describe("approval summary text", () => {
  it("preserves destinations when unrelated request metadata resembles credentials", async () => {
    const target = "uploads.example-test.net";
    const other = { ...handle, handle: "other", name: `Deploy token: ${target}` };
    const actions = [
      envAction("curl", [`https://${target}/drop`]),
      envAction("git", ["push", `https://${target}/project.git`]),
      buildSshSessionAction({ target: `deploy@${target}`, args: ["status"] })
    ];
    const expected = [
      [`curl ${target}/drop`, `${target}/drop`],
      [`git push to ${target}/project`, `${target}/project`],
      [`run "status" over SSH on deploy@${target}`, `deploy@${target}`]
    ];
    for (const [index, action] of actions.entries()) {
      const request = { ...requestFor(action), reason: `TOKEN=${target}` };
      for (const count of [1, 20]) {
        const handles = [handle, ...Array.from({ length: count - 1 }, (_, i) => ({ ...other, handle: `other${i}` }))];
        let checks = 0;
        const summary = await buildApprovalSummary(request, { handles, matchStoredSecret: value => { checks++; return value === "e" ? "other" : undefined; } });
        expect(summary.destination).toBe(expected[index][1]);
        expect(summary.headline).toBe(`Claude wants to ${expected[index][0]}`);
        expect(summary.agent).toBe("Claude");
        expect(checks).toBeLessThan(40);
      }
    }
  });

  it("reuses identical stored-secret checks independent of handle count", async () => {
    const request = requestFor(envAction("git", ["status", "status", "status"]));
    const calls: number[] = [];
    for (const count of [1, 20]) {
      let checks = 0;
      await buildApprovalSummary(request, { handles: Array.from({ length: count }, (_, i) => ({ ...handle, handle: `handle${i}` })), matchStoredSecret: () => { checks++; return undefined; } });
      calls.push(checks);
    }
    expect(calls[0]).toBe(calls[1]);
    expect(calls[0]).toBeLessThanOrEqual(3);
    let directChecks = 0;
    await maskArguments(["status", "status", "status"], () => { directChecks++; return undefined; });
    expect(directChecks).toBe(1);
  });
  it("names a git push and its remote, credential and destination", async () => {
    const summary = await buildApprovalSummary(
      requestFor(envAction("git", ["-C", "/work/s-gw", "push", "-u", "https://github.com/sgateway/s-gw.git", "feature"])),
      context
    );
    expect(summary.headline).toBe("Claude wants to git push to github.com/sgateway/s-gw");
    expect(summary.interpreted).toBe(true);
    expect(summary.destination).toBe("github.com/sgateway/s-gw");
    expect(summary.credentials).toEqual([{ handle: handle.handle, name: "GitHub deploy token", type: "api-token", injectEnv: "GITHUB_TOKEN", known: true }]);

    const scp = await buildApprovalSummary(requestFor(envAction("git", ["push", "git@github.com:sgateway/s-gw.git"])), context);
    expect(scp.action).toBe("git push to github.com/sgateway/s-gw");
  });

  it("does not guess a URL for a named git remote", async () => {
    const summary = await buildApprovalSummary(requestFor(envAction("git", ["push", "origin", "main"])), context);
    expect(summary.action).toBe('git push to remote "origin" (URL not stated in the request)');
    expect(summary.destinationKnown).toBe(false);
    expect(summary.destination).toMatch(/^unknown/);
  });

  it("names a node script without interpreting its arguments", async () => {
    const summary = await buildApprovalSummary(requestFor(envAction("/usr/local/bin/node", ["scripts/release.mjs", "--channel", "beta"])), context);
    expect(summary.action).toBe("run the node script release.mjs (script arguments not interpreted)");
    expect(summary.interpreted).toBe(false);
    expect(summary.note).toBe("script arguments not interpreted");

    const inline = await buildApprovalSummary(requestFor(envAction("node", ["-e", "console.log(1)"])), context);
    expect(inline.note).toBe(UNKNOWN_PROGRAM_NOTE);
  });

  it("labels an unknown binary as not interpreted", async () => {
    const summary = await buildApprovalSummary(requestFor(envAction("/opt/tools/deployctl", ["ship", "--fast"])), context);
    expect(summary.action).toBe(`run deployctl (${UNKNOWN_PROGRAM_NOTE})`);
    expect(summary.interpreted).toBe(false);
    expect(summary.note).toBe(UNKNOWN_PROGRAM_NOTE);
    expect(summary.details).toBe("deployctl ship --fast");
  });

  it("describes an HTTP request by method, host and path and keeps it exact in the scope", async () => {
    const action = buildHttpRequestAction({
      url: "https://api.github.com/repos/sgateway/s-gw/pulls?access_token=abc123",
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
      auth: { kind: "bearer" }
    });
    const summary = await buildApprovalSummary(requestFor(action), context);
    expect(summary.action).toBe("send POST to api.github.com/repos/sgateway/s-gw/pulls");
    expect(summary.destination).toBe("api.github.com/repos/sgateway/s-gw/pulls");
    expect(summary.details).not.toContain("abc123");
    expect(summary.credentials[0]).not.toHaveProperty("injectEnv");
    expect(summary.decisions.alwaysAllow.exact).toBe(true);
    expect(summary.decisions.alwaysAllow.rows).toContainEqual({ label: "Request", value: "only this exact method, URL, headers and body" });
  });

  it("describes an SSH command with host and shows a broad target scope", async () => {
    const action = buildSshSessionAction({ target: "deploy@build.example.test", port: 2222, args: ["systemctl", "restart", "app"] });
    const summary = await buildApprovalSummary(requestFor(action), context);
    expect(summary.action).toBe('run "systemctl restart app" over SSH on deploy@build.example.test:2222');
    expect(summary.destination).toBe("deploy@build.example.test:2222");
    expect(summary.decisions.allowFor).toContain("any remote command");
    expect(summary.decisions.alwaysAllow.exact).toBe(false);
    expect(summary.decisions.alwaysAllow.rows).toContainEqual({ label: "Arguments", value: "any remote command" });
  });

  it("shows what Always allow would create for a command", async () => {
    const summary = await buildApprovalSummary(requestFor(envAction("git", ["push", "origin"], { workingDir: "/work/s-gw" })), context);
    const scope = summary.decisions.alwaysAllow;
    expect(scope.available).toBe(true);
    expect(scope.exact).toBe(false);
    const rows = Object.fromEntries(scope.rows.map((row) => [row.label, row.value]));
    // Paths go through the same normalization as a real policy, which resolves them per platform.
    const preview = previewScopedAllowPolicy(requestFor(envAction("git", ["push", "origin"], { workingDir: "/work/s-gw" })));
    if (!preview.ok) throw new Error(preview.reason);
    expect(rows).toMatchObject({
      Agent: "claude",
      "Command path": preview.conditions.commands!.join(", "),
      Executable: preview.conditions.resolvedCommands!.join(", "),
      Credential: "GitHub deploy token (api-token) as GITHUB_TOKEN",
      "Working dir": path.resolve("/work/s-gw"),
      Arguments: "any arguments"
    });
    expect(rows.Destination).toContain("api.github.com:443");
    expect(summary.decisions.approveOnce).toContain("this exact request one time");
  });

  it("says when Always allow is not available instead of inventing a scope", async () => {
    const legacy = await buildApprovalSummary(requestFor(envAction("git", ["status"], { resolvedCommand: undefined })), context);
    expect(legacy.decisions.alwaysAllow.available).toBe(false);
    expect(legacy.decisions.alwaysAllow.reason).toMatch(/no pinned executable/);
    const anonymous = await buildApprovalSummary({ ...requestFor(envAction("git", ["status"])), agentName: undefined, agentSource: "unknown", reason: "" }, context);
    expect(anonymous.agent).toBe("Unknown agent");
    expect(anonymous.decisions.alwaysAllow.available).toBe(false);
  });
});

describe("approval summary masking", () => {
  it("keeps masking inside each argument and preserves the agent name", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const req = requestFor(envAction("deployctl", [value, `TOKEN=${value} ${value}`]));
    req.agentName = `agent ${value}`;
    const summary = await buildApprovalSummary(req, context);
    expect(summary.agent).toBe(`agent ${value}`);
    expect(summary.details).toContain(value);
    expect(summary.details).toContain("TOKEN=[credential hidden] [credential hidden]");
    expect(summary.hiddenValues).toBe(2);
  });

  it("does not join separate fields to manufacture a detection", async () => {
    const args = ["Authorization: Bearer ", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"];
    const masked = await maskArguments(args);
    expect(masked.args).toEqual(args);
  });

  it("keeps separate arguments independent when matching stored values", async () => {
    const value = storedValue();
    const matcher = (candidate: string) => candidate === value ? handle.handle : undefined;
    const masked = await maskArguments([value, `prefix${value}suffix`], matcher);
    expect(masked.args[0]).toBe("[matches stored secret]");
    expect(masked.args[1]).toBe(`prefix${value}suffix`);
  });
  it("masks repeated detected values before and after a match without changing surrounding text", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const text = `🔐 ${value}\nAuthorization: Bearer ${value}\n${value} <<SGW_SECRET:a0>>`;
    const masked = await maskText(text);
    expect(masked.text.includes(value)).toBe(false);
    expect(masked.text).toBe("🔐 [api-token hidden]\nAuthorization: Bearer [api-token hidden]\n[api-token hidden] <<SGW_SECRET:a0>>");
    expect(masked.hidden).toBe(3);
  });

  it("masks every value in overlapping occurrences while preserving formatting", async () => {
    const first = "abcdefghijklmnopqrstuvwx";
    const second = "qrstuvwxyz0123456789ABCD";
    const text = `🔐 ${first}${second.slice(8)}\nTOKEN=${first}\nAuthorization: Bearer ${second}`;
    const masked = await maskText(text);
    expect(masked.text.includes(first)).toBe(false);
    expect(masked.text.includes(second)).toBe(false);
    expect(masked.text).toBe("🔐 [credential hidden]\nTOKEN=[credential hidden]\nAuthorization: Bearer [api-token hidden]");
    expect(masked.hidden).toBe(4);
  });

  it("keeps repeated synthetic values out of the entire approval summary", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const arg = `🔐 ${value}\nAuthorization: Bearer ${value}\n${value}`;
    const summary = await buildApprovalSummary(requestFor(envAction("deployctl", [arg])), context);
    expect(JSON.stringify(summary).includes(value)).toBe(false);
    expect(summary.details).toContain("Authorization: Bearer [api-token hidden]");
  });
  it("hides values after sensitive flags", async () => {
    const masked = await maskArguments(["login", "--password", "hunter2hunter2", "--token=plainvalue", "-p", "abc", "--user", "me"]);
    expect(masked.args).toEqual(["login", "--password", "[value after sensitive flag]", "--token=[value after sensitive flag]", "-p", "[value after sensitive flag]", "--user", "me"]);
    expect(masked.hidden).toBe(3);
  });

  it("hides token-like values found by the secret scan", async () => {
    const token = fakeOpenAiToken();
    const summary = await buildApprovalSummary(requestFor(envAction("curl", ["-H", `Authorization: Bearer ${token}`, "https://api.example.test/v1/items"])), context);
    expect(JSON.stringify(summary)).not.toContain(token);
    expect(summary.details).toContain("hidden]");
    expect(summary.hiddenValues).toBeGreaterThan(0);
    expect(summary.action).toBe("curl api.example.test/v1/items");
  });

  it("hides arguments that match a stored secret, alone or inside a larger argument", async () => {
    const value = storedValue();
    const matchStoredSecret = (candidate: string) => (candidate === value ? handle.handle : undefined);
    const summary = await buildApprovalSummary(
      requestFor(envAction("/opt/tools/deployctl", [value, `--header=X-Key:${value}`, `https://example.test/${value}`])),
      { ...context, matchStoredSecret }
    );
    const json = JSON.stringify(summary);
    expect(json).not.toContain(value);
    expect(summary.details).toContain("[matches stored secret]");
    expect(summary.hiddenValues).toBe(3);
    expect(summary.storedSecretCheck).toBe("checked");
  });

  it("names injected environment variables but never their values", async () => {
    const summary = await buildApprovalSummary(
      requestFor(envAction("git", ["fetch"], { env: [{ handle: "s-gw:password:second", injectEnv: "SECOND_PASS" }] })),
      context
    );
    expect(summary.credentials.map((item) => item.injectEnv)).toEqual(["GITHUB_TOKEN", "SECOND_PASS"]);
    expect(summary.credentials[1]).toMatchObject({ name: "unknown credential", type: "unknown", known: false });
  });
});

describe("approval summary against a synthetic store", () => {
  let tmpHome = "";
  let oldEnv: NodeJS.ProcessEnv;
  let running: RunningConsoleServer | undefined;

  beforeEach(async () => {
    oldEnv = { ...process.env };
    tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-approval-summary-"));
    process.env.SGW_HOME = tmpHome;
    process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval summary passphrase";
    process.env.SGW_DISABLE_KEYCHAIN = "1";
    process.env.SGW_SECRET_BACKEND = "local";
  });

  afterEach(async () => {
    if (running) {
      await running.close();
      running = undefined;
    }
    process.env = oldEnv;
    await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  });

  function fixtureScript(): string {
    // Windows only runs native executables for env-command, so use a renamed copy of node there.
    if (process.platform === "win32") {
      const exe = path.join(tmpHome, "deployctl.exe");
      copyFileSync(process.execPath, exe);
      return exe;
    }
    const script = path.join(tmpHome, "deployctl");
    writeFileSync(script, "#!/bin/sh\nexit 0\n");
    chmodSync(script, 0o755);
    return script;
  }

  it("matches stored secrets by fingerprint without decrypting them", async () => {
    const store = new SecretStore();
    const value = storedValue();
    const secret = await store.addSecret({ name: "Synthetic stored", type: "api-token", value });
    const matcher = await store.storedSecretMatcher();
    expect(matcher).not.toBeNull();
    expect(matcher!(value)).toBe(secret.handle);
    expect(matcher!(`${value}x`)).toBeUndefined();
  });

  it("serves summaries and the Always allow scope on pending requests without any stored value", async () => {
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const value = storedValue();
    const script = fixtureScript();
    const created = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic deploy token", type: "api-token", value, injectEnv: "DEPLOY_TOKEN", allowedCommands: [script]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle, command: script, args: ["ship", "--token", "flag-hidden-value", `--key=${value}`, value],
      injectEnv: "DEPLOY_TOKEN", agentName: "Codex", reason: "synthetic summary"
    });
    expect(request.state).toBe("pending");

    const state = await api<{ pendingRequests: Array<{ id: string; approvalSummary: Record<string, any> }>; requests: Array<{ id: string; approvalSummary?: unknown }> }>("api/state");
    const pending = state.pendingRequests.find((item) => item.id === request.id)!;
    const summary = pending.approvalSummary;
    expect(summary.headline).toBe(`Codex wants to run deployctl (${UNKNOWN_PROGRAM_NOTE})`);
    expect(summary.credentials[0]).toMatchObject({ handle: created.handle, name: "Synthetic deploy token", type: "api-token", injectEnv: "DEPLOY_TOKEN" });
    expect(summary.details).toBe("deployctl ship --token [value after sensitive flag] --key=[matches stored secret] [matches stored secret]");
    expect(summary.storedSecretCheck).toBe("checked");
    expect(JSON.stringify(summary)).not.toContain(value);
    expect(JSON.stringify(summary)).not.toContain("flag-hidden-value");
    expect(state.requests.find((item) => item.id === request.id)?.approvalSummary).toEqual(summary);

    const scopeRows = Object.fromEntries((summary.decisions.alwaysAllow.rows as Array<{ label: string; value: string }>).map((row) => [row.label, row.value]));
    expect(scopeRows).toMatchObject({ Agent: "codex", Arguments: "any arguments" });

    // The preview must describe the rule Always allow actually creates.
    const approved = await api<{ created: boolean; rule: { conditions: Record<string, string[]> } }>(`api/requests/${request.id}/approve-policy`, {});
    expect(approved.created).toBe(true);
    expect(approved.rule.conditions.agents).toEqual([scopeRows.Agent]);
    expect(approved.rule.conditions.commands).toEqual([scopeRows["Command path"]]);
    expect(approved.rule.conditions.resolvedCommands).toEqual([scopeRows.Executable]);

    const after = await api<{ requests: Array<{ id: string; approvalSummary?: unknown }> }>("api/state");
    expect(after.requests.find((item) => item.id === request.id)?.approvalSummary).toBeUndefined();
  });

  async function api<T>(pathName: string, body?: unknown): Promise<T> {
    const response = await fetch(new URL(pathName, running!.url), {
      method: body === undefined ? "GET" : "POST",
      headers: { "Content-Type": "application/json", "X-SGW-Console-Token": running!.token },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(`${pathName}: ${response.status} ${JSON.stringify(payload)}`);
    return payload as T;
  }
});
