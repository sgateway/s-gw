import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { consoleMcpSnippet, startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { getSgwInstanceKey } from "../src/paths.js";
import { ReleaseChecker } from "../src/update-check.js";
import { SecretStore } from "../src/store.js";
import { decryptSecret, encryptSecret } from "../src/crypto.js";
import { requireUnlockPassphrase } from "../src/unlock.js";

let tmpHome = "";
let running: RunningConsoleServer | undefined;
let oldEnv: NodeJS.ProcessEnv;

function fakeOpenAiToken(): string {
  return ["sk", "-proj-", "abcdefghijklmnopqrstuvwxyz1234567890"].join("");
}

beforeEach(async () => {
  oldEnv = { ...process.env };
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-console-e2e-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "console e2e passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
});

afterEach(async () => {
  if (running) {
    await running.close();
    running = undefined;
  }

  process.env = oldEnv;
  if (tmpHome) {
    await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  }
});

describe("local console server", () => {
  it("tags real missing and incorrect passphrase errors", () => {
    const encrypted = encryptSecret("synthetic-secret");
    process.env.SGW_MASTER_PASSPHRASE = "another synthetic passphrase";
    expect(() => decryptSecret(encrypted)).toThrow(expect.objectContaining({ sgwDiagnostic: "SGW_DECRYPT_FAILED" }));
    delete process.env.SGW_MASTER_PASSPHRASE;
    expect(() => requireUnlockPassphrase()).toThrow(expect.objectContaining({ sgwDiagnostic: "SGW_NO_PASSPHRASE" }));
  });
  it.each([
    ["SGW_NO_PASSPHRASE", "no passphrase"],
    ["SGW_DECRYPT_FAILED", "decrypt failed"],
    ["SGW_STORE_INVALID", "store invalid"],
    ["SGW_STORE_UNREADABLE", "store not readable"],
    ["SGW_ONEPASSWORD_FAILED", "1Password failed"]
  ])("logs a safe diagnostic for %s", async (code, label) => {
    running = await startConsoleServer({ port: 0 });
    vi.spyOn(SecretStore.prototype, "getApprovalSettings").mockRejectedValue(
      Object.assign(new Error("synthetic-secret user@example.test /Users/example/private"), { sgwDiagnostic: code })
    );
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await fetch(consoleUrl("api/approval"), { headers: authHeaders() });
    expect(response.status).toBe(500);
    const line = logged.mock.calls.flat().join(" ");
    expect(line).toContain(label);
    expect(line).not.toMatch(/synthetic-secret|user@example\.test|\/Users\/example/);
  });
  it("logs a safe throw site and a Node error code", async () => {
    running = await startConsoleServer({ port: 0 });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const error = Object.assign(new Error("synthetic-secret user@example.test /Users/example/private"), { code: "ERR_INVALID_ARG_VALUE" });
    const unknown = new Error("synthetic-secret user@example.test /Users/example/private");
    unknown.stack = `Error: synthetic-secret\n    at handler (${path.resolve("src/console-server.ts")}:37:8)\n    at /Users/example/private:4:3`;
    vi.spyOn(SecretStore.prototype, "getApprovalSettings").mockRejectedValueOnce(error).mockRejectedValueOnce(unknown);
    expect((await fetch(consoleUrl("api/approval"), { headers: authHeaders() })).status).toBe(500);
    expect(logged.mock.calls.flat().join(" ")).toContain("ERR_INVALID_ARG_VALUE");
    expect(logged.mock.calls.flat().join(" ")).not.toMatch(/synthetic-secret|user@example\.test|\/Users\/example/);
    logged.mockClear();
    expect((await fetch(consoleUrl("api/approval"), { headers: authHeaders() })).status).toBe(500);
    expect(logged.mock.calls.flat().join(" ")).toContain("console-server.ts:37");
    expect(logged.mock.calls.flat().join(" ")).not.toMatch(/synthetic-secret|user@example\.test|\/Users\/example/);
  });
  it("keeps PATCH in the policy operation label", async () => {
    running = await startConsoleServer({ port: 0 });
    vi.spyOn(SecretStore.prototype, "setApprovalPolicyRuleEnabled").mockRejectedValue(new Error("synthetic-secret"));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await fetch(consoleUrl("api/approval/policies/synthetic"), {
      method: "PATCH", headers: authHeaders(), body: JSON.stringify({ enabled: true })
    });
    expect(response.status).toBe(500);
    expect(logged.mock.calls.flat().join(" ")).toContain("PATCH approval");
    expect(logged.mock.calls.flat().join(" ")).not.toContain("synthetic-secret");
  });
  it("keeps PUT in the policy operation label", async () => {
    running = await startConsoleServer({ port: 0 });
    vi.spyOn(SecretStore.prototype, "updateApprovalPolicyRule").mockRejectedValue(new Error("synthetic-secret"));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await fetch(consoleUrl("api/approval/policies/synthetic"), {
      method: "PUT", headers: authHeaders(), body: JSON.stringify({ name: "test", decision: "ask" })
    });
    expect(response.status).toBe(500);
    expect(logged.mock.calls.flat().join(" ")).toContain("PUT approval");
    expect(logged.mock.calls.flat().join(" ")).not.toContain("synthetic-secret");
  });
  it.each([
    ["Error", () => new TypeError("synthetic-secret user@example.test /Users/example/private")],
    ["string", () => "synthetic-secret user@example.test /Users/example/private"],
    ["object", () => ({ toString: () => "synthetic-secret user@example.test /Users/example/private" })],
    ["cause", () => new Error("outer failure", { cause: new Error("synthetic-secret user@example.test /Users/example/private") })],
    ["untrusted name and code", () => Object.assign(new Error("failure"), {
      name: "synthetic-secret user@example.test /Users/example/private",
      code: "synthetic-secret user@example.test /Users/example/private"
    })],
    ["non-string message", () => Object.assign(new Error(), { message: null })]
  ])("keeps private details out of unexpected %s logs", async (_label, makeError) => {
    running = await startConsoleServer({ port: 0 });
    vi.spyOn(SecretStore.prototype, "getApprovalSettings").mockRejectedValue(makeError());
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await fetch(consoleUrl("api/approval"), { headers: authHeaders() });
    expect(response.status).toBe(500);
    const line = logged.mock.calls.flat().join(" ");
    expect(line).not.toContain("synthetic-secret");
    expect(line).not.toContain("user@example.test");
    expect(line).not.toContain("/Users/example/private");
    expect(line).toMatch(/approval/i);
    expect(line).toMatch(/error|string|object/i);
  });
  it("identifies the credential home on the unauthenticated health endpoint", async () => {
    running = await startConsoleServer({ port: 0 });

    const health = await fetchJson("api/health");
    expect(health).toMatchObject({
      ok: true,
      name: "s-gw",
      instanceKey: getSgwInstanceKey(tmpHome)
    });
  });

  it("serves the console with a session token and protects local API writes", async () => {
    running = await startConsoleServer({ port: 0 });

    const consoleResponse = await fetch(running.url);
    const html = await consoleResponse.text();
    expect(html).toContain("s-gw");
    expect(html).toContain("SGW_CONSOLE_TOKEN");
    const policy = consoleResponse.headers.get("content-security-policy") || "";
    const nonce = /script-src 'nonce-([^']+)'/u.exec(policy)?.[1];
    expect(nonce).toBeTruthy();
    expect(html).toContain(`nonce="${nonce}"`);
    expect(policy).toContain("connect-src 'self'");
    expect(policy).toContain("form-action 'none'");

    const rejected = await fetch(`${running.url}api/secrets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "blocked", value: "nope" })
    });
    expect(rejected.status).toBe(403);
  });

  it("refuses foreign Host headers before serving the UI, the token or any API", async () => {
    running = await startConsoleServer({ port: 0 });
    const port = new URL(running.url).port;

    const foreign = [
      `rebind.example:${port}`,
      `127.0.0.1.rebind.example:${port}`,
      `localhost.rebind.example:${port}`,
      `user@127.0.0.1:${port}`,
      `192.0.2.10:${port}`,
      "127.0.0.1:1",
      "localhost"
    ];
    for (const host of foreign) {
      const page = await rawRequest("/", { host });
      expect(page.status).toBe(421);
      expect(page.body).not.toContain("SGW_CONSOLE_TOKEN");
      expect(page.body).not.toContain(running.token);

      const health = await rawRequest("/api/health", { host });
      expect(health.status).toBe(421);
      expect(health.body).not.toContain("instanceKey");

      const state = await rawRequest("/api/state", { host, "x-sgw-console-token": running.token });
      expect(state.status).toBe(421);
    }
  });

  it("serves the console on each loopback host form", async () => {
    running = await startConsoleServer({ port: 0 });
    const port = new URL(running.url).port;

    // Forms the native clients send (127.0.0.1, localhost) plus canonical spellings of the same loopback address.
    const forms = [
      `127.0.0.1:${port}`,
      `localhost:${port}`,
      `[::1]:${port}`,
      `LocalHost:${port}`,
      `localhost.:${port}`,
      `console.localhost:${port}`,
      `[0:0:0:0:0:0:0:1]:${port}`,
      `[::ffff:127.0.0.1]:${port}`,
      `2130706433:${port}`
    ];
    for (const host of forms) {
      const page = await rawRequest("/", { host });
      expect(page.status).toBe(200);
      expect(page.body).toContain("SGW_CONSOLE_TOKEN");

      const health = await rawRequest("/api/health", { host });
      expect(health.status).toBe(200);
    }
  });

  it("refuses cross-origin writes even with a valid token", async () => {
    running = await startConsoleServer({ port: 0 });
    const port = new URL(running.url).port;
    const host = `127.0.0.1:${port}`;
    const body = JSON.stringify({ name: "host-check", value: "placeholder-value" });
    const base = { host, "content-type": "application/json", "x-sgw-console-token": running.token };

    const foreignOrigin = await rawRequest("/api/secrets", { ...base, origin: "http://rebind.example" }, "POST", body);
    expect(foreignOrigin.status).toBe(403);

    const otherPort = await rawRequest("/api/secrets", { ...base, origin: "http://127.0.0.1:1" }, "POST", body);
    expect(otherPort.status).toBe(403);

    const crossSite = await rawRequest("/api/secrets", { ...base, "sec-fetch-site": "cross-site" }, "POST", body);
    expect(crossSite.status).toBe(403);

    const nullOrigin = await rawRequest("/api/secrets", { ...base, origin: "null" }, "DELETE", body);
    expect(nullOrigin.status).toBe(403);

    // Reads are still fine from anywhere on an allowed Host; only writes need a matching origin.
    const read = await rawRequest("/api/state", { ...base, origin: "http://rebind.example" });
    expect(read.status).toBe(200);

    const sameOrigin = await rawRequest(
      "/api/secrets",
      { ...base, origin: `http://${host}`, "sec-fetch-site": "same-origin" },
      "POST",
      body
    );
    expect(sameOrigin.status).toBeLessThan(300);

    const noOrigin = await rawRequest("/api/secrets", base, "POST", JSON.stringify({ name: "host-check-cli", value: "placeholder-value" }));
    expect(noOrigin.status).toBeLessThan(300);

    const noToken = await rawRequest("/api/secrets", { host, "content-type": "application/json", origin: `http://${host}` }, "POST", body);
    expect(noToken.status).toBe(403);
  });

  it("refuses a request target whose authority disagrees with Host", async () => {
    running = await startConsoleServer({ port: 0 });
    const port = new URL(running.url).port;
    const host = `127.0.0.1:${port}`;

    const mismatched = await rawRequest(`http://rebind.example:${port}/`, { host });
    expect(mismatched.status).toBe(421);
    expect(mismatched.body).not.toContain(running.token);

    const networkPath = await rawRequest(`//rebind.example:${port}/`, { host });
    expect(networkPath.status).toBe(421);

    const matching = await rawRequest(`http://localhost:${port}/`, { host: `localhost:${port}` });
    expect(matching.status).toBe(200);

    const canonicalMatch = await rawRequest(`http://127.0.0.1:${port}/api/health`, { host });
    expect(canonicalMatch.status).toBe(200);

    // The URL parser reads "\\" as "/", so these would otherwise name another authority.
    const ambiguous = [
      `/\\rebind.example:${port}/`,
      `\\/rebind.example:${port}/`,
      `/\\/rebind.example:${port}/`,
      `http://user@127.0.0.1:${port}/`,
      `http://user:pass@127.0.0.1:${port}/`,
      `https://127.0.0.1:${port}/`,
      `ftp://127.0.0.1:${port}/`,
      `file:///etc/hosts`,
      `http:\\\\127.0.0.1:${port}/`
    ];
    for (const target of ambiguous) {
      const refused = await rawRequest(target, { host });
      expect([400, 421], target).toContain(refused.status);
      expect(refused.body, target).not.toContain(running.token);
    }
  });

  it("returns stable messages for malformed JSON and unexpected errors", async () => {
    const uiDir = path.join(tmpHome, "ui");
    mkdirSync(uiDir, { recursive: true });
    writeFileSync(path.join(uiDir, "index.html"), "<html><head></head><body>s-gw</body></html>");
    running = await startConsoleServer({ port: 0, uiDir });

    const malformed = await fetch(consoleUrl("api/approval/policies"), {
      method: "POST",
      headers: authHeaders(),
      body: "{not json"
    });
    expect(malformed.status).toBe(400);
    expect((await malformed.json()).error).toBe("Malformed JSON request body.");

    const quiet = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const missing = await fetch(consoleUrl("assets/missing.js"));
      expect(missing.status).toBe(500);
      const text = await missing.text();
      expect(text).not.toContain(uiDir);
      expect(text).not.toContain("ENOENT");
      expect(JSON.parse(text).error).toMatch(/unexpected error/i);
      expect(quiet).toHaveBeenCalled();
    } finally {
      quiet.mockRestore();
    }
  });

  it("hides the store lock path when a request times out on the lock", async () => {
    running = await startConsoleServer({ port: 0 });
    await fetchJson("api/state");
    process.env.SGW_TEST_MODE = "1";
    process.env.SGW_TEST_LOCK_TIMEOUT_MS = "150";

    // A non-empty lock directory with no readable owner is never treated as abandoned.
    expect(existsSync(path.join(tmpHome, "store.json"))).toBe(true);
    const lockPath = path.join(tmpHome, "store.json.lock");
    mkdirSync(lockPath);
    writeFileSync(path.join(lockPath, "held-by-test"), "");

    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const response = await fetch(consoleUrl("api/approval/policies"), {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ name: "lock-check", decision: "ask" })
      });
      const text = await response.text();
      expect(response.status).toBe(500);
      expect(text).not.toContain(tmpHome);
      expect(text).not.toContain(".lock");
      expect(JSON.parse(text).error).toMatch(/unexpected error/i);
      expect(logged.mock.calls.some((call) => String(call[0]).includes("store lock timeout"))).toBe(true);
    } finally {
      logged.mockRestore();
      rmSync(lockPath, { recursive: true, force: true });
    }
  });

  it("keeps IP literal hosts working on a wildcard bind but still refuses hostnames", async () => {
    running = await startConsoleServer({ port: 0, host: "0.0.0.0" });
    const port = new URL(running.url).port;

    const lan = await rawRequest("/", { host: `192.0.2.10:${port}` });
    expect(lan.status).toBe(200);

    const named = await rawRequest("/", { host: `rebind.example:${port}` });
    expect(named.status).toBe(421);
    expect(named.body).not.toContain(running.token);

    const wrongPort = await rawRequest("/", { host: "192.0.2.10:1" });
    expect(wrongPort.status).toBe(421);
  });

  it("does not report favicon requests as server errors", async () => {
    running = await startConsoleServer({ port: 0 });

    const response = await fetch(`${running.url}favicon.ico`);
    expect(response.status).toBe(204);
  });

  it("serves actionable agent configuration details", async () => {
    running = await startConsoleServer({ port: 0 });

    const state = await fetchJson("api/state");
    const codex = state.agents.find((agent: { id: string }) => agent.id === "codex");
    const omnigent = state.agents.find((agent: { id: string }) => agent.id === "omnigent");

    expect(codex.mcp.snippet).toContain("[mcp_servers.s-gw]");
    expect(codex.mcp.configPaths).toContain("~/.codex/config.toml");
    expect(codex.snippetCommand).toBe("s-gw agent mcp-snippet codex");
    expect(codex.guardCommand).toBe("s-gw run codex");
    expect(codex.codeGuard.supported).toBe(true);
    expect(omnigent.mcp.supported).toBe(false);
    expect(omnigent.mcp.snippet).toBeNull();
  });

  it("renders self-contained MCP snippets with only the validated authority environment", () => {
    const runtime = "/Applications/s-gw.app/Contents/Resources/s-gw-runtime";
    const primaryHome = path.join(tmpHome, "primary-ledger");
    const recoveryHome = path.join(tmpHome, "recovery-ledger");
    const mcp = consoleMcpSnippet({
      homeDir: tmpHome,
      sgwHome: primaryHome,
      platform: "darwin",
      env: {
        HOME: tmpHome,
        SGW_RECOVERY_HOME: "recovery-ledger",
        SGW_KEYCHAIN_SERVICE: "com.example.s-gw.master",
        SGW_KEYCHAIN_ACCOUNT: "ordinary-user",
        SGW_SECRET_KEYCHAIN_SERVICE: "com.example.s-gw.secret",
        SGW_SECRET_BACKEND: " LOCAL ",
        SGW_EXECUTION_ENGINE: " RUST ",
        SGW_MASTER_PASSPHRASE: "must-not-be-written",
        AWS_SECRET_ACCESS_KEY: "must-not-be-written"
      }
    }, {
      packageRoot: path.posix.join(runtime, "package"),
      nodePath: path.posix.join(runtime, "node", "bin", "node"),
      mcpPath: path.posix.join(runtime, "package", "dist", "mcp-server.js"),
      isSelfContainedMacApp: true
    });

    expect(mcp.options).toEqual({
      command: path.posix.join(runtime, "node", "bin", "node"),
      args: [path.posix.join(runtime, "package", "dist", "mcp-server.js")],
      env: {
        SGW_HOME: primaryHome,
        SGW_RECOVERY_HOME: recoveryHome,
        SGW_KEYCHAIN_SERVICE: "com.example.s-gw.master",
        SGW_KEYCHAIN_ACCOUNT: "ordinary-user",
        SGW_SECRET_KEYCHAIN_SERVICE: "com.example.s-gw.secret",
        SGW_SECRET_BACKEND: "local",
        SGW_EXECUTION_ENGINE: "rust"
      }
    });
    expect(mcp.cliCommand).toBe(path.posix.join(runtime, "bin", "s-gw"));
  });

  it("installs and uninstalls a detected agent through the console API", async () => {
    const binDir = path.join(tmpHome, "bin");
    mkdirSync(binDir, { recursive: true });
    const commandPath = path.join(binDir, process.platform === "win32" ? "codex.cmd" : "codex");
    writeFileSync(commandPath, process.platform === "win32" ? "@exit /b 0\r\n" : "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    if (process.platform !== "win32") chmodSync(commandPath, 0o755);
    const mcpPath = path.join(binDir, process.platform === "win32" ? "s-gw-mcp.cmd" : "s-gw-mcp");
    writeFileSync(mcpPath, process.platform === "win32" ? "@exit /b 0\r\n" : "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    if (process.platform !== "win32") chmodSync(mcpPath, 0o755);

    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: binDir });
    const before = await fetchJson("api/state");
    expect(before.metrics.activeAgents).toBe(0);
    expect(before.agents.find((agent: { id: string }) => agent.id === "codex").integration).toMatchObject({
      detected: true,
      state: "available"
    });

    const connected = await fetchJson("api/agents/codex/install", { method: "POST", body: {} });
    expect(connected.result).toMatchObject({ state: "installed", changed: true });
    const configPath = path.join(tmpHome, ".codex", "config.toml");
    expect(readFileSync(configPath, "utf8")).toContain("[mcp_servers.s-gw]");
    expect(existsSync(path.join(tmpHome, ".codex", "skills", "s-gw", "SKILL.md"))).toBe(true);

    const after = await fetchJson("api/state");
    expect(after.metrics.activeAgents).toBe(1);
    expect(after.agents.find((agent: { id: string }) => agent.id === "codex").integration.state).toBe("installed");

    const disconnected = await fetchJson("api/agents/codex/uninstall", { method: "POST", body: {} });
    expect(disconnected.result.changed).toBe(true);
    expect(readFileSync(configPath, "utf8")).not.toContain("mcp_servers.s-gw");
  });

  it("counts active agents from the same Installed and Partial states the cards show", async () => {
    const binDir = path.join(tmpHome, "bin");
    mkdirSync(binDir, { recursive: true });
    const commandPath = path.join(binDir, process.platform === "win32" ? "codex.cmd" : "codex");
    writeFileSync(commandPath, process.platform === "win32" ? "@exit /b 0\r\n" : "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    if (process.platform !== "win32") chmodSync(commandPath, 0o755);
    const mcpPath = path.join(binDir, process.platform === "win32" ? "s-gw-mcp.cmd" : "s-gw-mcp");
    writeFileSync(mcpPath, process.platform === "win32" ? "@exit /b 0\r\n" : "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    if (process.platform !== "win32") chmodSync(mcpPath, 0o755);

    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: binDir });
    await fetchJson("api/agents/codex/install", { method: "POST", body: {} });
    const skillPath = path.join(tmpHome, ".codex", "skills", "s-gw", "SKILL.md");

    // skill gone, MCP still registered: the card says Partial and it still counts
    rmSync(skillPath);
    const partial = await fetchJson("api/state");
    const partialCodex = partial.agents.find((agent: { id: string }) => agent.id === "codex").integration;
    expect(partialCodex.state).toBe("partial");
    expect(partialCodex.skill.state).toBe("missing");
    expect(partial.metrics.activeAgents).toBe(1);

    // user edited the skill: the card says Conflict, so it is not counted as set up
    writeFileSync(skillPath, "edited by hand\n");
    const conflict = await fetchJson("api/state");
    const conflictCodex = conflict.agents.find((agent: { id: string }) => agent.id === "codex").integration;
    expect(conflictCodex.state).toBe("conflict");
    expect(conflictCodex.mcp.state).toBe("installed");
    expect(conflict.metrics.activeAgents).toBe(0);
  });

  it("keeps the console available when agent ownership metadata is malformed", async () => {
    const manifestPath = path.join(tmpHome, ".s-gw", "agent-integrations.json");
    mkdirSync(path.dirname(manifestPath), { recursive: true });
    writeFileSync(manifestPath, "{ not valid json");

    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome });
    const state = await fetchJson("api/state");
    expect(state.ready).toBeTypeOf("boolean");
    expect(state.agents.find((agent: { id: string }) => agent.id === "codex").integration).toMatchObject({
      state: "conflict"
    });

    const result = await fetchJson("api/agents/codex/install", { method: "POST", body: {} });
    expect(result.result).toMatchObject({ state: "conflict", changed: false });
    expect(readFileSync(manifestPath, "utf8")).toBe("{ not valid json");
  });

  it("publishes an available release to console clients", async () => {
    const installer = process.platform === "darwin"
      ? "s-gw-0.1.1-macos.dmg"
      : process.platform === "win32" ? "s-gw-0.1.1-windows.zip" : "s-gw-0.1.1.tgz";
    const checker = new ReleaseChecker({
      cachePath: path.join(tmpHome, "update.json"),
      currentVersion: "0.1.0",
      enabled: true,
      fetcher: async () => new Response(JSON.stringify([{
        tag_name: "v0.1.1",
        html_url: "https://github.com/sgateway/s-gw/releases/tag/v0.1.1",
        draft: false,
        prerelease: false,
        published_at: "2026-07-04T00:00:00.000Z",
        assets: [
          { name: installer, state: "uploaded" },
          { name: `${installer}.sha256`, state: "uploaded" }
        ]
      }]), { status: 200 })
    });
    await checker.check(true);
    running = await startConsoleServer({ port: 0, updateChecker: checker });

    const state = await fetchJson("api/state");
    expect(state.update).toMatchObject({
      currentVersion: "0.1.0",
      latestVersion: "0.1.1",
      available: true,
      installerReady: true,
      prerelease: false
    });
  });

  it("runs a secret-backed command through the HTTP console lifecycle", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "console-e2e",
        type: "api-token",
        value: "console-e2e-secret-value-1234567890",
        injectEnv: "SGW_E2E_TOKEN",
        allowedCommands: [process.execPath]
      }
    });
    expect(created.handle).toMatch(/^s-gw:api-token:/);

    const request = await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", "console.log(process.env.SGW_E2E_TOKEN)"],
        injectEnv: "SGW_E2E_TOKEN",
        reason: "Codex console e2e"
      }
    });
    expect(request.state).toBe("pending");

    const early = await fetch(`${running.url}api/requests/${request.id}/execute`, {
      method: "POST",
      headers: authHeaders(),
      body: "{}"
    });
    expect(early.status).toBe(409);

    const stateBefore = await fetchJson("api/state");
    expect(stateBefore.metrics.localSecrets).toBe(1);
    expect(stateBefore.metrics.pendingApprovals).toBe(1);
    expect(stateBefore.pendingRequests[0].id).toBe(request.id);

    const approved = await fetchJson(`api/requests/${request.id}/approve`, {
      method: "POST",
      body: {}
    });
    expect(approved.state).toBe("approved");

    const executed = await fetchJson(`api/requests/${request.id}/execute`, {
      method: "POST",
      body: {}
    });
    expect(executed.exitCode).toBe(0);
    expect(executed.stdout).not.toContain("console-e2e-secret-value");
    expect(executed.stdout).toContain(`<<SGW_SECRET:${created.handle}>>`);
    expect(executed.proof).toMatch(/^s-gw-proof:/);

    const second = await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", "console.log('should-not-run')"],
        injectEnv: "SGW_E2E_TOKEN",
        reason: "Codex second request"
      }
    });
    const denied = await fetchJson(`api/requests/${second.id}/deny`, {
      method: "POST",
      body: {}
    });
    expect(denied.state).toBe("denied");

    const deniedExecute = await fetch(`${running.url}api/requests/${second.id}/execute`, {
      method: "POST",
      headers: authHeaders(),
      body: "{}"
    });
    expect(deniedExecute.status).toBe(409);

    const csv = await fetchText("api/audit.csv");
    expect(csv).toContain("request.executed");
    expect(csv).toContain("request.denied");
    expect(csv).not.toContain("console-e2e-secret-value");
  });

  it("saves linked template handles with non-secret details and keeps plain handles unchanged", async () => {
    running = await startConsoleServer({ port: 0 });

    const plain = await fetchJson("api/secrets", {
      method: "POST",
      body: { name: "plain-console", type: "api-token", value: "console-plain-secret-value-1234567890" }
    });
    expect(plain).not.toHaveProperty("details");

    const first = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "Synthetic deploy Access key ID",
        type: "access-key",
        value: "console-template-id-value-1234567890",
        injectEnv: "AWS_ACCESS_KEY_ID",
        allowedCommands: ["aws"],
        details: {
          item: "Synthetic deploy",
          field: "Access key ID",
          fields: [{ label: "Region", kind: "text", value: "us-west-2", env: "AWS_REGION" }],
          expiresAt: "2027-03-31",
          notes: "synthetic note",
          tags: ["prod", "prod", "aws"]
        }
      }
    });
    const second = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "Synthetic deploy Secret access key",
        type: "access-key",
        value: "console-template-secret-value-1234567890",
        injectEnv: "AWS_SECRET_ACCESS_KEY",
        allowedCommands: ["aws"],
        details: { item: "Synthetic deploy", field: "Secret access key", linkedTo: first.handle, expiresAt: "2027-03-31" }
      }
    });
    expect(first.details).toEqual({
      item: "Synthetic deploy",
      field: "Access key ID",
      fields: [{ label: "Region", kind: "text", value: "us-west-2", env: "AWS_REGION" }],
      expiresAt: "2027-03-31",
      notes: "synthetic note",
      tags: ["prod", "aws"]
    });
    expect(second.details.linkedTo).toBe(first.handle);

    const state = await fetchJson("api/state");
    const byHandle = new Map(state.handles.map((handle: { handle: string }) => [handle.handle, handle]));
    expect(byHandle.get(plain.handle)).not.toHaveProperty("details");
    expect((byHandle.get(first.handle) as { details: unknown }).details).toEqual(first.details);
    expect(JSON.stringify(state)).not.toContain("console-template-secret-value");

    for (const details of [
      { fields: [{ label: "Region", kind: "secret", value: "x" }] },
      { fields: [{ label: "", kind: "text", value: "x" }] },
      { fields: [{ label: "Region", kind: "text", value: "x", env: "1BAD" }] },
      { expiresAt: "next week" },
      { tags: "prod" },
      "not-an-object"
    ]) {
      const response = await fetch(consoleUrl("api/secrets"), {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ name: "bad-details", type: "api-token", value: "console-bad-details-value-1234567890", details })
      });
      expect(response.status, JSON.stringify(details)).toBe(400);
    }
    const after = await fetchJson("api/state");
    expect(after.handles.some((handle: { name: string }) => handle.name === "bad-details")).toBe(false);
  });

  it("requires a single 1Password item for console linking", async () => {
    running = await startConsoleServer({ port: 0 });
    for (const route of ["api/onepassword/preview", "api/onepassword/import"]) {
      const response = await fetch(consoleUrl(route), {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ vault: "Dev", item: "   " })
      });
      expect(response.status).toBe(400);
      expect((await response.json()).error).toBe("item is required.");
    }
  });

  it("deletes a credential through the HTTP console API", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "delete-console",
        type: "api-token",
        value: "console-delete-secret-value-1234567890",
        injectEnv: "SGW_DELETE_TOKEN",
        allowedCommands: [process.execPath]
      }
    });

    const request = await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", "console.log(process.env.SGW_DELETE_TOKEN)"],
        injectEnv: "SGW_DELETE_TOKEN",
        reason: "Codex pending before delete"
      }
    });
    expect(request.state).toBe("pending");

    const deleted = await fetchJson(`api/secrets/${encodeURIComponent(created.handle)}`, {
      method: "DELETE"
    });
    expect(deleted.handle).toBe(created.handle);
    expect(deleted.failedRequests.map((item: { id: string }) => item.id)).toEqual([request.id]);

    const state = await fetchJson("api/state");
    expect(state.metrics.localSecrets).toBe(0);
    expect(state.metrics.pendingApprovals).toBe(0);
    expect(state.handles).toHaveLength(0);
    expect(state.requests.find((item: { id: string }) => item.id === request.id).state).toBe("failed");
  });

  it("accepts scoped timed approval choices from the console API", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "console-grant",
        type: "api-token",
        value: "console-grant-secret-value-1234567890",
        injectEnv: "SGW_GRANT_TOKEN",
        allowedCommands: [process.execPath]
      }
    });
    const commandBody = {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log(process.env.SGW_GRANT_TOKEN)"],
      injectEnv: "SGW_GRANT_TOKEN"
    };

    const first = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Console grant", agentName: "Codex" }
    });
    expect(first.action.resolvedCommand).toBe(realpathSync.native(process.execPath));
    const approved = await fetchJson(`api/requests/${first.id}/approve`, {
      method: "POST",
      body: {
        mode: "timed-session",
        durationMs: 8 * 60 * 60 * 1000,
        agentScope: "same-agent"
      }
    });
    expect(approved.approvalGrantId).toMatch(/^grant_/);

    const sameAgent = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Console retry", agentName: "Codex" }
    });
    expect(sameAgent.state).toBe("approved");
    expect(sameAgent.approvalGrantId).toBe(approved.approvalGrantId);

    const otherAgent = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Console retry", agentName: "Claude" }
    });
    expect(otherAgent.state).toBe("pending");
  });

  it("lists and revokes approval grants through the console API", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "console-revoke-grant",
        type: "api-token",
        value: "console-revoke-grant-secret-value-1234567890",
        injectEnv: "SGW_REVOKE_GRANT_TOKEN",
        allowedCommands: [process.execPath]
      }
    });
    const commandBody = {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log(process.env.SGW_REVOKE_GRANT_TOKEN)"],
      injectEnv: "SGW_REVOKE_GRANT_TOKEN"
    };

    const first = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Codex console revoke grant" }
    });
    const approved = await fetchJson(`api/requests/${first.id}/approve`, {
      method: "POST",
      body: {
        mode: "timed-session",
        durationMs: 60 * 60 * 1000,
        agentScope: "same-agent"
      }
    });
    expect(approved.approvalGrantId).toMatch(/^grant_/);

    const grants = await fetchJson("api/approval/grants");
    expect(grants.map((grant: { id: string }) => grant.id)).toEqual([approved.approvalGrantId]);

    const stateBefore = await fetchJson("api/state");
    expect(stateBefore.approvalGrants).toHaveLength(1);

    const revoked = await fetchJson(`api/approval/grants/${approved.approvalGrantId}`, {
      method: "DELETE"
    });
    expect(revoked.id).toBe(approved.approvalGrantId);

    const afterRevoke = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Codex console after revoke" }
    });
    expect(afterRevoke.state).toBe("pending");
  });

  it("updates and auto-arranges approval policy rules through the console API", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Console Codex allow",
        decision: "allow",
        priority: 200,
        expiresAt: "2030-01-01T00:00:00.000Z",
        agents: ["Codex"],
        envBindings: [{ handle: "s-gw:api-token:console", injectEnv: "SGW_CONSOLE_POLICY_TOKEN" }],
        actionKinds: ["env_command"],
        commands: [process.execPath],
        resolvedCommands: [realpathSync.native(process.execPath)],
        injectEnvs: ["SGW_CONSOLE_POLICY_TOKEN"],
        sshPorts: [2222]
      }
    });
    expect(created.id).toMatch(/^policy_/);
    expect(created.conditions.agents).toEqual(["codex"]);
    expect(created.conditions.envBindings).toEqual([
      { handle: "s-gw:api-token:console", injectEnv: "SGW_CONSOLE_POLICY_TOKEN" }
    ]);
    expect(created.conditions.resolvedCommands).toEqual([realpathSync.native(process.execPath)]);
    expect(created.conditions.sshPorts).toEqual([2222]);
    const createdAt = created.createdAt;

    const state = await fetchJson("api/state");
    expect(state.approvalPolicyRules.map((rule: { id: string }) => rule.id)).toContain(created.id);

    const disabled = await fetchJson(`api/approval/policies/${created.id}`, {
      method: "PATCH",
      body: { enabled: false }
    });
    expect(disabled.enabled).toBe(false);

    const updated = await fetchJson(`api/approval/policies/${created.id}`, {
      method: "PUT",
      body: {
        name: "Console Claude deny aws",
        enabled: true,
        decision: "deny",
        agents: ["Claude"],
        sshPorts: [2200, 2222]
      }
    });
    expect(updated).toMatchObject({
      id: created.id,
      createdAt,
      name: "Console Claude deny aws",
      enabled: true,
      decision: "deny"
    });
    expect(updated.conditions).toMatchObject({
      agents: ["claude"],
      envBindings: [{ handle: "s-gw:api-token:console", injectEnv: "SGW_CONSOLE_POLICY_TOKEN" }],
      commands: [process.execPath],
      resolvedCommands: [realpathSync.native(process.execPath)],
      injectEnvs: ["SGW_CONSOLE_POLICY_TOKEN"],
      sshPorts: [2200, 2222]
    });
    expect(updated.expiresAt).toBe("2030-01-01T00:00:00.000Z");

    const noExpiry = await fetchJson(`api/approval/policies/${created.id}`, {
      method: "PUT",
      body: { expiresAt: null }
    });
    expect(noExpiry.expiresAt).toBeUndefined();
    expect(noExpiry.conditions.agents).toEqual(["claude"]);

    const broad = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Console Claude broad ask",
        decision: "ask",
        priority: 10,
        agents: ["Claude"]
      }
    });
    const arranged = await fetchJson("api/approval/policies/arrange", { method: "POST", body: {} });
    expect(arranged.reordered).toBeGreaterThan(0);
    expect(arranged.rules.map((rule: { id: string }) => rule.id)).toEqual([created.id, broad.id]);

    const ordered = await fetchJson("api/approval/policies");
    expect(ordered.map((rule: { id: string }) => rule.id)).toEqual([created.id, broad.id]);

    await fetchJson(`api/approval/policies/${broad.id}`, { method: "DELETE" });
    const deleted = await fetchJson(`api/approval/policies/${created.id}`, {
      method: "DELETE"
    });
    expect(deleted.id).toBe(created.id);

    const policies = await fetchJson("api/approval/policies");
    expect(policies).toHaveLength(0);
  });

  it("preserves omitted command scope and accepts an explicit Any command scope", async () => {
    running = await startConsoleServer({ port: 0 });

    const incomplete = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Legacy-style incomplete allow",
        decision: "allow",
        agents: ["Codex"],
        actionKinds: ["env_command"]
      }
    });
    expect(incomplete.conditions).not.toHaveProperty("commands");
    expect(incomplete.conditions).not.toHaveProperty("resolvedCommands");

    const anyCommand = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Codex Any command",
        decision: "allow",
        agents: ["Codex"],
        actionKinds: ["env_command"],
        commands: [],
        resolvedCommands: []
      }
    });
    expect(anyCommand.conditions.commands).toEqual([]);
    expect(anyCommand.conditions.resolvedCommands).toEqual([]);
  });

  it("rejects malformed policy constraints without widening an existing rule", async () => {
    running = await startConsoleServer({ port: 0 });
    const created = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Narrow console policy",
        decision: "allow",
        commands: [process.execPath],
        sshPorts: [22]
      }
    });
    const scoped = await fetchJson("api/approval/policies", {
      method: "POST",
      body: {
        name: "Exact binding policy",
        decision: "allow",
        envBindings: [{ handle: "s-gw:api-token:exact", injectEnv: "SGW_EXACT_TOKEN" }]
      }
    });
    const before = await fetchJson("api/approval/policies");

    const emptyUpdate = await fetch(consoleUrl(`api/approval/policies/${created.id}`), {
      method: "PUT",
      headers: authHeaders(),
      body: "{}"
    });
    expect(emptyUpdate.status).toBe(400);
    expect((await emptyUpdate.json()).error).toMatch(/at least one change/i);

    const badExpiry = await fetch(consoleUrl(`api/approval/policies/${created.id}`), {
      method: "PUT",
      headers: authHeaders(),
      body: JSON.stringify({ expiresAt: "" })
    });
    expect(badExpiry.status).toBe(400);
    expect((await badExpiry.json()).error).toMatch(/expiresAt/i);

    const badPort = await fetch(consoleUrl("api/approval/policies"), {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({
        name: "Invalid port policy",
        decision: "allow",
        sshPorts: [0]
      })
    });
    expect(badPort.status).toBe(400);
    expect((await badPort.json()).error).toMatch(/sshPorts/i);

    const blankCommand = await fetch(consoleUrl("api/approval/policies"), {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({
        name: "Blank command policy",
        decision: "allow",
        commands: [""]
      })
    });
    expect(blankCommand.status).toBe(400);
    expect((await blankCommand.json()).error).toMatch(/commands.*non-empty/i);

    const typoedConstraint = await fetch(consoleUrl("api/approval/policies"), {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({
        name: "Typoed command policy",
        decision: "allow",
        command: process.execPath
      })
    });
    expect(typoedConstraint.status).toBe(400);
    expect((await typoedConstraint.json()).error).toMatch(/unsupported approval policy field.*command/i);

    const changedBindings = await fetch(consoleUrl(`api/approval/policies/${scoped.id}`), {
      method: "PUT",
      headers: authHeaders(),
      body: JSON.stringify({ envBindings: [] })
    });
    expect(changedBindings.status).toBe(409);
    expect((await changedBindings.json()).error).toMatch(/exact credential bindings/i);

    const clearedByNull = await fetch(consoleUrl(`api/approval/policies/${created.id}`), {
      method: "PUT",
      headers: authHeaders(),
      body: JSON.stringify({ commands: null })
    });
    expect(clearedByNull.status).toBe(400);
    expect((await clearedByNull.json()).error).toMatch(/commands.*array/i);
    expect(await fetchJson("api/approval/policies")).toEqual(before);
  });

  it("builds an agent to credential to action usage flow without exposing secret values", async () => {
    running = await startConsoleServer({ port: 0 });

    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "usage-flow-token",
        type: "api-token",
        value: "usage-flow-secret-value-1234567890",
        injectEnv: "SGW_USAGE_FLOW_TOKEN",
        allowedCommands: [process.execPath]
      }
    });
    const commandBody = {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log(process.env.SGW_USAGE_FLOW_TOKEN)"],
      injectEnv: "SGW_USAGE_FLOW_TOKEN"
    };

    const codex = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Usage flow", agentName: "Codex" }
    });
    const claude = await fetchJson("api/requests", {
      method: "POST",
      body: { ...commandBody, reason: "Usage flow", agentName: "Claude" }
    });
    await fetchJson(`api/requests/${codex.id}/approve`, { method: "POST", body: {} });
    await fetchJson(`api/requests/${codex.id}/execute`, { method: "POST", body: {} });
    await fetchJson(`api/requests/${claude.id}/deny`, { method: "POST", body: {} });

    const state = await fetchJson("api/state");
    expect(state.usageFlow.totalRequests).toBe(2);
    expect(state.usageFlow.nodes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: "agent:Codex", kind: "agent", count: 1 }),
        expect.objectContaining({ id: "agent:Claude", kind: "agent", count: 1 }),
        expect.objectContaining({ kind: "auth", label: "API token", count: 2 }),
        expect.objectContaining({ kind: "target", label: "Local command", count: 2 })
      ])
    );
    expect(state.usageFlow.links).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ source: "agent:Codex", value: 1 }),
        expect.objectContaining({ source: "agent:Claude", value: 1 }),
        expect.objectContaining({ source: "auth:api-token", target: "target:local-command", value: 2 })
      ])
    );
    expect(state.usageFlow.rows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ agent: "Codex", handle: created.handle, count: 1, authType: "API token", targetType: "Local command" }),
        expect.objectContaining({ agent: "Claude", handle: created.handle, count: 1, authType: "API token", targetType: "Local command" })
      ])
    );
    expect(state.usageFlow.entries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ requestId: codex.id, agent: "Codex", state: "executed" }),
        expect.objectContaining({ requestId: claude.id, agent: "Claude", state: "denied" })
      ])
    );
    expect(state.usageFlow.entries.every((entry: Record<string, unknown>) => !("count" in entry))).toBe(true);
    expect(JSON.stringify(state.usageFlow)).not.toContain("usage-flow-secret-value");
  });

  it("reports per-credential usage and unused handles in the console state", async () => {
    running = await startConsoleServer({ port: 0 });

    const used = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "usage-used-token",
        type: "api-token",
        value: "usage-used-secret-value-1234567890",
        injectEnv: "SGW_USAGE_USED_TOKEN",
        allowedCommands: [process.execPath]
      }
    });
    const idle = await fetchJson("api/secrets", {
      method: "POST",
      body: { name: "usage-idle-token", type: "api-token", value: "usage-idle-secret-value-1234567890" }
    });
    const request = await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: used.handle,
        command: process.execPath,
        args: ["-e", "process.exit(0)"],
        injectEnv: "SGW_USAGE_USED_TOKEN",
        reason: "Usage report",
        agentName: "Codex"
      }
    });
    await fetchJson(`api/requests/${request.id}/approve`, { method: "POST", body: {} });
    await fetchJson(`api/requests/${request.id}/execute`, { method: "POST", body: {} });

    const state = await fetchJson("api/state");
    const byHandle = new Map(state.credentialUsage.credentials.map((row: { handle: string }) => [row.handle, row]));
    expect(state.credentialUsage.historyStartsAt).toEqual(expect.any(String));
    expect(byHandle.get(used.handle)).toMatchObject({
      useCount: 1,
      lastUsedAt: expect.any(String),
      agents: [{ name: "Codex", count: 1 }],
      commands: [{ name: path.basename(process.execPath), count: 1 }],
      historyCoversLifetime: true
    });
    expect(byHandle.get(idle.handle)).toMatchObject({ useCount: 0, lastUsedAt: null, historyCoversLifetime: true });
    expect(JSON.stringify(state.credentialUsage)).not.toContain("secret-value");
  });

  it("shows real SSH destinations without treating shell text as a host", async () => {
    running = await startConsoleServer({ port: 0 });
    const toolDir = path.join(tmpHome, "usage-flow-tools");
    mkdirSync(toolDir, { recursive: true });
    const sshCommand = writeFixtureExecutable(path.join(toolDir, "ssh"));
    const wrapperCommand = writeFixtureExecutable(path.join(toolDir, "openclaw-sgw-wrapper"));
    const created = await fetchJson("api/secrets", {
      method: "POST",
      body: {
        name: "usage-flow-ssh-key",
        type: "private-key",
        provider: "ssh",
        value: "usage-flow-ssh-secret-value-1234567890",
        injectEnv: "SGW_USAGE_FLOW_SSH_KEY",
        allowedCommands: [sshCommand, wrapperCommand]
      }
    });

    await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: created.handle,
        command: sshCommand,
        args: ["-p", "2222", "ubuntu@ec2-01.internal", "hostname"],
        injectEnv: "SGW_USAGE_FLOW_SSH_KEY",
        reason: "Codex SSH destination"
      }
    });
    await fetchJson("api/requests", {
      method: "POST",
      body: {
        handle: created.handle,
        command: wrapperCommand,
        args: ["node -e 'console.log(pkg.name + \"@\" + pkg.version)'"],
        injectEnv: "SGW_USAGE_FLOW_SSH_KEY",
        reason: "Codex local wrapper"
      }
    });

    const state = await fetchJson("api/state");
    expect(state.usageFlow.entries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ targetType: "SSH server", target: "ubuntu@ec2-01.internal" }),
        expect.objectContaining({ targetType: "Local command", target: "node -e 'console.log(pkg.name + \"@\" + pkg.version)'" })
      ])
    );
  }, 15_000);

  it("reports a ready readiness verdict when an unlock source is configured", async () => {
    running = await startConsoleServer({ port: 0 });

    const state = await fetchJson("api/state");
    expect(state.ready).toBe(true);
    expect(state.readiness.ok).toBe(true);
    expect(state.readiness.blockers).toEqual([]);
  });

  it("reports a not-ready verdict with an actionable blocker when no unlock source exists", async () => {
    delete process.env.SGW_MASTER_PASSPHRASE;
    running = await startConsoleServer({ port: 0 });

    const state = await fetchJson("api/state");
    expect(state.ready).toBe(false);
    expect(state.readiness.ok).toBe(false);
    expect(state.readiness.blockers.length).toBeGreaterThan(0);
    expect(state.readiness.blockers.join(" ")).toMatch(/s-gw setup/);
    // The verdict relays the env var *name* as guidance, but must never carry a value.
    expect(JSON.stringify(state.readiness)).not.toContain(["SGW_MASTER_PASSPHRASE", "="].join(""));
  });

  it("can scan and persist tokenized text through the console API", async () => {
    running = await startConsoleServer({ port: 0 });
    const raw = fakeOpenAiToken();

    const result = await fetchJson("api/scan", {
      method: "POST",
      body: {
        text: `OPENAI_API_KEY=${raw}`,
        persist: true,
        source: "console-text"
      }
    });

    expect(result.tokenizedText).toContain("<<SGW_SECRET:");
    expect(result.tokenizedText).not.toContain(raw);
    expect(result.findings[0].provider).toBe("openai");

    const state = await fetchJson("api/state");
    expect(state.credentials.some((item: { provider: string }) => item.provider === "openai")).toBe(true);
  });
});

function writeFixtureExecutable(requestedPath: string): string {
  const executablePath = process.platform === "win32" ? `${requestedPath}.exe` : requestedPath;
  if (process.platform === "win32") {
    copyFileSync(process.execPath, executablePath);
  } else {
    writeFileSync(executablePath, "#!/bin/sh\nexit 0\n", { mode: 0o700 });
  }
  chmodSync(executablePath, 0o700);
  return requestedPath;
}

async function fetchJson(pathName: string, options: { method?: string; body?: unknown } = {}) {
  const response = await fetch(consoleUrl(pathName), {
    method: options.method || "GET",
    headers: authHeaders(),
    body: options.body === undefined ? undefined : JSON.stringify(options.body)
  });

  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `HTTP ${response.status}`);
  }

  return payload;
}

async function fetchText(pathName: string): Promise<string> {
  const response = await fetch(consoleUrl(pathName), {
    headers: pathName.startsWith("api/") ? authHeaders() : undefined
  });
  expect(response.ok).toBe(true);
  return response.text();
}

function rawRequest(
  pathName: string,
  headers: Record<string, string>,
  method = "GET",
  body?: string
): Promise<{ status: number; body: string }> {
  const target = new URL(running!.url);
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port: Number(target.port), path: pathName, method, headers, setHost: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString("utf8") }));
        res.on("error", reject);
      }
    );
    req.on("error", reject);
    req.end(body);
  });
}

function consoleUrl(pathName: string): string {
  return new URL(pathName.replace(/^\/+/, ""), running!.url).toString();
}

function authHeaders(): Record<string, string> {
  return {
    "Content-Type": "application/json",
    "X-SGW-Console-Token": running!.token
  };
}
