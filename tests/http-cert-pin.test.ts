import { execFileSync } from "node:child_process";
import { randomUUID, X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, type Server, type RequestListener } from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { SecretStore } from "../src/store.js";
import { executeApprovedRequest } from "../src/executor.js";
import { buildHttpRequestAction, SGW_HTTP_COMMAND } from "../src/http-action.js";
import { httpsFixture } from "./helpers/https-fixture.js";
import type { HttpRequestSpec, SecretPolicy } from "../src/types.js";

vi.mock("node:dns/promises", async importOriginal => ({ ...await importOriginal<object>(), lookup: vi.fn() }));
const originalEnv = { ...process.env };
const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
let root = "";
const servers: Server[] = [];

afterEach(async () => {
  vi.restoreAllMocks(); process.env = { ...originalEnv };
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
  if (root) await rm(root, { recursive: true, force: true });
  if (root) await rm(`${root}-recovery`, { recursive: true, force: true });
  root = "";
});

function isolatedEnv(dir: string): NodeJS.ProcessEnv {
  return { ...originalEnv, SGW_HOME: path.join(dir, "store"), SGW_RECOVERY_HOME: `${dir}-recovery`, SGW_MASTER_PASSPHRASE: randomUUID(),
    SGW_DISABLE_KEYCHAIN: "1", SGW_DISABLE_ONEPASSWORD_BACKUP: "1", SGW_DISABLE_PROCESS_AGENT_DETECTION: "1" };
}

async function startServer(dir: string, listener: RequestListener) {
  const tls = await httpsFixture(dir);
  const server = createServer(tls, listener);
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("TLS fixture port missing");
  const pin = new X509Certificate(tls.cert).fingerprint256.replace(/:/g, "").toLowerCase();
  return { port: address.port, pin, cert: tls.cert, server };
}

async function fixture(listener: RequestListener, policy: Partial<SecretPolicy> = {}) {
  root = await mkdtemp(path.join(os.tmpdir(), "sgw-pin-test-"));
  Object.assign(process.env, isolatedEnv(root));
  const hits: { url: string; auth: string }[] = [];
  const srv = await startServer(root, (req, res) => { hits.push({ url: req.url || "", auth: String(req.headers.authorization || "") }); listener(req, res); });
  const store = new SecretStore(); await store.init();
  const value = `synthetic pin credential ${randomUUID()}`;
  const handle = await store.addSecret({ name: "pinned HTTPS fixture", type: "api-token", value,
    policy: { allowedCommands: [SGW_HTTP_COMMAND], allowedDestinations: [`127.0.0.1:${srv.port}`], ...policy } });
  const spec = (pathAndQuery = "/api/v1/status", extra: Partial<HttpRequestSpec> = {}): HttpRequestSpec =>
    ({ url: `https://127.0.0.1:${srv.port}${pathAndQuery}`, method: "GET", headers: {}, auth: { kind: "bearer" }, ...extra });
  const run = async (s: HttpRequestSpec) => {
    const request = await store.createRequest(handle.handle, buildHttpRequestAction(s), "pin fixture");
    await store.approveRequest(request.id);
    return executeApprovedRequest(store, request.id);
  };
  return { store, handle, value, hits, spec, run, ...srv };
}

describe("pinned HTTPS for self-signed endpoints", () => {
  it("trusts exactly the pinned self-signed certificate and keeps ordinary trust for unpinned requests", async () => {
    const f = await fixture((_req, res) => res.end("pinned ok"));
    const unpinned = f.run(f.spec());
    await expect(unpinned).rejects.toThrow();
    expect(f.hits).toEqual([]);
    for (const form of [f.pin, `sha256:${f.pin.toUpperCase()}`, f.pin.match(/../g)!.join(":")]) {
      f.hits.length = 0;
      const result = await f.run(f.spec("/api/v1/status", { pinSha256: form }));
      expect(JSON.parse(result.stdout).body).toBe("pinned ok");
      expect(f.hits).toEqual([{ url: "/api/v1/status", auth: `Bearer ${f.value}` }]);
    }
  });

  it("never sends authentication material to a certificate that does not match the pin", async () => {
    const f = await fixture((_req, res) => res.end("must not be reached"));
    const wrong = f.pin.replace(/^./, c => (c === "0" ? "1" : "0"));
    let message = "";
    try { await f.run(f.spec("/api/v1/status", { pinSha256: wrong })); } catch (error) { message = (error as Error).message; }
    expect(message).toContain("does not match the approved SHA-256 pin");
    expect(message).not.toContain(f.value);
    expect(f.hits).toEqual([]);
    expect(() => buildHttpRequestAction(f.spec("/x", { pinSha256: "abc" }))).toThrow("64 hex");
  });

  it("does not follow a redirect from a pinned endpoint", async () => {
    const f = await fixture((_req, res) => { res.writeHead(302, { location: "https://127.0.0.1:1/elsewhere" }); res.end(); });
    const result = await f.run(f.spec("/api/v1/status", { pinSha256: f.pin }));
    expect(result.stderr).toContain("redirect was not followed");
    expect(f.hits).toHaveLength(1);
  });

  it("binds the pin into the approval action so a different pin needs its own approval", async () => {
    const f = await fixture((_req, res) => res.end("ok"));
    const first = await f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec("/api/v1/status", { pinSha256: f.pin })), "pin a");
    const other = await f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec("/api/v1/status", { pinSha256: "f".repeat(64) })), "pin b");
    await f.store.approveRequest(first.id);
    expect((await f.store.getRequest(other.id)).state).not.toBe("approved");
    const plain = await f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec()), "no pin");
    expect(plain.state).not.toBe("approved");
  });
});

describe("per-handle path allowlists", () => {
  it("allows only listed path prefixes and refuses normalization or encoding tricks before any credential is used", async () => {
    const f = await fixture((_req, res) => res.end("scoped"), { allowedPaths: ["/api/v1"] });
    expect(JSON.parse((await f.run(f.spec("/api/v1/status?x=1", { pinSha256: f.pin }))).stdout).body).toBe("scoped");
    expect(JSON.parse((await f.run(f.spec("/api/v1", { pinSha256: f.pin }))).stdout).body).toBe("scoped");
    f.hits.length = 0;
    for (const bad of ["/admin", "/api/v10/status", "/api/v1/../admin", "/api/v1/%2e%2e/admin", "/api/v1%2fadmin/..", "/api/v1/a%5cb", "/api/v1/a%252fb", "/API/v1/status", "/api/v1\\..\\admin"]) {
      await expect(f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec(bad, { pinSha256: f.pin })), "scope"), bad).rejects.toThrow(/path|encoded/i);
    }
    expect(f.hits).toEqual([]);
  });

  it("revalidates the path scope at execution time when the policy narrows after approval", async () => {
    const f = await fixture((_req, res) => res.end("scoped"), { allowedPaths: ["/api"] });
    const request = await f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec("/api/v1/status", { pinSha256: f.pin })), "narrow");
    await f.store.approveRequest(request.id);
    // No public narrowing call exists, so edit the stored policy the way a console edit would.
    await (f.store as unknown as { mutate: (fn: (state: { secrets: { handle: string; policy: SecretPolicy }[] }) => void) => Promise<void> }).mutate(state => {
      state.secrets.find(item => item.handle === f.handle.handle)!.policy.allowedPaths = ["/other"];
    });
    await expect(executeApprovedRequest(f.store, request.id)).rejects.toThrow(/path/i);
    expect(f.hits).toEqual([]);
  });

  it("limits pinned requests to the pins in the handle policy and rejects unsafe path rules", async () => {
    const f = await fixture((_req, res) => res.end("ok"), { allowedPins: ["a".repeat(64)] });
    await expect(f.store.createRequest(f.handle.handle, buildHttpRequestAction(f.spec("/x", { pinSha256: f.pin })), "pin scope")).rejects.toThrow("pin is not allowed");
    await f.store.allowCertificatePin(f.handle.handle, `sha256:${f.pin}`);
    expect((await f.run(f.spec("/x", { pinSha256: f.pin }))).exitCode).toBe(0);
    for (const rule of ["api", "/a/../b", "/a%2fb", "/a?b", "/a b", "/a\\b"]) await expect(f.store.allowPath(f.handle.handle, rule), rule).rejects.toThrow("Allowed paths");
    expect((await f.store.allowPath(f.handle.handle, "/api/v1/")).policy.allowedPaths).toEqual(["/api/v1"]);
  });
});

describe("CLI and MCP share the same validation", () => {
  it("creates identical pinned requests and rejects the same bad input", async () => {
    root = await mkdtemp(path.join(os.tmpdir(), "sgw-pin-iso-"));
    const env = isolatedEnv(root) as Record<string, string>;
    const cli = (args: string[], input?: string) => execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], { cwd: repoRoot, env, input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    cli(["init"]);
    const handle = JSON.parse(cli(["secret", "add", "--name", "iso", "--type", "api-token", "--value-stdin", "--allow-command", SGW_HTTP_COMMAND,
      "--allow-destination", "127.0.0.1:9443", "--allow-path", "/api/v1"], `synthetic iso ${randomUUID()}`)).handle as string;
    const url = "https://127.0.0.1:9443/api/v1/status?z=1";
    const pin = "ab".repeat(32);
    const viaCli = JSON.parse(cli(["request", "http", handle, "--url", url, "--pin-sha256", `sha256:${pin}`, "--header", "X-Op: one", "--reason", "iso"]));

    const transport = new StdioClientTransport({ command: process.execPath, args: [tsxCli, "src/cli.ts", "mcp"], cwd: repoRoot, env, stderr: "pipe" });
    const client = new Client({ name: "pin-iso-client", version: "0.0.1" });
    await client.connect(transport);
    try {
      const call = async (args: Record<string, unknown>) => client.callTool({ name: "sgw_request_http", arguments: { handle, auth: { kind: "bearer" }, ...args } });
      const text = (r: unknown) => ((r as { content: { text: string }[] }).content[0]?.text) || "";
      const viaMcp = JSON.parse(text(await call({ url, pinSha256: pin.toUpperCase(), headers: { "X-Op": "one" } })));
      expect(viaMcp.request.action.http).toEqual(viaCli.action.http);
      expect(viaMcp.request.action.http.pinSha256).toBe(pin);
      expect(viaMcp.request.action.args).toEqual(viaCli.action.args);

      const badPath = "https://127.0.0.1:9443/api/v1/../admin";
      const badPin = "xyz";
      expect(() => cli(["request", "http", handle, "--url", badPath, "--pin-sha256", pin])).toThrow(/path/i);
      expect(text(await call({ url: badPath, pinSha256: pin }))).toMatch(/path/i);
      expect(() => cli(["request", "http", handle, "--url", url, "--pin-sha256", badPin])).toThrow(/64 hex/);
      expect(text(await call({ url, pinSha256: badPin }))).toMatch(/64 hex/);
    } finally { await client.close(); }
  }, 60_000);
});

// TCP forwarder that holds the client's first bytes, so the TLS handshake to the real server finishes late.
function delayedForwarder(targetPort: number) {
  let release!: () => void;
  const released = new Promise<void>(resolve => { release = resolve; });
  let accepted!: () => void;
  const clientArrived = new Promise<void>(resolve => { accepted = resolve; });
  const sockets: net.Socket[] = [];
  const proxy = net.createServer(client => {
    sockets.push(client);
    accepted();
    client.pause();
    const upstream = net.connect(targetPort, "127.0.0.1");
    sockets.push(upstream);
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    void released.then(() => { client.pipe(upstream); upstream.pipe(client); client.resume(); });
  });
  const listening = new Promise<number>(resolve => proxy.listen(0, "127.0.0.1", () => resolve((proxy.address() as net.AddressInfo).port)));
  const close = async () => { for (const socket of sockets) socket.destroy(); await new Promise<void>(resolve => proxy.close(() => resolve())); };
  return { listening, release, clientArrived, close };
}

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

describe("authorization after a delayed pinned handshake", () => {
  async function delayedFixture(policy: Partial<SecretPolicy>) {
    root = await mkdtemp(path.join(os.tmpdir(), "sgw-pin-delay-"));
    Object.assign(process.env, isolatedEnv(root));
    const hits: string[] = [];
    const srv = await startServer(root, (req, res) => { hits.push(req.url || ""); res.end("must not be reached"); });
    const forwarder = delayedForwarder(srv.port);
    const proxyPort = await forwarder.listening;
    const store = new SecretStore(); await store.init();
    const value = `synthetic delayed credential ${randomUUID()}`;
    const handle = await store.addSecret({ name: "delayed pin fixture", type: "api-token", value,
      policy: { allowedCommands: [SGW_HTTP_COMMAND], allowedDestinations: [`127.0.0.1:${proxyPort}`], ...policy } });
    const spec: HttpRequestSpec = { url: `https://127.0.0.1:${proxyPort}/api/v1/status`, method: "GET", headers: {}, auth: { kind: "bearer" }, pinSha256: srv.pin };
    const request = await store.createRequest(handle.handle, buildHttpRequestAction(spec), "delayed handshake");
    await store.approveRequest(request.id);
    const reveal = vi.spyOn(store, "revealSecretForLocalUse");
    // Run the change inside the first direct authorization check that follows the release; the 250 ms monitor is skipped.
    let armed = false, changed = false;
    const original = store.assertOwnedRequestAuthorized.bind(store);
    const direct = vi.spyOn(store, "assertOwnedRequestAuthorized");
    const afterRelease: string[] = [];
    const onFirstDirectCheck = { fn: async () => {} };
    direct.mockImplementation(async id => {
      if (armed && !changed && !new Error().stack?.includes("checkAuthorization")) {
        changed = true;
        afterRelease.push("direct check");
        await onFirstDirectCheck.fn();
      }
      return original(id);
    });
    const outcome = (async () => {
      try { return { ok: true as const, result: await executeApprovedRequest(store, request.id) }; }
      catch (error) { return { ok: false as const, message: (error as Error).message }; }
    })();
    await forwarder.clientArrived;
    await sleep(60);
    return { store, handle, value, hits, reveal, outcome, forwarder, afterRelease, onFirstDirectCheck,
      releaseNow: () => { armed = true; forwarder.release(); } };
  }

  it("rechecks path scope after the handshake and sends nothing when the policy narrows in flight", async () => {
    const f = await delayedFixture({ allowedPaths: ["/api"] });
    f.onFirstDirectCheck.fn = async () => {
      await (f.store as unknown as { mutate: (fn: (state: { secrets: { handle: string; policy: SecretPolicy }[] }) => void) => Promise<void> }).mutate(state => {
        state.secrets.find(item => item.handle === f.handle.handle)!.policy.allowedPaths = ["/other"];
      });
    };
    expect(f.reveal).not.toHaveBeenCalled();
    f.releaseNow();
    const outcome = await f.outcome;
    await f.forwarder.close();
    expect(outcome.ok).toBe(false);
    expect(outcome.ok ? "" : outcome.message).toMatch(/path|authorization/i);
    expect(outcome.ok ? "" : outcome.message).not.toContain(f.value);
    expect(f.afterRelease).toEqual(["direct check"]);
    expect(f.hits).toEqual([]);
    expect(f.reveal).not.toHaveBeenCalled();
  });

  it("rechecks live policy after the handshake and sends nothing when a deny rule appears in flight", async () => {
    const f = await delayedFixture({});
    f.onFirstDirectCheck.fn = async () => {
      await f.store.addApprovalPolicyRule({ name: "deny in flight", decision: "deny", conditions: { handles: [f.handle.handle], actionKinds: ["http_request"] } });
    };
    f.releaseNow();
    const outcome = await f.outcome;
    await f.forwarder.close();
    expect(outcome.ok).toBe(false);
    expect(outcome.ok ? "" : outcome.message).toMatch(/denied|authorization/i);
    expect(f.hits).toEqual([]);
    expect(f.reveal).not.toHaveBeenCalled();
  });

  it("still sends one authenticated request when nothing changes during the delay", async () => {
    const f = await delayedFixture({ allowedPaths: ["/api"] });
    f.releaseNow();
    const outcome = await f.outcome;
    await f.forwarder.close();
    expect(outcome.ok).toBe(true);
    expect(f.hits).toEqual(["/api/v1/status"]);
    expect(f.reveal).toHaveBeenCalledTimes(1);
  });
});

describe("CLI flags that narrow access never drop silently", () => {
  it("rejects bare, empty and repeated pin and path flags without creating a handle or request", async () => {
    root = await mkdtemp(path.join(os.tmpdir(), "sgw-pin-flags-"));
    const env = isolatedEnv(root) as Record<string, string>;
    const run = (args: string[], input?: string) => execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], { cwd: repoRoot, env, input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] });
    const fails = (args: string[], input?: string) => { try { run(args, input); return ""; } catch (error) { return String((error as { stderr?: string }).stderr); } };
    run(["init"]);
    const handle = JSON.parse(run(["secret", "add", "--name", "flags", "--type", "api-token", "--value-stdin", "--allow-command", SGW_HTTP_COMMAND,
      "--allow-destination", "127.0.0.1:9443"], `synthetic flags ${randomUUID()}`)).handle as string;
    const count = () => ({ handles: (JSON.parse(run(["secret", "list"])) as unknown[]).length, requests: (JSON.parse(run(["requests"])) as unknown[]).length });
    const before = count();
    const pin = "ab".repeat(32);
    const base = ["request", "http", handle, "--url", "https://127.0.0.1:9443/api/v1/status"];
    for (const flags of [["--pin-sha256"], ["--pin-sha256="], ["--pin-sha256", ""], ["--pin-sha256", pin, "--pin-sha256"], ["--pin-sha256", pin, "--pin-sha256", pin],
      ["--pin-sha256", "--url", "https://127.0.0.1:9443/x"]]) {
      expect(fails([...base, ...flags]), flags.join(" ")).toMatch(/--pin-sha256|64 hex|Missing/);
    }
    for (const flags of [["--allow-path"], ["--allow-path="], ["--allow-path", ""], ["--allow-path", "/api", "--allow-path"], ["--allow-pin"], ["--allow-pin", pin, "--allow-pin="]]) {
      expect(fails(["secret", "add", "--name", "narrow", "--type", "api-token", "--value-stdin", "--allow-command", SGW_HTTP_COMMAND, ...flags], "synthetic narrow value"), flags.join(" ")).toMatch(/needs a value|Allowed paths|64 hex/);
    }
    for (const [sub, flag] of [["allow-path", "--path"], ["allow-pin", "--sha256"]] as const) {
      for (const flags of [[flag], [`${flag}=`], [flag, ""], [flag, "/a", flag, "/b"]]) {
        expect(fails(["secret", sub, handle, ...flags]), `${sub} ${flags.join(" ")}`).toMatch(/needs a value|only once|Missing|Allowed paths|64 hex/);
      }
    }
    expect(count()).toEqual(before);
    expect(JSON.parse(run(["secret", "list"])).find((item: { handle: string }) => item.handle === handle).policy.allowedPaths).toBeUndefined();
    // MCP rejects the same empty values.
    const transport = new StdioClientTransport({ command: process.execPath, args: [tsxCli, "src/cli.ts", "mcp"], cwd: repoRoot, env, stderr: "pipe" });
    const client = new Client({ name: "pin-flags-client", version: "0.0.1" });
    await client.connect(transport);
    try {
      const reply = await client.callTool({ name: "sgw_request_http", arguments: { handle, url: "https://127.0.0.1:9443/api/v1/status", auth: { kind: "bearer" }, pinSha256: "" } });
      expect(JSON.stringify(reply)).toMatch(/64 hex/);
    } finally { await client.close(); }
    expect(count()).toEqual(before);
  }, 120_000);
});

describe("native macOS approval card", () => {
  it("decodes the pin and states the pinned-only trust mode without adding credentials", async () => {
    const swift = await readFile(path.join(repoRoot, "native/macos-app/Sources/SgwMac/Models/Models.swift"), "utf8");
    expect(swift).toContain("let pinSha256: String?");
    expect(swift).toContain("Certificate pin: sha256:\\(pinSha256)");
    expect(swift).toContain("pinned certificate only");
    expect(swift).toContain("skips the certificate authority and hostname checks");
    expect(swift).toMatch(/\\\(method\) \\\(url\)\\\(trust\)/);
  });
});
