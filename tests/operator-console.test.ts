import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { createServer, type AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { checkOperatorConsoleStart, reservedServicePorts, type OperatorStartCheck } from "../src/operator-console.js";

const canChmod = process.platform !== "win32" && process.getuid?.() !== 0;
// Service discovery reads LaunchAgents through /usr/bin/plutil, which only exists on macOS.
const isMac = process.platform === "darwin";

let tmpRoot = "";
let pkgCli = "";
let pkgNode = "";
let sgwHome = "";
let userHome = "";
let running: RunningConsoleServer | undefined;
let oldEnv: NodeJS.ProcessEnv;

beforeEach(async () => {
  oldEnv = { ...process.env };
  tmpRoot = await mkdtemp(path.join(os.tmpdir(), "sgw-operator-"));
  sgwHome = path.join(tmpRoot, "state");
  userHome = path.join(tmpRoot, "user");
  mkdirSync(userHome, { recursive: true });
  // A synthetic s-gw package, so service definitions can point at a real installed CLI.
  mkdirSync(path.join(tmpRoot, "pkg", "dist"), { recursive: true });
  writeFileSync(path.join(tmpRoot, "pkg", "package.json"), JSON.stringify({ name: "@s-gw/s-gw", bin: { "s-gw": "./dist/cli.js" } }));
  pkgCli = path.join(tmpRoot, "pkg", "dist", "cli.js");
  writeFileSync(pkgCli, "");
  pkgNode = path.join(tmpRoot, "pkg", "node");
  writeFileSync(pkgNode, "");
  process.env.SGW_HOME = sgwHome;
  process.env.SGW_RECOVERY_HOME = path.join(tmpRoot, "recovery");
  process.env.SGW_MASTER_PASSPHRASE = "operator console synthetic passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
});

afterEach(async () => {
  vi.useRealTimers();
  if (running) {
    await running.close();
    running = undefined;
  }
  process.env = oldEnv;
  if (tmpRoot) {
    if (canChmod) {
      // Undo the permission tests so cleanup can remove everything.
      for (const dir of [sgwHome, path.join(sgwHome, "run"), path.join(userHome, "Library", "LaunchAgents")]) {
        try { chmodSync(dir, 0o700); } catch { /* not created by this test */ }
      }
    }
    await rm(tmpRoot, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  }
});

function startCheck(overrides: Partial<OperatorStartCheck> = {}): OperatorStartCheck {
  return {
    platform: "darwin",
    stdinIsTTY: true,
    stderrIsTTY: true,
    host: "127.0.0.1",
    port: 18731,
    sgwHome,
    userHome,
    probePort: async () => {},
    ...overrides
  };
}

function writeAgentPlist(name: string, body: string): string {
  const dir = path.join(userHome, "Library", "LaunchAgents");
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  writeFileSync(file, `<?xml version="1.0"?><plist version="1.0"><dict>${body}</dict></plist>`);
  return file;
}

function writeSettings(content: string): void {
  mkdirSync(sgwHome, { recursive: true });
  writeFileSync(path.join(sgwHome, "console-settings.json"), content);
}

// A refusal must leave the s-gw home exactly as it found it: no store, no new files.
function homeEntries(): string[] {
  return existsSync(sgwHome) ? readdirSync(sgwHome).sort() : [];
}

describe("operator console start checks", () => {
  it("refuses non-macOS, non-terminal and non-loopback starts before anything else", async () => {
    const probe = vi.fn(async () => {});
    await expect(checkOperatorConsoleStart(startCheck({ platform: "linux", probePort: probe }))).rejects.toThrow(/macOS only/);
    await expect(checkOperatorConsoleStart(startCheck({ platform: "win32", probePort: probe }))).rejects.toThrow(/macOS only/);
    await expect(checkOperatorConsoleStart(startCheck({ stdinIsTTY: false, probePort: probe }))).rejects.toThrow(/interactive terminal/);
    await expect(checkOperatorConsoleStart(startCheck({ stderrIsTTY: false, probePort: probe }))).rejects.toThrow(/interactive terminal/);
    await expect(checkOperatorConsoleStart(startCheck({ host: "0.0.0.0", probePort: probe }))).rejects.toThrow(/127\.0\.0\.1/);
    await expect(checkOperatorConsoleStart(startCheck({ host: "localhost", probePort: probe }))).rejects.toThrow(/127\.0\.0\.1/);
    expect(probe).not.toHaveBeenCalled();
    expect(homeEntries()).toEqual([]);
  });

  it("never takes the default service port, even when nothing is installed or listening", async () => {
    expect([...reservedServicePorts(userHome)]).toEqual([8718]);
    await expect(checkOperatorConsoleStart(startCheck({ port: 8718 }))).rejects.toThrow(/will not use port 8718/);
  });

  it.runIf(isMac)("refuses the port of the installed console service and the menu bar's console URL", async () => {
    writeAgentPlist("com.s-gw.sgw.console.plist",
      `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string><string>--port</string><string>9123</string></array>`);
    writeAgentPlist("com.s-gw.sgw.menubar.plist",
      "<key>EnvironmentVariables</key><dict><key>SGW_CONSOLE_URL</key><string>http://127.0.0.1:9124/</string></dict>");

    expect([...reservedServicePorts(userHome)].sort()).toEqual([8718, 9123, 9124]);
    await expect(checkOperatorConsoleStart(startCheck({ port: 9123 }))).rejects.toThrow(/will not use port 9123/);
    await expect(checkOperatorConsoleStart(startCheck({ port: 9124 }))).rejects.toThrow(/will not use port 9124/);
    await expect(checkOperatorConsoleStart(startCheck({ port: 9125 }))).resolves.toBeUndefined();
  });

  it.runIf(isMac && canChmod)("refuses when the service definition exists but cannot be read", async () => {
    const plist = writeAgentPlist("com.s-gw.sgw.console.plist", "");
    chmodSync(plist, 0o000);
    try {
      await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell which port the s-gw service uses/);
    } finally {
      chmodSync(plist, 0o600);
    }
  });

  it.runIf(isMac)("reads binary, escaped and --port= service definitions the way launchd does", async () => {
    const plist = writeAgentPlist("com.s-gw.sgw.console.plist",
      `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli.replace(/\.js$/u, "&#x2E;js")}</string><string>con&#x73;ole</string><string>&#x2D;&#x2D;port</string><string>9&#x31;31</string></array>`);
    expect(reservedServicePorts(userHome).has(9131)).toBe(true);

    execFileSync("/usr/bin/plutil", ["-convert", "binary1", plist]);
    expect(readFileSync(plist).subarray(0, 6).toString()).toBe("bplist");
    expect(reservedServicePorts(userHome).has(9131)).toBe(true);
    await expect(checkOperatorConsoleStart(startCheck({ port: 9131 }))).rejects.toThrow(/will not use port 9131/);

    writeAgentPlist("com.s-gw.sgw.console.plist", `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string><string>--port=9132</string></array>`);
    expect(reservedServicePorts(userHome).has(9132)).toBe(true);

    writeAgentPlist("com.s-gw.sgw.console.plist", `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string></array>`);
    expect([...reservedServicePorts(userHome)]).toEqual([8718]);
  });

  it.runIf(isMac)("stops when a service definition cannot be understood instead of guessing a port", async () => {
    const cases = [
      `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string><string>--port</string><string>91x3</string></array>`,
      `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string><string>--port</string></array>`,
      `<key>ProgramArguments</key><array><string>${pkgNode}</string><string>${pkgCli}</string><string>console</string><string>--port=0</string></array>`,
      "<key>Program</key><string>/usr/bin/node</string>"
    ];
    for (const body of cases) {
      writeAgentPlist("com.s-gw.sgw.console.plist", body);
      await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell which port the s-gw service uses/);
    }

    const dir = path.join(userHome, "Library", "LaunchAgents");
    writeFileSync(path.join(dir, "com.s-gw.sgw.console.plist"), "not a plist at all");
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/could not read .*cannot tell which port/);

    rmSync(path.join(dir, "com.s-gw.sgw.console.plist"));
    writeAgentPlist("com.s-gw.sgw.menubar.plist",
      "<key>EnvironmentVariables</key><dict><key>SGW_CONSOLE_URL</key><string>not a url</string></dict>");
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell which console the menu bar uses/);
  });

  it("stops on a dangling service definition symlink", async () => {
    const dir = path.join(userHome, "Library", "LaunchAgents");
    mkdirSync(dir, { recursive: true });
    symlinkSync(path.join(tmpRoot, "gone.plist"), path.join(dir, "com.s-gw.sgw.console.plist"));
    const reader = vi.fn(() => ({}));
    await expect(checkOperatorConsoleStart(startCheck({ readPlist: reader }))).rejects.toThrow(/cannot follow it .*ENOENT/);
    expect(reader).not.toHaveBeenCalled();
  });

  it.runIf(canChmod)("stops when the LaunchAgents folder cannot be searched", async () => {
    const dir = path.join(userHome, "Library", "LaunchAgents");
    mkdirSync(dir, { recursive: true });
    chmodSync(dir, 0o000);
    await expect(checkOperatorConsoleStart(startCheck({ readPlist: () => ({}) }))).rejects.toThrow(/could not check .*EACCES/);
  });

  it("stops on a dangling pairing setting symlink instead of treating it as off", async () => {
    mkdirSync(sgwHome, { recursive: true });
    symlinkSync(path.join(tmpRoot, "lost-settings.json"), path.join(sgwHome, "console-settings.json"));
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot follow it .*cannot tell whether console pairing is on/);
    expect(lstatSync(path.join(sgwHome, "console-settings.json")).isSymbolicLink()).toBe(true);
    expect(homeEntries()).toEqual(["console-settings.json"]);
  });

  it("follows a pairing setting symlink to a real file", async () => {
    const real = path.join(tmpRoot, "settings-off.json");
    writeFileSync(real, JSON.stringify({ pairing: false }));
    mkdirSync(sgwHome, { recursive: true });
    symlinkSync(real, path.join(sgwHome, "console-settings.json"));
    await expect(checkOperatorConsoleStart(startCheck())).resolves.toBeUndefined();

    writeFileSync(real, JSON.stringify({ pairing: true }));
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/Console pairing is on/);
  });

  it("stops when the run folder is a symlink, dangling or not, or a file", async () => {
    mkdirSync(sgwHome, { recursive: true });
    symlinkSync(path.join(tmpRoot, "missing-run"), path.join(sgwHome, "run"));
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell whether a paired console is running/);
    rmSync(path.join(sgwHome, "run"));

    mkdirSync(path.join(tmpRoot, "elsewhere"));
    symlinkSync(path.join(tmpRoot, "elsewhere"), path.join(sgwHome, "run"));
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/not a plain directory/);
    rmSync(path.join(sgwHome, "run"));

    writeFileSync(path.join(sgwHome, "run"), "");
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/not a plain directory/);
  });

  it("treats only a missing pairing file or an explicit false as off", async () => {
    await expect(checkOperatorConsoleStart(startCheck())).resolves.toBeUndefined();
    writeSettings(JSON.stringify({ pairing: false }));
    await expect(checkOperatorConsoleStart(startCheck())).resolves.toBeUndefined();
  });

  it("refuses when pairing is on and leaves the setting alone", async () => {
    writeSettings(JSON.stringify({ pairing: true }));
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/Console pairing is on/);
    expect(homeEntries()).toEqual(["console-settings.json"]);
  });

  it.each([
    ["not JSON", "{pairing"],
    ["empty object", "{}"],
    ["array", "[]"],
    ["null", "null"],
    ["string value", JSON.stringify({ pairing: "true" })],
    ["number value", JSON.stringify({ pairing: 1 })]
  ])("refuses an unknown pairing state (%s) instead of treating it as off", async (_name, content) => {
    writeSettings(content);
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell whether console pairing is on/);
    expect(homeEntries()).toEqual(["console-settings.json"]);
  });

  it("refuses when the pairing setting is a directory", async () => {
    mkdirSync(path.join(sgwHome, "console-settings.json"), { recursive: true });
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/could not read .*EISDIR/);
  });

  it.runIf(canChmod)("refuses when the pairing setting cannot be read", async () => {
    writeSettings(JSON.stringify({ pairing: false }));
    chmodSync(path.join(sgwHome, "console-settings.json"), 0o000);
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/could not read .*EACCES/);
  });

  it("refuses while a paired console socket is present", async () => {
    mkdirSync(path.join(sgwHome, "run"), { recursive: true });
    writeFileSync(path.join(sgwHome, "run", "console-8718.sock"), "");
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/paired console socket/);
    expect(readdirSync(path.join(sgwHome, "run"))).toEqual(["console-8718.sock"]);
  });

  it.runIf(canChmod)("refuses when the run directory cannot be read", async () => {
    mkdirSync(path.join(sgwHome, "run"), { recursive: true });
    chmodSync(path.join(sgwHome, "run"), 0o000);
    await expect(checkOperatorConsoleStart(startCheck())).rejects.toThrow(/cannot tell whether a paired console is running/);
  });

  it("refuses a busy port without touching whatever holds it", async () => {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", () => resolve()));
    const port = (holder.address() as AddressInfo).port;
    try {
      await expect(checkOperatorConsoleStart(startCheck({ port, probePort: undefined }))).rejects.toThrow(/already in use.*does not stop anything/);
      expect(holder.listening).toBe(true);
    } finally {
      await new Promise<void>((resolve) => holder.close(() => resolve()));
    }
  });
});

describe("operator console CLI", () => {
  it("refuses from a non-interactive process before creating any store", () => {
    const tsxCli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
    let failure = "";
    try {
      execFileSync(process.execPath, [tsxCli, "src/cli.ts", "console", "--operator-auth", "--port", "18732", "--no-open"], {
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"],
        env: {
          PATH: process.env.PATH,
          HOME: userHome,
          TMPDIR: os.tmpdir(),
          SGW_HOME: sgwHome,
          SGW_RECOVERY_HOME: path.join(tmpRoot, "recovery"),
          SGW_TEST_HOME_ROOT: tmpRoot,
          SGW_TEST_MODE: "1",
          SGW_DISABLE_KEYCHAIN: "1",
          SGW_DISABLE_UPDATE_CHECK: "1"
        },
        timeout: 60_000
      });
    } catch (error) {
      failure = String((error as { stderr?: string }).stderr || error);
    }
    expect(failure).toMatch(process.platform === "darwin" ? /interactive terminal/ : /macOS only/);
    expect(homeEntries()).toEqual([]);
  }, 70_000);
});

interface RawResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
}

function raw(url: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(url, { method: options.method || "GET", headers: options.headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end(options.body);
  });
}

interface Signed {
  cookie: string;
  proof: string;
}

async function startOperator(port = 0): Promise<{ server: RunningConsoleServer; code: string }> {
  let code = "";
  const server = await startConsoleServer({ port, operatorAuth: { displayCode: (value) => { code = value; }, platform: "darwin" } });
  return { server, code };
}

function origin(): string {
  return running!.url.replace(/\/$/u, "");
}

function enroll(code: string, extra: Record<string, string> = {}): Promise<RawResponse> {
  return raw(`${running!.url}auth/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: origin(), ...extra },
    body: JSON.stringify({ code })
  });
}

async function signIn(code: string): Promise<Signed> {
  const response = await enroll(code);
  expect(response.status).toBe(200);
  const setCookie = String(response.headers["set-cookie"]);
  expect(setCookie).toMatch(/HttpOnly/);
  expect(setCookie).toMatch(/SameSite=Strict/);
  return { cookie: setCookie.split(";")[0], proof: JSON.parse(response.text).proof };
}

function api(signed: Signed, pathName: string, options: { method?: string; body?: unknown; origin?: string | null } = {}): Promise<RawResponse> {
  const headers: Record<string, string> = { Cookie: signed.cookie, "X-SGW-Console-Token": signed.proof };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const sendOrigin = options.origin === undefined ? origin() : options.origin;
  if (sendOrigin !== null) headers.Origin = sendOrigin;
  return raw(`${running!.url}${pathName}`, {
    method: options.method || "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body)
  });
}

function wrongCode(code: string): string {
  return code.slice(0, -1) + (code.endsWith("A") ? "B" : "A");
}

describe("operator console server", () => {
  it("leaves the regular console's page script, token and open health check exactly as before", async () => {
    running = await startConsoleServer({ port: 0 });
    const page = await raw(running.url);
    const script = /<script nonce="[^"]+">(window\.SGW_CONSOLE_TOKEN=[^<]*)<\/script>/u.exec(page.text)?.[1];
    expect(script).toBe(`window.SGW_CONSOLE_TOKEN=${JSON.stringify(running.token)};window.SGW_CONSOLE_LIVE=true;`);
    expect(page.text).not.toContain("SGW_CONSOLE_OPERATOR_AUTH");
    expect(page.text).not.toContain("operator sign-in");

    expect((await raw(`${running.url}api/health`)).status).toBe(200);
    expect((await raw(`${running.url}api/state`)).status).toBe(403);
    expect((await raw(`${running.url}api/state`, { headers: { "X-SGW-Console-Token": running.token } })).status).toBe(200);
    expect((await raw(`${running.url}auth/enroll`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })).status).not.toBe(200);
  });

  it("serves a sign-in page with no credential in it, then a working console after the code", async () => {
    const started = await startOperator();
    running = started.server;
    expect(running.token).toBe("");

    const login = await raw(running.url);
    expect(login.status).toBe(200);
    expect(login.text).toContain('id="login"');
    expect(login.text).not.toContain(started.code);

    const signed = await signIn(started.code);
    const state = await api(signed, "api/state");
    expect(state.status).toBe(200);
    expect(JSON.parse(state.text).metrics).toBeTruthy();
    expect((await api(signed, "api/health")).status).toBe(200);
  });

  it("accepts the valid code after many wrong guesses and throttles only the wrong ones", async () => {
    const started = await startOperator();
    running = started.server;
    const statuses: number[] = [];
    for (let i = 0; i < 15; i += 1) statuses.push((await enroll(wrongCode(started.code))).status);
    expect(statuses.slice(0, 10).every((status) => status === 401)).toBe(true);
    expect(statuses.slice(10).every((status) => status === 429)).toBe(true);

    await signIn(started.code);
  });

  it("uses the code once", async () => {
    const started = await startOperator();
    running = started.server;
    await signIn(started.code);
    expect((await enroll(started.code)).status).toBe(401);
  });

  it("denies local callers that lack the code, cookie, proof, Host or Origin", async () => {
    const started = await startOperator();
    running = started.server;
    const signed = await signIn(started.code);
    const url = running.url;

    // No session at all: no API, not even health, and no console assets.
    expect((await raw(`${url}api/health`)).status).toBe(401);
    expect((await raw(`${url}api/state`)).status).toBe(401);
    expect((await raw(`${url}auth/app`)).status).toBe(401);
    // Cookie without proof, proof without cookie.
    expect((await raw(`${url}api/state`, { headers: { Cookie: signed.cookie } })).status).toBe(403);
    expect((await raw(`${url}api/state`, { headers: { "X-SGW-Console-Token": signed.proof } })).status).toBe(401);
    // A forged cookie value.
    expect((await api({ ...signed, cookie: "sgw_operator=forged" }, "api/state")).status).toBe(401);
    // DNS rebinding or another loopback name in Host.
    // The console-wide host check answers 421 for foreign hosts; localhost gets past
    // it and is then refused by the operator gate, which accepts only 127.0.0.1.
    const hostCases: Array<[string, number]> = [["localhost:" + new URL(url).port, 403], ["evil.example", 421], ["127.0.0.1:1", 421]];
    for (const [host, status] of hostCases) {
      expect((await raw(`${url}api/state`, { headers: { Host: host, Cookie: signed.cookie, "X-SGW-Console-Token": signed.proof } })).status).toBe(status);
    }
    // A page on another origin or another loopback port.
    for (const other of ["http://evil.example", "http://127.0.0.1:1", "null"]) {
      expect((await api(signed, "api/state", { origin: other })).status).toBe(403);
      expect((await api(signed, "api/scan", { method: "POST", body: { text: "x", persist: false }, origin: other })).status).toBe(403);
      expect((await enroll(started.code, { Origin: other })).status).toBe(403);
    }
    // CORS preflight from elsewhere fails, so a cross-site page cannot attach the proof header.
    expect((await raw(`${url}api/state`, { method: "OPTIONS", headers: { Origin: "http://evil.example", "Access-Control-Request-Headers": "x-sgw-console-token" } })).status).toBe(403);
  });

  it("allows same-origin reads that send no Origin, but never a write without it", async () => {
    const started = await startOperator();
    running = started.server;
    const signed = await signIn(started.code);

    // Browsers leave Origin off same-origin GETs; the cookie and proof still have to match.
    expect((await api(signed, "api/state", { origin: null })).status).toBe(200);
    expect((await raw(`${running.url}api/state`, { headers: { Cookie: signed.cookie } })).status).toBe(403);
    expect((await api(signed, "api/scan", { method: "POST", body: { text: "x", persist: false }, origin: null })).status).toBe(403);
    expect((await raw(`${running.url}auth/enroll`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: started.code }) })).status).toBe(403);
  });

  it("lets the signed-in operator deny a pending request", async () => {
    const started = await startOperator();
    running = started.server;
    const signed = await signIn(started.code);

    const created = await api(signed, "api/secrets", {
      method: "POST",
      body: { name: "operator-deny", type: "api-token", value: "operator-deny-synthetic-value-123456", injectEnv: "SGW_OP_TOKEN", allowedCommands: [process.execPath] }
    });
    expect(created.status).toBe(201);
    const pending = await api(signed, "api/requests", {
      method: "POST",
      body: { handle: JSON.parse(created.text).handle, command: process.execPath, args: ["-e", "1"], injectEnv: "SGW_OP_TOKEN", reason: "operator deny fixture" }
    });
    expect(pending.status).toBe(201);
    const requestId = JSON.parse(pending.text).id;
    expect(JSON.parse(pending.text).state).toBe("pending");

    // Without the session the same call is refused and the request stays pending.
    expect((await raw(`${running.url}api/requests/${requestId}/deny`, { method: "POST", headers: { Origin: origin(), "Content-Type": "application/json" }, body: "{}" })).status).toBe(401);
    const denied = await api(signed, `api/requests/${requestId}/deny`, { method: "POST", body: {} });
    expect(denied.status).toBe(200);
    expect(JSON.parse(denied.text).state).toBe("denied");
  });

  it("signs a reloaded tab out and points it at a restart", async () => {
    const started = await startOperator();
    running = started.server;
    const signed = await signIn(started.code);

    // A reload asks for / again; the proof lived only in the old page.
    const reloaded = await raw(running.url, { headers: { Cookie: signed.cookie } });
    expect(reloaded.status).toBe(200);
    expect(reloaded.text).toContain('id="restart"');
    expect(reloaded.text).not.toContain('id="login"');
    expect(reloaded.text).not.toContain("SGW_CONSOLE_TOKEN");
  });

  it("expires an unused code and a signed-in session", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = new Date("2026-12-27T12:00:00Z").getTime();
    vi.setSystemTime(start);

    const first = await startOperator();
    running = first.server;
    vi.setSystemTime(start + 5 * 60 * 1000 + 1);
    expect((await enroll(first.code)).status).toBe(401);
    expect((await raw(running.url)).text).toContain('id="restart"');
    await running.close();

    vi.setSystemTime(start);
    const second = await startOperator();
    running = second.server;
    const signed = await signIn(second.code);
    vi.setSystemTime(start + 15 * 60 * 1000 - 1000);
    expect((await api(signed, "api/state")).status).toBe(200);
    vi.setSystemTime(start + 15 * 60 * 1000 + 1);
    expect((await api(signed, "api/state")).status).toBe(401);
  });

  it("ends sessions on restart and needs the new process's code", async () => {
    const first = await startOperator();
    running = first.server;
    const port = Number(new URL(running.url).port);
    const oldSession = await signIn(first.code);
    await running.close();
    running = undefined;

    const second = await startOperator(port);
    running = second.server;
    expect(second.code).not.toBe(first.code);
    expect((await api(oldSession, "api/state")).status).toBe(401);
    expect((await enroll(first.code)).status).toBe(401);
    await signIn(second.code);
  });

  it("answers a reloaded deep link with sign-in or restart guidance and keeps every API, asset and origin refusal", async () => {
    const first = await startOperator();
    running = first.server;
    const port = Number(new URL(running.url).port);
    const oldSession = await signIn(first.code);
    await running.close();
    running = undefined;

    const second = await startOperator(port);
    running = second.server;
    const url = running.url;
    const isLogin = (page: RawResponse): void => {
      expect(page.status).toBe(200);
      expect(String(page.headers["content-type"])).toMatch(/text\/html/);
      expect(page.text).toContain('id="login"');
      expect(page.text).not.toContain(second.code);
      expect(page.text).not.toContain(oldSession.proof);
      expect(page.text).not.toContain(oldSession.cookie.split("=")[1]);
      expect(page.text).not.toContain("Operator sign-in required");
    };

    // The reviewer's journey: reload /credentials with the cookie from before the restart.
    isLogin(await raw(`${url}credentials`, { headers: { Cookie: oldSession.cookie } }));
    isLogin(await raw(`${url}credentials`));
    isLogin(await raw(`${url}audit/recent?range=7d`));
    expect((await raw(`${url}credentials`, { method: "HEAD" })).status).toBe(200);

    // Nothing else opens up without a session.
    const refusals: Array<[string, { method?: string; headers?: Record<string, string>; body?: string }, number]> = [
      ["api/state", {}, 401],
      ["api/state", { headers: { Cookie: oldSession.cookie, "X-SGW-Console-Token": oldSession.proof } }, 401],
      ["api/audit.csv", { headers: { Cookie: oldSession.cookie } }, 401],
      ["api/health", {}, 401],
      ["api", {}, 401],
      ["auth/app", { headers: { Cookie: oldSession.cookie } }, 401],
      ["assets/index.js", {}, 401],
      ["credentials", { method: "POST", headers: { Origin: origin(), "Content-Type": "application/json" }, body: "{}" }, 401],
      ["credentials", { headers: { Origin: "http://evil.example" } }, 403],
      ["credentials", { headers: { Host: "evil.example" } }, 421],
      ["credentials", { headers: { Host: `localhost:${port}` } }, 403]
    ];
    for (const [pathName, options, status] of refusals) {
      const response = await raw(`${url}${pathName}`, options);
      expect(`${pathName} ${response.status}`).toBe(`${pathName} ${status}`);
      expect(response.text).not.toContain('id="login"');
    }

    // Signing in from the deep link works, and the old session stays dead.
    const signed = await signIn(second.code);
    expect((await api(signed, "api/state")).status).toBe(200);
    expect((await api(oldSession, "api/state")).status).toBe(401);
    // Once the code is used, another tab's deep link gets the restart guidance.
    const other = await raw(`${url}credentials`);
    expect(other.status).toBe(200);
    expect(other.text).toContain('id="restart"');
    expect(other.text).not.toContain("SGW_CONSOLE_TOKEN");
  });

  it("sorts normalized, encoded and extensionless request targets into pages, refusals and guarded APIs", async () => {
    const started = await startOperator();
    running = started.server;
    const port = Number(new URL(running.url).port);
    // Send the target exactly as written; a URL object would normalize it first.
    const send = (target: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<RawResponse> =>
      new Promise((resolve, reject) => {
        const req = httpRequest({ host: "127.0.0.1", port, path: target, method: options.method || "GET", headers: options.headers }, (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (chunk) => chunks.push(chunk));
          res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
        });
        req.on("error", reject);
        req.end(options.body);
      });
    const kind = (page: RawResponse): string => {
      if (page.status !== 200) return String(page.status);
      if (page.text.includes('id="login"')) return "login";
      if (page.text.includes('id="restart"')) return "restart";
      return "200-other";
    };
    const table = async (cases: Array<[string, string]>, options: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<void> => {
      const got: string[] = [];
      for (const [target, expected] of cases) {
        const response = await send(target, options);
        got.push(`${target} -> ${kind(response)}`);
        expect(response.text).not.toContain(started.code);
        if (expected !== "login" && expected !== "restart") expect(response.text).not.toContain('id="login"');
      }
      expect(got).toEqual(cases.map(([target, expected]) => `${target} -> ${expected}`));
    };

    // No session: extensionless page paths, however they are spelled, get the sign-in page.
    // Anything that normalizes into /api or /auth, or looks like a file, stays a 401.
    await table([
      ["/credentials/", "login"],
      ["/credentials//nested", "login"],
      ["/credentials?next=/api/state", "login"],
      ["/api/../credentials", "login"],
      ["/api/%2e%2e/credentials", "login"],
      ["/%61pi/state", "login"],
      ["/API/state", "login"],
      ["/auth", "login"],
      ["/assets/index", "login"],
      ["/x%2ejs", "login"],
      ["/index.html", "login"],
      ["/api", "401"],
      ["/api/", "401"],
      ["/api/state", "401"],
      ["/api/%73tate", "401"],
      ["/credentials/../api/state", "401"],
      ["/%2e%2e/api/state", "401"],
      ["/api/audit.csv", "401"],
      ["/auth/", "401"],
      ["/auth/app", "401"],
      ["/auth/app/", "401"],
      ["/auth/../auth/app", "401"],
      ["/auth/elsewhere", "401"],
      ["/assets/index.js", "401"],
      ["/favicon.ico", "401"],
      ["/credentials.json", "401"],
      ["/auth/enroll", "405"],
      ["//credentials", "421"],
      ["/credentials\\x", "421"]
    ]);

    // Host and Origin run before any of this: a page path gets no sign-in page from elsewhere.
    await table([["/credentials", "421"], ["/%61pi/state", "421"]], { headers: { Host: "evil.example" } });
    await table([["/credentials", "403"], ["/api/../credentials", "403"]], { headers: { Host: `localhost:${port}` } });
    await table([["/credentials", "403"], ["/auth", "403"]], { headers: { Origin: "http://evil.example" } });
    // Writes never get a page, with or without a same-origin Origin.
    await table([["/credentials", "401"], ["/auth", "401"]], { method: "POST", headers: { Origin: origin(), "Content-Type": "application/json" }, body: "{}" });
    await table([["/credentials", "403"]], { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });

    // Signed in: API targets that normalize to /api still need the cookie and the proof.
    const signed = await signIn(started.code);
    const cookieOnly = { headers: { Cookie: signed.cookie } };
    const both = { headers: { Cookie: signed.cookie, "X-SGW-Console-Token": signed.proof } };
    await table([["/api/../api/state", "403"], ["/%2e%2e/api/state", "403"], ["/api/%73tate", "403"]], cookieOnly);
    await table([["/api/../api/state", "401"], ["/%2e%2e/api/state", "401"]], { headers: { "X-SGW-Console-Token": signed.proof } });
    await table([["/api/../api/state", "200-other"], ["/%2e%2e/api/state", "200-other"]], both);
    await table([["/api/../api/state", "403"]], { headers: { ...both.headers, Origin: "http://evil.example" } });
    await table([["/api/../api/state", "403"]], { headers: { ...both.headers, Host: `localhost:${port}` } });
    // The used code now shows restart guidance to any other tab's deep link, spelled any way.
    await table([["/credentials/", "restart"], ["/%61pi/state", "restart"], ["/auth", "restart"]]);
  });

  it("restarting without the flag gives the regular console back", async () => {
    const first = await startOperator();
    running = first.server;
    const port = Number(new URL(running.url).port);
    await running.close();
    running = undefined;

    running = await startConsoleServer({ port });
    expect(running.token).not.toBe("");
    expect((await raw(`${running.url}api/health`)).status).toBe(200);
    expect((await raw(running.url)).text).toContain(JSON.stringify(running.token));
  });

  it("binds before opening the store, so losing a port race leaves no store behind", async () => {
    const holder = createServer();
    await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", () => resolve()));
    const port = (holder.address() as AddressInfo).port;
    try {
      const shown = vi.fn();
      await expect(startConsoleServer({ port, operatorAuth: { displayCode: shown, platform: "darwin" } })).rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(shown).not.toHaveBeenCalled();
      expect(existsSync(sgwHome)).toBe(false);

      // The regular console keeps its old order (store first), which this change leaves alone.
      await expect(startConsoleServer({ port })).rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(existsSync(path.join(sgwHome, "store.json"))).toBe(true);
      expect(holder.listening).toBe(true);
    } finally {
      await new Promise<void>((resolve) => holder.close(() => resolve()));
    }
  });

  it("keeps separate sessions for operator consoles on different ports", async () => {
    const first = await startOperator();
    running = first.server;
    const second = await startOperator();
    try {
      const firstSigned = await signIn(first.code);
      const secondUrl = second.server.url;
      const secondResponse = await raw(`${secondUrl}auth/enroll`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: secondUrl.replace(/\/$/u, "") },
        body: JSON.stringify({ code: second.code })
      });
      expect(secondResponse.status).toBe(200);
      const secondCookie = String(secondResponse.headers["set-cookie"]).split(";")[0];
      const secondProof = JSON.parse(secondResponse.text).proof;

      expect(firstSigned.cookie.split("=")[0]).toBe(`sgw_operator_${new URL(running.url).port}`);
      expect(secondCookie.split("=")[0]).toBe(`sgw_operator_${new URL(secondUrl).port}`);

      // A browser sends both cookies to both ports; each console must still find its own.
      const both = `${firstSigned.cookie}; ${secondCookie}`;
      expect((await api({ cookie: both, proof: firstSigned.proof }, "api/state")).status).toBe(200);
      const atSecond = await raw(`${secondUrl}api/state`, { headers: { Cookie: both, "X-SGW-Console-Token": secondProof, Origin: secondUrl.replace(/\/$/u, "") } });
      expect(atSecond.status).toBe(200);
      // The other console's cookie and proof do not work here.
      expect((await api({ cookie: secondCookie, proof: secondProof }, "api/state")).status).toBe(401);
    } finally {
      await second.server.close();
    }
  });
});
