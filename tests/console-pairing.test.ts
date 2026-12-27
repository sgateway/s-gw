import { chmodSync, closeSync, constants, existsSync, fstatSync, mkdirSync, openSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { connect } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  assertTrustedHome,
  launchUrlFor,
  PairingState,
  pairingSocketPath,
  readConsoleSettings,
  redactLaunchUrl,
  requestPairingCode,
  startPairingSocket,
  writeConsoleSettings
} from "../src/console-pairing.js";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";

const envKeys = ["SGW_HOME", "SGW_RECOVERY_HOME", "SGW_MASTER_PASSPHRASE", "SGW_DISABLE_KEYCHAIN", "SGW_SECRET_BACKEND", "SGW_DISABLE_UPDATE_CHECK"];
let saved: Record<string, string | undefined> = {};
let tmpHome = "";
let running: RunningConsoleServer | undefined;
const unixSockets = process.platform !== "win32";

function selectedAssetPath(value: string): string {
  if (!/^(?:assets|vendor)\/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$/u.test(value)) {
    throw new Error("Invalid console asset path.");
  }
  return value;
}

function fetchConsoleAsset(target: URL): Promise<Response> {
  return fetch(target, { redirect: "error" });
}

describe("console asset path validation", () => {
  it("accepts relative console asset paths", () => {
    expect(selectedAssetPath("assets/app-a1.js")).toBe("assets/app-a1.js");
    expect(selectedAssetPath("vendor/lib.min.js")).toBe("vendor/lib.min.js");
  });

  it.each(["", "/assets/a.js", "assets/../a.js", "assets/./a.js", "assets/%2e%2e/a.js", "assets/a.js?x=1", "assets//a.js", "https://example.com/a.js", "//example.com/a.js", "assets/a.js#x", "assets/a\\b.js"])("rejects invalid asset path %s", (value) => {
    expect(() => selectedAssetPath(value)).toThrow("Invalid console asset path.");
  });

  it("refuses redirects", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(302, { location: "/assets/other.js" });
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const address = server.address();
      if (!address || typeof address === "string") throw new Error("Server has no TCP address.");
      await expect(fetchConsoleAsset(new URL(`http://127.0.0.1:${address.port}/assets/a.js`))).rejects.toThrow();
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });
});

function readLaunchFile(file: string): { mode: number; content: string } {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = fstatSync(fd);
    if (!info.isFile()) throw new Error("Launch path is not a regular file.");
    return { mode: info.mode & 0o777, content: readFileSync(fd, "utf8") };
  } finally {
    closeSync(fd);
  }
}

beforeEach(async () => {
  saved = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  // Short name: Unix socket paths are limited to about 100 bytes.
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgwpair-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "console pairing test passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
});

afterEach(async () => {
  if (running) {
    await running.close();
    running = undefined;
  }
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  await rm(tmpHome, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
});

function portOf(server: RunningConsoleServer): number {
  return Number(new URL(server.url).port);
}

function rawGet(port: number, pathname: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path: pathname, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function pairBrowser(server: RunningConsoleServer, code: string): Promise<string> {
  const response = await fetch(`${server.url}auth/pair`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: server.url.slice(0, -1) },
    body: JSON.stringify({ code })
  });
  expect(response.status).toBe(200);
  const cookie = response.headers.get("set-cookie") || "";
  expect(cookie).toContain("HttpOnly");
  expect(cookie).toContain("SameSite=Strict");
  return cookie.split(";")[0];
}

function proofFrom(html: string): string {
  const match = /window\.SGW_CONSOLE_TOKEN=("[^"]*")/u.exec(html);
  return match ? JSON.parse(match[1]) : "";
}

const settingsPath = () => path.join(tmpHome, "console-settings.json");
const canDropReadAccess = process.platform !== "win32" && process.getuid?.() !== 0;

describe("console pairing setting", () => {
  it("defaults to off and round-trips", async () => {
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: false });
    await writeConsoleSettings(tmpHome, { pairing: true });
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: true });
    await writeConsoleSettings(tmpHome, { pairing: false });
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: false });
  });

  it.each([
    ["invalid JSON", "{not json"],
    ["an empty object", "{}"],
    ["an array", "[]"],
    ["a string instead of a boolean", '{"pairing":"true"}'],
    ["null", "null"]
  ])("refuses %s instead of treating it as off", (_label, content) => {
    writeFileSync(settingsPath(), content, { mode: 0o600 });
    expect(() => readConsoleSettings(tmpHome)).toThrow(/s-gw console pairing off/u);
  });

  it("refuses a directory where the settings file belongs", () => {
    mkdirSync(settingsPath());
    expect(() => readConsoleSettings(tmpHome)).toThrow(/EISDIR[\s\S]*s-gw console pairing off/u);
  });

  it.runIf(canDropReadAccess)("refuses a settings file it cannot read", async () => {
    await writeConsoleSettings(tmpHome, { pairing: true });
    chmodSync(settingsPath(), 0o000);
    try {
      expect(() => readConsoleSettings(tmpHome)).toThrow(/EACCES[\s\S]*s-gw console pairing off/u);
    } finally {
      chmodSync(settingsPath(), 0o600);
    }
  });

  it("refuses to start a console when the settings file is unusable", async () => {
    writeFileSync(settingsPath(), "{}", { mode: 0o600 });
    await expect(startConsoleServer({ port: 0 })).rejects.toThrow(/s-gw console pairing off/u);
  });

  it("routes launch links through the bootstrap page with the code in the fragment only", () => {
    const code = "a".repeat(32);
    const url = new URL(launchUrlFor("http://127.0.0.1:8718/", code, "/approvals?native-shell=1"));
    expect(url.pathname).toBe("/pair");
    expect(url.search).toBe("");
    const fragment = new URLSearchParams(url.hash.slice(1));
    expect(fragment.get("code")).toBe(code);
    expect(fragment.get("to")).toBe("/approvals?native-shell=1");
    expect(redactLaunchUrl(url.toString())).not.toContain(code);
    // Anything that is not a console path is dropped rather than followed.
    expect(new URLSearchParams(new URL(launchUrlFor("http://127.0.0.1:8718/", code, "//evil.example")).hash.slice(1)).get("to")).toBeNull();
  });
});

describe("pairing codes and sessions", () => {
  it.skipIf(process.platform === "win32")("refuses symlinks and non-file launch paths", () => {
    const file = path.join(tmpHome, "launch.html");
    const link = path.join(tmpHome, "link.html");
    writeFileSync(file, "fixture", { mode: 0o600 });
    symlinkSync(file, link);
    expect(() => readLaunchFile(link)).toThrow();
    expect(() => readLaunchFile(tmpHome)).toThrow(/not a regular file/u);
  });

  it("redeems a code once and expires codes and sessions", () => {
    const state = new PairingState();
    const { code } = state.mintCode(1_000);
    const result = state.redeem(code, 2_000);
    expect(result.ok).toBe(true);
    const session = result.ok ? result.session : undefined;
    expect(state.redeem(code, 2_000)).toEqual({ ok: false, reason: "invalid" });
    expect(state.sessionFromCookie(`sgw_console_session=${session?.id}`, 3_000)).toBe(session);
    expect(state.sessionFromCookie(`sgw_console_session=${session?.id}`, 2_000 + 12 * 60 * 60 * 1000)).toBeUndefined();

    const late = state.mintCode(10_000);
    expect(state.redeem(late.code, 10_000 + 2 * 60 * 1000 + 1).ok).toBe(false);
  });

  it("throttles wrong guesses without blocking a valid code", () => {
    const state = new PairingState();
    const { code } = state.mintCode(0);
    for (let i = 0; i < 50; i += 1) state.redeem("x".repeat(32), 1);
    expect(state.redeem("x".repeat(32), 1)).toEqual({ ok: false, reason: "throttled" });
    expect(state.redeem(code, 2).ok).toBe(true);
  });

  it("rejects duplicate or missing session cookies", () => {
    const state = new PairingState();
    const result = state.redeem(state.mintCode(0).code, 0);
    const session = result.ok ? result.session : undefined;
    expect(state.sessionFromCookie(undefined, 1)).toBeUndefined();
    expect(state.sessionFromCookie(`sgw_console_session=${session?.id}; sgw_console_session=${session?.id}`, 1)).toBeUndefined();
  });

  it.skipIf(process.platform === "win32")("writes a private launch file and removes it once the code is spent or expires", () => {
    const state = new PairingState();
    const dir = path.join(tmpHome, "run");
    mkdirSync(dir, { mode: 0o700 });
    const spent = state.mintCode(0, { dir, consoleUrl: "http://127.0.0.1:8718/", target: "/approvals" });
    const launch = readLaunchFile(spent.launchFile!);
    expect(launch.mode).toBe(0o600);
    expect(launch.content).toContain(launchUrlFor("http://127.0.0.1:8718/", spent.code, "/approvals"));
    expect(state.redeem(spent.code, 1).ok).toBe(true);
    expect(existsSync(spent.launchFile!)).toBe(false);

    const expired = state.mintCode(0, { dir, consoleUrl: "http://127.0.0.1:8718/" });
    state.prune(3 * 60 * 1000);
    expect(existsSync(expired.launchFile!)).toBe(false);

    const leftover = state.mintCode(0, { dir, consoleUrl: "http://127.0.0.1:8718/" });
    state.clear();
    expect(existsSync(leftover.launchFile!)).toBe(false);
  });
});

describe("console with pairing off", () => {
  it("serves the page with its token and opens no pairing socket, as before", async () => {
    running = await startConsoleServer({ port: 0 });
    expect(running.token).not.toBe("");
    expect(running.mintPairingCode).toBeUndefined();

    const response = await fetch(running.url);
    expect(response.headers.get("set-cookie")).toBeNull();
    const html = await response.text();
    expect(proofFrom(html)).toBe(running.token);
    expect(existsSync(pairingSocketPath(tmpHome, portOf(running)))).toBe(false);

    const state = await fetch(`${running.url}api/state`, { headers: { "x-sgw-console-token": running.token } });
    expect(state.status).toBe(200);
  });

  it("stays off when the setting file says off", async () => {
    await writeConsoleSettings(tmpHome, { pairing: false });
    running = await startConsoleServer({ port: 0 });
    expect(running.token).not.toBe("");
    expect(running.mintPairingCode).toBeUndefined();
  });
});

describe.skipIf(!unixSockets)("console with pairing on", () => {
  it("hides the console until a browser pairs, then binds API calls to that session", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const port = portOf(running);
    expect(running.token).toBe("");

    const unpaired = await (await fetch(running.url)).text();
    expect(unpaired).toContain("Open the s-gw console from s-gw");
    expect(unpaired).not.toContain("SGW_CONSOLE_TOKEN");
    // Deep links are either the pairing page (built UI) or a missing asset (source tree); never the token.
    expect(await (await fetch(`${running.url}approvals`)).text()).not.toContain("SGW_CONSOLE_TOKEN");

    expect((await fetch(`${running.url}api/health`)).status).toBe(200);
    expect((await fetch(`${running.url}api/state`)).status).toBe(401);

    const { code } = await requestPairingCode(tmpHome, port);
    const cookie = await pairBrowser(running, code);
    const reused = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: running.url.slice(0, -1) },
      body: JSON.stringify({ code })
    });
    expect(reused.status).toBe(401);

    const paired = await (await fetch(running.url, { headers: { cookie } })).text();
    const proof = proofFrom(paired);
    expect(proof).toMatch(/^[A-Za-z0-9_-]{32}$/u);

    expect((await fetch(`${running.url}api/state`, { headers: { cookie, "x-sgw-console-token": proof } })).status).toBe(200);
    expect((await fetch(`${running.url}api/state`, { headers: { cookie } })).status).toBe(403);
    expect((await fetch(`${running.url}api/state`, { headers: { "x-sgw-console-token": proof } })).status).toBe(401);
  });

  it("keeps the pairing socket private and removes it on close", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const socketPath = pairingSocketPath(tmpHome, portOf(running));
    expect(statSync(path.dirname(socketPath)).mode & 0o777).toBe(0o700);
    expect(statSync(socketPath).isSocket()).toBe(true);
    await running.close();
    running = undefined;
    expect(existsSync(socketPath)).toBe(false);
  });

  it("refuses foreign hosts and cross-site pairing", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const port = portOf(running);
    expect((await rawGet(port, "/", { Host: `attacker.example:${port}` })).status).toBe(421);

    const { code } = running.mintPairingCode!();
    const crossSite = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "http://attacker.example" },
      body: JSON.stringify({ code })
    });
    expect(crossSite.status).toBe(403);

    const attempts: Array<Record<string, string>> = [
      {},
      { Origin: `http://localhost:${port}` },
      { Origin: running.url.slice(0, -1), "Sec-Fetch-Site": "cross-site" }
    ];
    for (const extra of attempts) {
      const refused = await fetch(`${running.url}auth/pair`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...extra },
        body: JSON.stringify({ code })
      });
      expect(refused.status).toBe(403);
    }
    // The code was not spent by the refused attempts.
    await pairBrowser(running, code);
  });

  it("sends every launch link through the bootstrap page, even for a browser that is already paired", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const cookie = await pairBrowser(running, running.mintPairingCode!().code);
    for (const headers of [{}, { cookie }]) {
      const page = await fetch(`${running.url}pair`, { headers });
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).not.toContain("SGW_CONSOLE_TOKEN");
      expect(html).toContain("history.replaceState");
      expect(html).toContain('fetch("/auth/pair"');
    }
  });

  it("keeps wrong guesses from blocking a real launch code", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const origin = running.url.slice(0, -1);
    const statuses = new Set<number>();
    for (let i = 0; i < 15; i += 1) {
      const guess = await fetch(`${running.url}auth/pair`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: origin },
        body: JSON.stringify({ code: "y".repeat(32) })
      });
      statuses.add(guess.status);
    }
    expect(statuses).toEqual(new Set([401, 429]));
    await pairBrowser(running, running.mintPairingCode!().code);
  });

  it("hands out launch files over the socket and never a code on the command line", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const port = portOf(running);
    const minted = await requestPairingCode(tmpHome, port, { launch: { target: "/approvals?native-shell=1" } });
    expect(path.dirname(minted.launchFile!)).toBe(path.dirname(pairingSocketPath(tmpHome, port)));
    const launch = readLaunchFile(minted.launchFile!);
    expect(launch.mode).toBe(0o600);
    expect(launch.content).toContain(minted.code);
    await pairBrowser(running, minted.code);
    expect(existsSync(minted.launchFile!)).toBe(false);
  });

  it("refuses a home that other accounts could rewrite", async () => {
    const open = path.join(tmpHome, "open");
    mkdirSync(open);
    chmodSync(open, 0o777);
    const home = path.join(open, "home");
    mkdirSync(home, { mode: 0o700 });
    expect(() => assertTrustedHome(home)).toThrow(/other accounts could change it/u);
    await expect(startPairingSocket(home, 1, new PairingState(), "http://127.0.0.1:1/")).rejects.toThrow(/other accounts/u);
    expect(() => assertTrustedHome(tmpHome)).not.toThrow();
  });

  it("refuses a symlinked run directory and anything but a stale socket at the socket path", async () => {
    const elsewhere = path.join(tmpHome, "elsewhere");
    mkdirSync(elsewhere, { mode: 0o700 });
    symlinkSync(elsewhere, path.join(tmpHome, "run"));
    await expect(startPairingSocket(tmpHome, 1, new PairingState(), "http://127.0.0.1:1/")).rejects.toThrow(/not a plain directory/u);
    await rm(path.join(tmpHome, "run"));

    mkdirSync(path.join(tmpHome, "run"), { mode: 0o700 });
    const socketPath = pairingSocketPath(tmpHome, 1);
    symlinkSync(path.join(tmpHome, "missing-target"), socketPath);
    await expect(startPairingSocket(tmpHome, 1, new PairingState(), "http://127.0.0.1:1/")).rejects.toThrow(/not a socket/u);
    await rm(socketPath);

    const squatter = createServer();
    await new Promise<void>((resolve) => squatter.listen(socketPath, resolve));
    try {
      await expect(startPairingSocket(tmpHome, 1, new PairingState(), "http://127.0.0.1:1/")).rejects.toThrow(/already serves pairing/u);
    } finally {
      await new Promise<void>((resolve) => squatter.close(() => resolve()));
    }
  });

  it("closes promptly with an idle client still connected", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const socketPath = pairingSocketPath(tmpHome, portOf(running));
    const idle = connect(socketPath);
    await new Promise<void>((resolve) => idle.once("connect", () => resolve()));
    const started = Date.now();
    await running.close();
    running = undefined;
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(existsSync(socketPath)).toBe(false);
    idle.destroy();
  });

  it("refuses to pair on a non-loopback bind", async () => {
    await expect(startConsoleServer({ port: 0, pairing: true, host: "0.0.0.0" })).rejects.toThrow(/127\.0\.0\.1/u);
  });

  it("serves static assets without a session but never a token", async () => {
    const uiDir = path.join(tmpHome, "ui");
    mkdirSync(path.join(uiDir, "assets"), { recursive: true });
    writeFileSync(path.join(uiDir, "index.html"), '<script src="/assets/app.js"></script>');
    writeFileSync(path.join(uiDir, "assets", "app.js"), 'console.log("fixture");');
    running = await startConsoleServer({ port: 0, pairing: true, uiDir });
    const response = await fetch(`${running.url}assets/app.js`);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('console.log("fixture");');
  });

  it("serves an asset from the selected console UI without a session", async () => {
    const built = [path.resolve("src/console-ui"), path.resolve("dist/console-ui")]
      .find((dir) => existsSync(path.join(dir, "index.html")) && existsSync(path.join(dir, "assets")));
    const uiDir = built || path.resolve("docs/ui");
    const html = await readFile(path.join(uiDir, built ? "index.html" : "local-console.html"), "utf8");
    const asset = /(?:src|href)="\/?((?:assets|vendor)\/[^"]+)"/u.exec(html)?.[1];
    expect(asset).toBeDefined();
    const assetPath = selectedAssetPath(asset!);
    running = await startConsoleServer({ port: 0, pairing: true });
    const base = new URL(running.url);
    expect(base.protocol).toBe("http:");
    expect(base.hostname).toBe("127.0.0.1");
    const address = running.server.address();
    if (!address || typeof address === "string") throw new Error("Console has no TCP address.");
    expect(Number(base.port)).toBe(address.port);
    expect(address.address).toBe("127.0.0.1");
    const target = new URL(`/${assetPath}`, base);
    expect(target.origin).toBe(`http://127.0.0.1:${base.port}`);
    const response = await fetchConsoleAsset(target);
    expect(response.status).toBe(200);
    expect(await response.text()).not.toContain("SGW_CONSOLE_TOKEN=");
  });
});

describe("native clients only pair when the CLI reports pairing on", () => {
  it("keeps the macOS app and menu bar on their existing paths otherwise", async () => {
    const appState = await readFile("native/macos-app/Sources/SgwMac/App/AppState.swift", "utf8");
    const webView = await readFile("native/macos-app/Sources/SgwMac/Views/ConsoleWebAppView.swift", "utf8");
    const menuBar = await readFile("native/menu-bar-helper/Sources/AppDelegate.swift", "utf8");

    expect(appState).toContain("guard consolePairingEnabled else { return nil }");
    expect(appState).toContain("status?.consolePairing == true");
    // Without a prepare step the web view loads the URL directly, exactly as before.
    expect(webView).toMatch(/guard let prepare else \{\s*webView\.load\(URLRequest\(url: url\)\)\s*return\s*\}/u);
    expect(menuBar.match(/cachedStatus\?\.consolePairing == true/gu)?.length).toBe(2);
    expect(menuBar).toContain("NSWorkspace.shared.open(consoleURL)");
    // The retry after a failed navigation is the original direct load when pairing is off.
    expect(webView).toMatch(/if prepare == nil \{\s*webView\.load\(URLRequest\(url: requestedURL\)\)/u);
  });

  it("shows an error instead of the plain console URL when a paired launch fails", async () => {
    const appState = await readFile("native/macos-app/Sources/SgwMac/App/AppState.swift", "utf8");
    const webView = await readFile("native/macos-app/Sources/SgwMac/Views/ConsoleWebAppView.swift", "utf8");
    const menuBar = await readFile("native/menu-bar-helper/Sources/AppDelegate.swift", "utf8");

    const paired = appState.slice(appState.indexOf("func pairedConsoleURL"), appState.indexOf("func consoleURL(for"));
    expect(paired).toContain('"console", "launch-url"');
    expect(paired).not.toMatch(/return\s+url\b|\.ready\(url\)/u);
    expect(webView).toContain("case .failed(let message):");
    expect(webView).toContain("showPairingFailure(message, in: webView)");
    const menuPaired = menuBar.slice(menuBar.indexOf("private func openPairedConsole"));
    expect(menuPaired).toContain('title: "Could not open the s-gw console"');
    expect(menuPaired.slice(0, menuPaired.indexOf("private func showTestNotificationAction"))).not.toContain("NSWorkspace.shared.open");
  });
});
