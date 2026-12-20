import { existsSync, statSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  PairingState,
  pairedLaunchUrl,
  pairingSocketPath,
  readConsoleSettings,
  requestPairingCode,
  writeConsoleSettings
} from "../src/console-pairing.js";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";

const envKeys = ["SGW_HOME", "SGW_RECOVERY_HOME", "SGW_MASTER_PASSPHRASE", "SGW_DISABLE_KEYCHAIN", "SGW_SECRET_BACKEND", "SGW_DISABLE_UPDATE_CHECK"];
let saved: Record<string, string | undefined> = {};
let tmpHome = "";
let running: RunningConsoleServer | undefined;
const unixSockets = process.platform !== "win32";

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

describe("console pairing setting", () => {
  it("defaults to off and round-trips", async () => {
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: false });
    await writeConsoleSettings(tmpHome, { pairing: true });
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: true });
    await writeConsoleSettings(tmpHome, { pairing: false });
    expect(readConsoleSettings(tmpHome)).toEqual({ pairing: false });
  });

  it("refuses a damaged settings file instead of treating it as off", () => {
    writeFileSync(path.join(tmpHome, "console-settings.json"), "{not json", { mode: 0o600 });
    expect(() => readConsoleSettings(tmpHome)).toThrow(/not valid JSON/u);
  });

  it("puts the one-time code in the fragment only", () => {
    const url = new URL(pairedLaunchUrl("http://127.0.0.1:8718/", "a".repeat(32), "/approvals"));
    expect(url.pathname).toBe("/approvals");
    expect(url.search).toBe("");
    expect(url.hash).toBe(`#pair=${"a".repeat(32)}`);
  });
});

describe("pairing codes and sessions", () => {
  it("redeems a code once and expires codes and sessions", () => {
    const state = new PairingState();
    const { code } = state.mintCode(1_000);
    const session = state.redeem(code, 2_000);
    expect(session).toBeDefined();
    expect(state.redeem(code, 2_000)).toBeUndefined();
    expect(state.sessionFromCookie(`sgw_console_session=${session?.id}`, 3_000)).toBe(session);
    expect(state.sessionFromCookie(`sgw_console_session=${session?.id}`, 2_000 + 12 * 60 * 60 * 1000)).toBeUndefined();

    const late = state.mintCode(10_000);
    expect(state.redeem(late.code, 10_000 + 2 * 60 * 1000 + 1)).toBeUndefined();
  });

  it("stops accepting guesses after repeated failures", () => {
    const state = new PairingState();
    const { code } = state.mintCode(0);
    for (let i = 0; i < 10; i += 1) expect(state.redeem("x".repeat(32), 1)).toBeUndefined();
    expect(state.redeem(code, 2)).toBeUndefined();
    const fresh = state.mintCode(70_000);
    expect(state.redeem(fresh.code, 70_001)).toBeDefined();
  });

  it("rejects duplicate or missing session cookies", () => {
    const state = new PairingState();
    const session = state.redeem(state.mintCode(0).code, 0)!;
    expect(state.sessionFromCookie(undefined, 1)).toBeUndefined();
    expect(state.sessionFromCookie(`sgw_console_session=${session.id}; sgw_console_session=${session.id}`, 1)).toBeUndefined();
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

    const code = await requestPairingCode(tmpHome, port);
    const cookie = await pairBrowser(running, code);
    const reused = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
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

    const code = running.mintPairingCode!();
    const crossSite = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "http://attacker.example" },
      body: JSON.stringify({ code })
    });
    expect(crossSite.status).toBe(403);
    // The code was not spent by the refused attempt.
    await pairBrowser(running, code);
  });

  it("refuses to pair on a non-loopback bind", async () => {
    await expect(startConsoleServer({ port: 0, pairing: true, host: "0.0.0.0" })).rejects.toThrow(/127\.0\.0\.1/u);
  });

  it("serves static assets without a session but never a token", async () => {
    running = await startConsoleServer({ port: 0, pairing: true });
    const html = await readFile(path.resolve("docs/ui/local-console.html"), "utf8").catch(() => "");
    const asset = /(?:src|href)="\/?((?:assets|vendor)\/[^"]+)"/u.exec(html)?.[1];
    if (!asset) return;
    const response = await fetch(`${running.url}${asset}`);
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
  });
});
