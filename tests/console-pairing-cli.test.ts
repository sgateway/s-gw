import { execFile } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { writeConsoleSettings } from "../src/console-pairing.js";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";

const run = promisify(execFile);
const tsxCli = path.join(process.cwd(), "node_modules", "tsx", "dist", "cli.mjs");
let tmpHome = "";
let running: RunningConsoleServer | undefined;
let saved: Record<string, string | undefined> = {};
const envKeys = ["SGW_HOME", "SGW_RECOVERY_HOME", "SGW_MASTER_PASSPHRASE", "SGW_DISABLE_KEYCHAIN", "SGW_SECRET_BACKEND", "SGW_DISABLE_UPDATE_CHECK"];

beforeEach(async () => {
  saved = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgwpcli-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_MASTER_PASSPHRASE = "console pairing cli passphrase";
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

async function cli(args: string[]): Promise<Record<string, unknown>> {
  const { stdout } = await run(process.execPath, [tsxCli, "src/cli.ts", ...args], { env: process.env, timeout: 60_000 });
  return JSON.parse(stdout);
}

describe("console pairing commands with pairing off", () => {
  it("reports pairing off and returns the plain console URL", async () => {
    expect(await cli(["console", "pairing", "--port", "8719"])).toEqual({ pairing: false, active: false, supported: process.platform === "darwin" });
    expect(await cli(["console", "launch-url", "--port", "8719"])).toEqual({ url: "http://127.0.0.1:8719/", paired: false });
    expect(await cli(["console", "launch-url", "--port", "8719", "--path", "/approvals"])).toEqual({ url: "http://127.0.0.1:8719/approvals", paired: false });
  });

  it("leaves status and doctor output without a pairing field", async () => {
    expect(await cli(["status", "--port", "8719"])).not.toHaveProperty("consolePairing");
    expect(await cli(["doctor", "--port", "8719"])).not.toHaveProperty("consolePairing");
    expect(existsSync(path.join(tmpHome, "console-settings.json"))).toBe(false);
  });

  it("refuses to guess when the settings file is unusable, and pairing off resets it", async () => {
    writeFileSync(path.join(tmpHome, "console-settings.json"), '{"pairing":"true"}');
    await expect(cli(["console", "launch-url", "--port", "8719"])).rejects.toThrow(/s-gw console pairing off/u);
    // Status keeps answering for the native apps, and leans toward pairing.
    expect(await cli(["status", "--port", "8719"])).toMatchObject({ consolePairing: true });
    expect(await cli(["console", "pairing", "off", "--port", "8719"])).toMatchObject({ pairing: false });
    expect(await cli(["console", "launch-url", "--port", "8719"])).toEqual({ url: "http://127.0.0.1:8719/", paired: false });
  });

  it("refuses to hand out pairing codes", async () => {
    await expect(cli(["console", "pair-code", "--port", "8719"])).rejects.toThrow(/pairing is off/u);
  });
});

describe("console pairing commands with pairing on", () => {
  it.runIf(process.platform !== "darwin")("refuses to turn pairing on outside macOS", async () => {
    await expect(cli(["console", "pairing", "on"])).rejects.toThrow(/macOS only/u);
  });

  it.runIf(process.platform === "darwin")("turns pairing on and gets launch links from the running console", async () => {
    expect(await cli(["console", "pairing", "on"])).toMatchObject({ pairing: true });
    expect(await cli(["status", "--port", "8719"])).toMatchObject({ consolePairing: true });

    // Turned on, but nothing paired is running on that port: say so instead of a plain URL.
    await expect(cli(["console", "launch-url", "--port", "8719"])).rejects.toThrow(/s-gw stop[\s\S]*s-gw start/u);

    running = await startConsoleServer({ port: 0 });
    expect(running.token).toBe("");
    const port = new URL(running.url).port;
    expect(await cli(["console", "pairing", "--port", port])).toMatchObject({ pairing: true, active: true });

    const launch = await cli(["console", "launch-url", "--port", port, "--path", "/approvals"]);
    expect(launch.paired).toBe(true);
    const url = new URL(String(launch.url));
    expect(url.pathname).toBe("/pair");
    const fragment = new URLSearchParams(url.hash.slice(1));
    expect(fragment.get("to")).toBe("/approvals");
    const code = fragment.get("code");
    expect(code).toMatch(/^[A-Za-z0-9_-]{32}$/u);

    const paired = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: running.url.slice(0, -1) },
      body: JSON.stringify({ code })
    });
    expect(paired.status).toBe(200);

    // Turned off while a paired console still runs: launches keep pairing until a restart.
    await writeConsoleSettings(tmpHome, { pairing: false });
    expect(await cli(["console", "pairing", "status", "--port", port])).toMatchObject({ pairing: false, active: true });
    expect(await cli(["console", "launch-url", "--port", port])).toMatchObject({ paired: true });
  });
});
