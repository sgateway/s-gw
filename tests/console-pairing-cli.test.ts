import { execFile } from "node:child_process";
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
    expect(await cli(["console", "pairing"])).toEqual({ pairing: false, supported: process.platform === "darwin" });
    expect(await cli(["console", "launch-url", "--port", "8719"])).toEqual({ url: "http://127.0.0.1:8719/" });
    expect(await cli(["console", "launch-url", "--port", "8719", "--path", "/approvals"])).toEqual({ url: "http://127.0.0.1:8719/approvals" });
  });

  it("leaves status output without a pairing field", async () => {
    const status = await cli(["status", "--port", "8719"]);
    expect(status).not.toHaveProperty("consolePairing");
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

    running = await startConsoleServer({ port: 0 });
    expect(running.token).toBe("");
    const port = new URL(running.url).port;

    const launch = await cli(["console", "launch-url", "--port", port, "--path", "/approvals"]);
    const url = new URL(String(launch.url));
    expect(url.pathname).toBe("/approvals");
    const code = /^#pair=([A-Za-z0-9_-]{32})$/u.exec(url.hash)?.[1];
    expect(code).toBeTruthy();

    const paired = await fetch(`${running.url}auth/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code })
    });
    expect(paired.status).toBe(200);

    await writeConsoleSettings(tmpHome, { pairing: false });
    expect(await cli(["console", "pairing", "status"])).toMatchObject({ pairing: false });
  });
});
