import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { startBrowserEnrollmentBroker, type BrowserEnrollmentBroker } from "../src/browser-enrollment-broker.js";
import { installNativeHost, uninstallNativeHost } from "../src/browser-enrollment-install.js";
import { SecretStore } from "../src/store.js";

// Opt-in: drives a real local Chrome with the unpacked extension and the real native
// host. Run with SGW_BROWSER_ENROLLMENT_CHROME_E2E=1 (optionally SGW_E2E_CHROME=/path).
// Ego Lite ignores <user-data-dir>/NativeMessagingHosts and reads Chrome's per-user
// folder, so for Ego set SGW_E2E_EXTRA_HOST_DIR to that folder; teardown removes
// only the manifest this test wrote.
const chromePath = process.env.SGW_E2E_CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const enabled = process.env.SGW_BROWSER_ENROLLMENT_CHROME_E2E === "1" && process.platform === "darwin" && existsSync(chromePath);
const describeChrome = enabled ? describe : describe.skip;

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const hostEntry = path.join(repoRoot, "src", "browser-enrollment-host.ts");
const pagePath = path.join(repoRoot, "native", "browser-enrollment-extension", "test-page", "oauth-client.html");

let tmpHome = "";
let profileDir = "";
let store: SecretStore;
let broker: BrowserEnrollmentBroker | undefined;
let server: http.Server | undefined;
let chrome: ChildProcess | undefined;
let origin = "";
let extensionId = "";
const clientId = `synthetic-client-${randomBytes(12).toString("hex")}`;
const clientSecret = `SYNTHETIC-SECRET-${randomBytes(16).toString("hex")}`;

function manifestDirs(): string[] {
  const dirs = [path.join(profileDir, "NativeMessagingHosts")];
  if (process.env.SGW_E2E_EXTRA_HOST_DIR) dirs.push(process.env.SGW_E2E_EXTRA_HOST_DIR);
  return dirs;
}

class PipeCdp {
  private nextId = 1;
  private buffered = "";
  private pending = new Map<number, { resolve: (value: Record<string, unknown>) => void; reject: (error: Error) => void }>();

  constructor(private readonly input: Writable, output: Readable) {
    output.setEncoding("utf8");
    output.on("data", (chunk: string) => {
      this.buffered += chunk;
      let end = this.buffered.indexOf("\0");
      while (end >= 0) {
        const message = JSON.parse(this.buffered.slice(0, end)) as { id?: number; result?: Record<string, unknown>; error?: { message: string } };
        this.buffered = this.buffered.slice(end + 1);
        const waiter = message.id ? this.pending.get(message.id) : undefined;
        if (waiter && message.id) {
          this.pending.delete(message.id);
          if (message.error) waiter.reject(new Error(message.error.message));
          else waiter.resolve(message.result || {});
        }
        end = this.buffered.indexOf("\0");
      }
    });
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.input.write(`${JSON.stringify(payload)}\0`);
    });
  }
}

describeChrome("browser enrollment in real Chrome (opt-in)", () => {
  let cdp: PipeCdp;

  beforeAll(async () => {
    tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgwce-"));
    profileDir = await mkdtemp(path.join(os.tmpdir(), "sgwce-profile-"));
    process.env.SGW_HOME = tmpHome;
    process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
    process.env.SGW_MASTER_PASSPHRASE = "browser chrome e2e passphrase";
    process.env.SGW_DISABLE_KEYCHAIN = "1";
    process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT = "1";
    store = new SecretStore(tmpHome);
    await store.init();

    // With --user-data-dir, Chrome on macOS reads NativeMessagingHosts from inside it.
    const installed = await installNativeHost({ home: tmpHome, manifestDirs: manifestDirs(), hostScript: hostEntry });
    extensionId = installed.extensionIds[0];
    // Test only: run the TypeScript host through tsx instead of a built dist file.
    await writeFile(installed.wrapper, `#!/bin/sh\nSGW_HOME='${tmpHome}'\nexport SGW_HOME\nexec '${process.execPath}' '${tsxCli}' '${hostEntry}' "$@"\n`, { mode: 0o700 });
    broker = await startBrowserEnrollmentBroker(store);

    const template = await readFile(pagePath, "utf8");
    server = http.createServer((req, res) => {
      if (!req.url?.startsWith("/oauth-client.html")) {
        res.writeHead(404).end();
        return;
      }
      const html = template
        .replace("{{CLIENT_ID}}", clientId.replace(/\.apps\.example\.test$/, ""))
        .replace("{{CLIENT_SECRET}}", clientSecret)
        .replace("{{EXTENSION_ID}}", extensionId);
      res.writeHead(200, { "content-type": "text/html" }).end(html);
    });
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    chrome = spawn(chromePath, [
      "--headless=new",
      `--user-data-dir=${profileDir}`,
      "--remote-debugging-pipe",
      "--enable-unsafe-extension-debugging",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-sync",
      "about:blank"
    ], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
    cdp = new PipeCdp(chrome.stdio[3] as Writable, chrome.stdio[4] as Readable);
    const loaded = await cdp.send("Extensions.loadUnpacked", { path: installed.extensionDir });
    expect(loaded.id).toBe(extensionId);
  }, 60_000);

  // The shared test setup resets these before every test; point them back at this run.
  beforeEach(() => {
    process.env.SGW_HOME = tmpHome;
    process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  });

  afterAll(async () => {
    chrome?.kill("SIGTERM");
    await new Promise((resolve) => setTimeout(resolve, 500));
    await broker?.close();
    if (tmpHome) await uninstallNativeHost({ home: tmpHome, manifestDirs: manifestDirs() });
    await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
    delete process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT;
    await rm(profileDir, { recursive: true, force: true });
    await rm(tmpHome, { recursive: true, force: true });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
  });

  it("enrolls the page's synthetic client ID and secret while hostile page scripts see nothing", async () => {
    await store.addBrowserEnrollmentRule({ decision: "allow", origins: [origin] });
    const intent = await store.createBrowserEnrollment({
      origin,
      fields: [
        { name: "client_id", type: "credential", selector: "#client-id" },
        { name: "client_secret", type: "api-token", selector: "#client-secret" }
      ],
      intendedUse: "synthetic OAuth client in real Chrome"
    });

    const target = await cdp.send("Target.createTarget", { url: `${origin}/oauth-client.html?autocreate=1&hostile=1` });
    await vi.waitFor(async () => {
      expect((await store.getBrowserEnrollment(intent.id)).state).toBe("enrolled");
    }, { timeout: 30_000, interval: 300 });

    const status = await store.getBrowserEnrollment(intent.id);
    const [idHandle, secretHandle] = status.handles!;
    expect(await store.revealSecretForLocalUse(idHandle.handle)).toBe(`${clientId}.apps.example.test`);
    expect(await store.revealSecretForLocalUse(secretHandle.handle)).toBe(clientSecret);
    expect(await store.listHandles()).toHaveLength(2);

    const attached = await cdp.send("Target.attachToTarget", { targetId: target.targetId, flatten: true });
    const sessionId = attached.sessionId as string;
    const evaluate = async (expression: string) => {
      const result = await cdp.send("Runtime.evaluate", { expression, returnByValue: true }, sessionId);
      return (result.result as { value: unknown }).value;
    };
    await vi.waitFor(async () => {
      expect(await evaluate("document.getElementById('client-secret').textContent")).toContain(secretHandle.handle);
    }, { timeout: 10_000 });
    const hostile = await evaluate("JSON.stringify(window.__hostileLog)") as string;
    const log = JSON.parse(hostile) as { selectorCalls: string[]; runtime: string; spoofs: number };
    // The page hooked querySelector in its own world; the extension's reads never hit it.
    // (Other main-world code may call it too; only our selectors matter.)
    expect(log.selectorCalls).not.toContain("#client-id");
    expect(log.selectorCalls).not.toContain("#client-secret");
    expect(log.spoofs).toBeGreaterThan(0);
    expect(["unavailable", "rejected", "threw"]).toContain(log.runtime);
    expect(hostile.includes(clientSecret)).toBe(false);

    const audit = JSON.stringify(await store.auditLog());
    expect(audit.includes(clientSecret)).toBe(false);
    expect(audit.includes(clientId)).toBe(false);
    expect(audit).not.toContain("benr_spoofed");
  }, 60_000);
});
