import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startBrowserEnrollmentBroker, type BrowserEnrollmentBroker } from "../src/browser-enrollment-broker.js";
import { encodeNativeMessage } from "../src/browser-enrollment-host.js";
import { installNativeHost } from "../src/browser-enrollment-install.js";
import { SecretStore } from "../src/store.js";

const repoRoot = process.cwd();
const extensionDir = path.join(repoRoot, "native", "browser-enrollment-extension");
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");
const hostEntry = path.join(repoRoot, "src", "browser-enrollment-host.ts");
const origin = "http://127.0.0.1:47200";
const describeUnix = process.platform === "win32" ? describe.skip : describe;

let tmpHome = "";
let store: SecretStore;
let broker: BrowserEnrollmentBroker | undefined;
let extensionOrigin = "";

describe("browser enrollment extension source", () => {
  it("asks for no page-facing surface: no content scripts, no external messaging, no web resources", async () => {
    const manifest = JSON.parse(await readFile(path.join(extensionDir, "manifest.json"), "utf8"));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.content_scripts).toBeUndefined();
    expect(manifest.externally_connectable).toBeUndefined();
    expect(manifest.web_accessible_resources).toBeUndefined();
    expect(manifest.key).toBeUndefined();
    expect([...manifest.permissions].sort()).toEqual(["nativeMessaging", "scripting", "webNavigation"]);
  });

  it("never runs in the main world, listens to pages or other extensions, stores or logs anything", async () => {
    const source = await readFile(path.join(extensionDir, "background.js"), "utf8");
    const code = source.replace(/\/\/.*$/gm, "");
    expect(code).not.toMatch(/MAIN/);
    expect(code).not.toMatch(/onMessage|onConnect|onMessageExternal|onConnectExternal/);
    expect(code).not.toMatch(/addEventListener\(\s*["']message/);
    expect(code).not.toMatch(/postMessage/);
    expect(code).not.toMatch(/chrome\.storage|localStorage|indexedDB/);
    expect(code).not.toMatch(/console\./);
    expect(code).not.toMatch(/clipboard/);
    expect(code.match(/world: "ISOLATED"/g)?.length).toBe(2);
  });
});

interface FakePage {
  origin: string;
  elements: Record<string, { tagName: string; textContent: string; value?: string }>;
}

function syntheticValue(label: string): string {
  return `synthetic-${label}-${randomBytes(12).toString("hex")}`;
}

async function hostCall(message: unknown): Promise<unknown> {
  const child = spawn(process.execPath, [tsxCli, hostEntry, extensionOrigin], {
    cwd: repoRoot,
    env: { PATH: process.env.PATH, SGW_HOME: tmpHome },
    stdio: ["pipe", "pipe", "ignore"]
  });
  const out: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => out.push(chunk));
  child.stdin.end(encodeNativeMessage(message));
  await new Promise((resolve) => child.on("close", resolve));
  const raw = Buffer.concat(out);
  return JSON.parse(raw.subarray(4, 4 + raw.readUInt32LE(0)).toString("utf8"));
}

async function loadExtension(page: FakePage, options: { hostMissing?: boolean; waitMs?: number } = {}) {
  const completed: Array<(details: unknown) => void> = [];
  const badges: string[] = [];
  const nativeTraffic: string[] = [];
  const executions: Array<{ target: unknown; world: string }> = [];
  const logged: unknown[] = [];

  const chrome = {
    webNavigation: {
      onCompleted: { addListener: (fn: (details: unknown) => void) => completed.push(fn) },
      onHistoryStateUpdated: { addListener: () => undefined }
    },
    scripting: {
      executeScript: async ({ target, world, func, args }: { target: unknown; world: string; func: () => unknown; args: unknown[] }) => {
        executions.push({ target, world });
        // Run the injected function the way Chrome does: serialized, with no access to the worker.
        const document = { querySelector: (selector: string) => page.elements[selector] ?? null };
        const result = await vm.runInNewContext(`(${func.toString()})(...args)`, {
          document,
          location: { origin: page.origin },
          setTimeout,
          Date,
          args
        });
        return [{ result }];
      }
    },
    runtime: {
      lastError: undefined as undefined | { message: string },
      sendNativeMessage: (_host: string, message: unknown, callback: (reply: unknown) => void) => {
        if (options.hostMissing) {
          chrome.runtime.lastError = { message: "Specified native messaging host not found." };
          callback(undefined);
          chrome.runtime.lastError = undefined;
          return;
        }
        void hostCall(message).then((reply) => {
          nativeTraffic.push(JSON.stringify(reply));
          callback(reply);
        });
      }
    },
    action: { setBadgeText: ({ text }: { text: string }) => badges.push(text) }
  };

  let source = await readFile(path.join(extensionDir, "background.js"), "utf8");
  if (options.waitMs !== undefined) {
    source = source.replace("const CAPTURE_WAIT_MS = 90_000;", `const CAPTURE_WAIT_MS = ${options.waitMs};`);
  }
  vm.runInNewContext(source, {
    chrome,
    URL,
    setTimeout,
    console: new Proxy({}, { get: () => (...args: unknown[]) => logged.push(args) })
  });

  return {
    badges,
    nativeTraffic,
    executions,
    logged,
    navigate(details: Record<string, unknown>) {
      for (const fn of completed) fn({ tabId: 3, frameId: 0, documentId: "doc-a", url: `${origin}/clients/new`, ...details });
    }
  };
}

function oauthPage(clientId: string, clientSecret: string): FakePage {
  return {
    origin,
    elements: {
      "#client-id": { tagName: "CODE", textContent: `  ${clientId}\n` },
      "#client-secret": { tagName: "CODE", textContent: clientSecret }
    }
  };
}

async function approvedIntent() {
  await store.addBrowserEnrollmentRule({ decision: "allow", origins: [origin] });
  return store.createBrowserEnrollment({
    origin,
    fields: [
      { name: "client_id", type: "credential", selector: "#client-id" },
      { name: "client_secret", type: "api-token", selector: "#client-secret" }
    ],
    intendedUse: "synthetic OAuth client"
  });
}

describeUnix("browser enrollment extension with the real host and broker", () => {
  beforeEach(async () => {
    tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgwbx-"));
    process.env.SGW_HOME = tmpHome;
    process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
    process.env.SGW_MASTER_PASSPHRASE = "browser extension test passphrase";
    process.env.SGW_DISABLE_KEYCHAIN = "1";
    process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT = "1";
    store = new SecretStore(tmpHome);
    await store.init();
    const installed = await installNativeHost({ home: tmpHome, manifestDirs: [path.join(tmpHome, "manifests")], hostScript: hostEntry });
    extensionOrigin = `chrome-extension://${installed.extensionIds[0]}/`;
    broker = await startBrowserEnrollmentBroker(store);
  });

  afterEach(async () => {
    await broker?.close();
    broker = undefined;
    delete process.env.SGW_EXPERIMENTAL_BROWSER_ENROLLMENT;
    delete process.env.SGW_MASTER_PASSPHRASE;
    delete process.env.SGW_DISABLE_KEYCHAIN;
    await rm(tmpHome, { recursive: true, force: true });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
  });

  it("captures in the isolated world, enrolls both values and masks the page", async () => {
    const intent = await approvedIntent();
    const clientId = syntheticValue("client-id");
    const clientSecret = syntheticValue("client-secret");
    const page = oauthPage(clientId, clientSecret);
    const extension = await loadExtension(page);

    extension.navigate({});
    await vi.waitFor(async () => {
      expect((await store.getBrowserEnrollment(intent.id)).state).toBe("enrolled");
    }, { timeout: 20_000, interval: 200 });
    await vi.waitFor(() => expect(extension.badges).toContain("OK"), { timeout: 10_000 });

    const status = await store.getBrowserEnrollment(intent.id);
    expect(status.handles?.map((item) => item.field)).toEqual(["client_id", "client_secret"]);
    expect(await store.revealSecretForLocalUse(status.handles![0].handle)).toBe(clientId);
    expect(await store.revealSecretForLocalUse(status.handles![1].handle)).toBe(clientSecret);
    expect(status.capture).toEqual({ tabId: 3, frameId: 0, documentId: "doc-a" });

    await vi.waitFor(() => expect(page.elements["#client-secret"].textContent).toContain(status.handles![1].handle));
    expect(page.elements["#client-id"].textContent).not.toContain(clientId);
    expect(extension.executions.every((item) => item.world === "ISOLATED")).toBe(true);
    expect(extension.executions[0].target).toEqual({ tabId: 3, documentIds: ["doc-a"] });
    expect(extension.logged).toEqual([]);
    for (const reply of extension.nativeTraffic) {
      expect(reply.includes(clientId)).toBe(false);
      expect(reply.includes(clientSecret)).toBe(false);
    }
  }, 40_000);

  it("ignores subframes", async () => {
    await approvedIntent();
    const extension = await loadExtension(oauthPage(syntheticValue("id"), syntheticValue("secret")));
    extension.navigate({ frameId: 4 });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(extension.executions).toEqual([]);
    expect(extension.nativeTraffic).toEqual([]);
  });

  it("shows an error and enrolls nothing when the native host is missing", async () => {
    const intent = await approvedIntent();
    const extension = await loadExtension(oauthPage(syntheticValue("id"), syntheticValue("secret")), { hostMissing: true });
    extension.navigate({});
    await vi.waitFor(() => expect(extension.badges).toContain("ERR"));
    expect(extension.executions).toEqual([]);
    const status = await store.getBrowserEnrollment(intent.id);
    expect(status.state).toBe("approved");
    expect(status.handles).toBeUndefined();
    expect(await store.listHandles()).toEqual([]);
  });

  it("reports a field that never appears and keeps the intent open for a retry", async () => {
    const intent = await approvedIntent();
    const page: FakePage = { origin, elements: { "#client-id": { tagName: "CODE", textContent: syntheticValue("id") } } };
    const extension = await loadExtension(page, { waitMs: 300 });
    extension.navigate({});
    await vi.waitFor(async () => {
      expect((await store.getBrowserEnrollment(intent.id)).lastError).toBe("missing_field");
    }, { timeout: 20_000, interval: 200 });
    expect((await store.getBrowserEnrollment(intent.id)).state).toBe("approved");
    expect(await store.listHandles()).toEqual([]);
  }, 30_000);

  it("refuses to capture when the document's origin is not the armed one", async () => {
    const intent = await approvedIntent();
    const page = oauthPage(syntheticValue("id"), syntheticValue("secret"));
    page.origin = "http://127.0.0.1:47999";
    const extension = await loadExtension(page);
    extension.navigate({});
    await vi.waitFor(async () => {
      expect((await store.getBrowserEnrollment(intent.id)).lastError).toBe("origin_mismatch");
    }, { timeout: 20_000, interval: 200 });
    expect(await store.listHandles()).toEqual([]);
  }, 30_000);
});
