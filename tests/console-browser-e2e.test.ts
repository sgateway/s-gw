import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { ReleaseChecker } from "../src/update-check.js";
import { buildHttpRequestAction } from "../src/http-action.js";
import { SecretStore } from "../src/store.js";
import { sampleState } from "../src/console-ui/src/lib/sample-data.js";
import { clippedByBounds } from "./console-usage-visibility.js";
import { EventEmitter } from "node:events";

const CHROME_CANDIDATES = [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  process.env.SGW_E2E_CHROME || ""
];

function findChrome(): string | undefined {
  return CHROME_CANDIDATES.find((p) => p && existsSync(p));
}

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const chromePath = findChrome();
const hasReactBuild = existsSync(path.join(repoRoot, "dist/console-ui/index.html"));
const describeBrowser = chromePath && hasReactBuild ? describe : describe.skip;

const probeRoot = process.env.SGW_TOAST_PROBE_ROOT;
let tmpHome = "";
let profileDir = "";
let running: RunningConsoleServer | undefined;
let chrome: ChildProcess | undefined;
let cdp: Cdp | undefined;
let oldEnv: NodeJS.ProcessEnv;
let browserSteps: Array<{ name: string; elapsed: number; count: number; failed: boolean }> = [];

function recordBrowserStep(name: string, elapsed: number, failed = false): void {
  const index = browserSteps.findIndex((step) => step.name === name && step.failed === failed);
  const previous = index < 0 ? undefined : browserSteps.splice(index, 1)[0];
  browserSteps.push({ name, elapsed: elapsed + (previous?.elapsed ?? 0), count: (previous?.count ?? 0) + 1, failed });
  if (browserSteps.length > 15) browserSteps.shift();
}

function formatBrowserSteps(): string {
  return browserSteps.map((step) => `${step.name}: ${step.elapsed}ms${step.count > 1 ? ` (${step.count} times)` : ""}${step.failed ? " (failed)" : ""}`).join(", ");
}

async function browserStep<T>(name: string, pending: Promise<T>, ms = 8_000): Promise<T> {
  const start = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([pending, new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`timeout waiting for ${name}`)), ms);
    })]);
    recordBrowserStep(name, Math.round(performance.now() - start));
    return result;
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown error";
    const elapsed = Math.round(performance.now() - start);
    const previous = formatBrowserSteps();
    recordBrowserStep(name, elapsed, true);
    throw new Error(`${name} failed after ${elapsed}ms: ${message}; previous steps: ${previous}`);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

beforeEach(async () => {
  browserSteps = [];
  oldEnv = { ...process.env };
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-react-browser-"));
  profileDir = await mkdtemp(path.join(os.tmpdir(), "sgw-react-chrome-"));
  process.env.SGW_HOME = tmpHome;
  process.env.SGW_RECOVERY_HOME = `${tmpHome}-recovery`;
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  delete process.env.SGW_MASTER_PASSPHRASE;
});

afterEach(async () => {
  cdp?.dispose();
  cdp = undefined;
  await stopChrome();
  if (running) {
    await running.close();
    running = undefined;
  }
  process.env = oldEnv;
  await rm(tmpHome, { recursive: true, force: true }).catch(() => {});
  await rm(`${tmpHome}-recovery`, { recursive: true, force: true }).catch(() => {});
  await rm(profileDir, { recursive: true, force: true }).catch(() => {});
});

it("reports the stalled browser step with earlier timings", async () => {
  await browserStep("earlier step", Promise.resolve(), 25);
  const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
  await expect(waitForChromeEndpoint(child as unknown as ChildProcess, 25)).rejects.toThrow(/Chrome startup.*earlier step: \d+ms/);
  const socket = { onmessage: null, onopen: null, onerror: null, send() {}, close() {} };
  const client = new (Cdp as unknown as { new(socket: CdpSocket): Cdp })(socket);
  await expect(client.send("Runtime.evaluate", {}, 25)).rejects.toThrow(/Runtime\.evaluate.*earlier step: \d+ms/);
  await expect(waitFor(() => new Promise(() => {}), "stalled condition", 25)).rejects.toThrow(/stalled condition.*earlier step: \d+ms/);
  client.dispose();
  chrome = Object.assign(new EventEmitter(), { exitCode: null, kill: () => true }) as unknown as ChildProcess;
  await expect(stopChrome(25)).resolves.toBeUndefined();
  expect(formatBrowserSteps()).toMatch(/Chrome shutdown.*failed/);
});

it("summarizes repeated browser steps and keeps only the latest 15", async () => {
  for (let i = 0; i < 20; i++) await browserStep(`step ${i}`, Promise.resolve(), 25);
  await browserStep("step 19", Promise.resolve(), 25);
  await browserStep("step 19", Promise.resolve(), 25);
  expect(browserSteps).toHaveLength(15);
  expect(formatBrowserSteps()).not.toContain("step 4:");
  expect(formatBrowserSteps()).toMatch(/step 19: \d+ms \(3 times\)/);
});

it.skipIf(process.platform === "win32")("cleans up a child after its browser parent exits", async () => {
  const script = `require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)', '--', process.argv[1]], {stdio: 'ignore'}); setTimeout(() => process.exit(0), 300)`;
  chrome = spawn(process.execPath, ["-e", script, "--", `--user-data-dir=${profileDir}`], { detached: true, stdio: "ignore" });
  const parent = chrome;
  try {
    await waitFor(() => profileProcesses(profileDir).some((pid) => pid !== parent.pid), "test child started");
    if (parent.exitCode === null) await new Promise<void>((resolve) => parent.once("exit", () => resolve()));
    await stopChrome();
    expect(profileProcesses(profileDir)).toEqual([]);
  } finally {
    if (parent.pid) { try { process.kill(-parent.pid, "SIGKILL"); } catch {} }
  }
});

describeBrowser("React local console (real headless Chrome)", () => {
  it.each(["audit", "palette"])("downloads the audit CSV from %s", async (source) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic CSV test passphrase";
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const denied = await browserFetch("request audit CSV without token", new URL("api/audit.csv", running.url));
    expect(denied.status).toBe(403);
    const expected = await browserFetch("request audit CSV", new URL("api/audit.csv", running.url), {
      headers: { "X-SGW-Console-Token": running.token }
    });
    expect(expected.status).toBe(200);
    const csv = await browserStep("read audit CSV", expected.text());
    cdp = (await launchChrome(new URL("audit", running.url).toString(), true)).cdp;
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('.sgw-event-export'))"), "audit export control");
    await cdp.send("Page.setDownloadBehavior", { behavior: "allow", downloadPath: profileDir });
    if (source === "audit") {
      await clickElement(cdp, ".sgw-event-export");
    } else {
      await clickElement(cdp, 'input[placeholder="Search or run a command..."]');
      await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[cmdk-item]'))"), "command palette");
      await cdp.eval(`Array.from(document.querySelectorAll('[cmdk-item]')).find(item => item.textContent.includes('Download audit CSV')).click()`);
    }
    const file = path.join(profileDir, "s-gw-audit.csv");
    await waitFor(() => existsSync(file), `${source} CSV download`, 5000);
    expect(readFileSync(file, "utf8")).toBe(csv);
    await cdp.eval(`(() => {
      const originalFetch = window.fetch;
      window.fetch = (url, options) => url === '/api/audit.csv'
        ? Promise.resolve(new Response('failed', { status: 500 }))
        : originalFetch(url, options);
    })()`);
    if (source === "audit") {
      await clickElement(cdp, ".sgw-event-export");
    } else {
      await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]')"), "palette closes after export");
      await clickElement(cdp, 'input[placeholder="Search or run a command..."]');
      await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[cmdk-item]'))"), "command palette");
      await cdp.eval(`Array.from(document.querySelectorAll('[cmdk-item]')).find(item => item.textContent.includes('Download audit CSV')).click()`);
    }
    await waitFor(() => cdp!.eval<boolean>(`(() => {
      const toast = [...document.querySelectorAll('[data-sonner-toast]')].find(node => node.textContent.includes('Could not export audit CSV. Please try again.'));
      if (!toast) return false;
      const rect = toast.getBoundingClientRect();
      return toast.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    })()`), "visible export error message");
  }, 30_000);

  it.skipIf(!process.env.SGW_USAGE_CAPTURE_DIR)("captures synthetic credential usage guidance", async () => {
    const outputDir = process.env.SGW_USAGE_CAPTURE_DIR!;
    mkdirSync(outputDir, { recursive: true });
    const client = await launchAddCredentialChrome();
    const synthetic = { ...sampleState, handles: [], audit: [], requests: [], pendingRequests: [], agents: [], credentials: [],
      metrics: { localSecrets: 0, pendingApprovals: 0, activeAgents: 0, highRiskFindings: 0 }, credentialUsage: {
      generatedAt: "2026-01-01T00:00:00Z", historyStartsAt: "2025-01-01T00:00:00Z", recordedUses: 0, credentials: []
    } };
    const fixture = await mockAddCredentialConsole(client, false, 640, "/credential-usage", synthetic, true);
    const summary = '[data-credential-usage] details > summary';
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(summary)}))`), "usage guidance");
    await waitFor(() => client.eval<boolean>(`(() => {
      const count = document.querySelector('[data-usage-count="total"]');
      const note = document.querySelector('[data-usage-history-note]');
      return count?.textContent?.trim() === '0 credentials'
        && note?.textContent?.trim() === 'Earliest retained record: 2025-01-01. Records can be incomplete, so check what depends on a credential before you delete it.'
        && !document.querySelector('[data-usage-row]');
    })()`), "rendered synthetic state");
    expect(fixture.posts).toEqual([]);
    expect(fixture.unexpected).toEqual([]);
    const saveShot = async (name: string, width: number, height: number) => {
      const shot = await client.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false }) as { data: string };
      const png = Buffer.from(shot.data, "base64");
      expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
      expect(png.readUInt32BE(16)).toBe(width);
      expect(png.readUInt32BE(20)).toBe(height);
      writeFileSync(path.join(outputDir, `${name}.png`), png);
    };
    await client.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    for (const open of [false, true]) {
      await client.eval(`(() => {
        const details = document.querySelector(${JSON.stringify(summary)}).parentElement;
        details.open = ${open};
        if (${open}) details.scrollIntoView({ block: 'start', behavior: 'instant' });
        else document.querySelector('[data-credential-usage]').scrollIntoView({ block: 'start', behavior: 'instant' });
      })()`);
      await saveShot(`desktop-${open ? "open" : "closed"}`, 1440, 900);
    }
    await client.send("Emulation.setDeviceMetricsOverride", { width: 320, height: 640, deviceScaleFactor: 1, mobile: false });
    await client.eval(`document.querySelector(${JSON.stringify(summary)}).parentElement.open = false`);
    const visibleAtCenter = async (selector: string, scroll = true) => client.eval<boolean>(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      if (!node) return false;
      if (${scroll}) node.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
      const r = node.getBoundingClientRect();
      if (r.width < 2 || r.height < 2 || r.left < 0 || r.right > innerWidth || r.top < 0 || r.bottom > innerHeight) return false;
      return [[r.left + 1, r.top + 1], [r.right - 1, r.top + 1], [r.left + 1, r.bottom - 1], [r.right - 1, r.bottom - 1], [r.left + r.width / 2, r.top + r.height / 2]].every(([x, y]) => {
        const hit = document.elementFromPoint(x, y);
        return node === hit || node.contains(hit);
      });
    })()`);
    expect(await visibleAtCenter('[data-credential-usage] .sgw-page-heading')).toBe(true);
    expect(await visibleAtCenter('[data-usage-history-note]', false)).toBe(true);
    await saveShot("phone-01-introduction", 320, 640);
    await client.eval(`document.querySelector(${JSON.stringify(summary)}).parentElement.open = true`);
    for (let index = 1; index <= 5; index++) {
      expect(await visibleAtCenter(`${summary} + ul > li:nth-child(${index})`)).toBe(true);
      await saveShot(`phone-0${index + 1}-guidance-${index}`, 320, 640);
    }
    expect(fixture.posts).toEqual([]);
    expect(fixture.unexpected).toEqual([]);
  });

  it("opens and closes the usage explanation with the keyboard and exposes its state", async () => {
    const client = await launchAddCredentialChrome();
    const fixture = await mockAddCredentialConsole(client, false, 640, "/credential-usage");
    const summary = '[data-credential-usage] details > summary';
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(summary)}))`), "usage explanation");
    fixture.failRefresh();
    await client.eval(`window.__sgwTestRefresh()`);
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-usage-disconnected]'))`), "stale warning");
    const root = await client.send("DOM.getDocument") as { root: { nodeId: number } };
    const found = await client.send("DOM.querySelector", { nodeId: root.root.nodeId, selector: summary }) as { nodeId: number };
    const expanded = async () => {
      const tree = await client.send("Accessibility.getPartialAXTree", { nodeId: found.nodeId, fetchRelatives: false }) as {
        nodes: Array<{ name?: { value?: string }; properties?: Array<{ name: string; value?: { value?: boolean } }> }>;
      };
      const node = tree.nodes.find((item) => item.name?.value === "How these numbers work");
      return node?.properties?.find((property) => property.name === "expanded")?.value?.value;
    };
    const visible = async (selector: string) => client.eval<boolean>(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      if (!node) return false;
      node.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
      const rect = node.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0 || rect.left < 0 || rect.right > innerWidth || rect.top < 0 || rect.bottom > innerHeight) return false;
      for (let parent = node; parent; parent = parent.parentElement) {
        const style = getComputedStyle(parent);
        if (style.visibility !== 'visible' || style.display === 'none' || Number(style.opacity) === 0) return false;
        if (parent !== node && (${clippedByBounds.toString()})(rect, parent.getBoundingClientRect(), style.overflowX, style.overflowY)) return false;
      }
      const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      return node === hit || node.contains(hit);
    })()`);
    expect(await expanded()).toBe(false);
    expect(await client.eval<boolean>(`!document.querySelector(${JSON.stringify(summary)}).parentElement.open`)).toBe(true);
    expect(await client.eval<boolean>(`!document.querySelector(${JSON.stringify(summary)}).nextElementSibling.checkVisibility()`)).toBe(true);
    expect(await client.eval<boolean>(`document.querySelector('[data-usage-disconnected]').getBoundingClientRect().height > 0`)).toBe(true);
    await client.eval(`document.querySelector('[data-usage-summary] button').focus()`);
    await pressCredentialKey(client, "Tab", 9);
    expect(await client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(summary)})`)).toBe(true);
    expect(await client.eval<boolean>(`document.querySelector(${JSON.stringify(summary)}).matches(':focus-visible')`)).toBe(true);
    expect(await visible(summary)).toBe(true);
    expect(await client.eval<boolean>(`(() => {
      const node = document.querySelector(${JSON.stringify(summary)});
      const style = getComputedStyle(node);
      const rect = node.getBoundingClientRect();
      const width = parseFloat(style.outlineWidth);
      const edge = Math.max(0, width + parseFloat(style.outlineOffset));
      if (style.outlineStyle === 'none' || style.outlineStyle === 'hidden' || !(width > 0) || style.outlineColor === 'rgba(0, 0, 0, 0)' || rect.left < edge || rect.top < edge || rect.right + edge > innerWidth || rect.bottom + edge > innerHeight) return false;
      for (let parent = node.parentElement; parent; parent = parent.parentElement) {
        const parentStyle = getComputedStyle(parent);
        if ((${clippedByBounds.toString()})(rect, parent.getBoundingClientRect(), parentStyle.overflowX, parentStyle.overflowY, edge)) return false;
      }
      return true;
    })()`)).toBe(true);
    const lines = [
      "Recorded use counts cover completed uses that s-gw recorded, not every use there has ever been.",
      '"No recorded use" doesn\'t prove that a credential was never used, and an old last use doesn\'t prove it has been idle since.',
      "Expiry is a date someone entered. s-gw doesn't check it with the provider.",
      "Possible duplicates match on name and details. s-gw doesn't compare the secret values.",
      "Handle reuse comes from kept audit records, which can be incomplete."
    ];
    for (const [key, code] of [["Enter", 13], [" ", 32]] as const) {
      await pressCredentialKey(client, key, code);
      await waitFor(async () => await expanded() === true, "explanation expanded");
      expect(await client.eval<boolean>(`document.querySelector(${JSON.stringify(summary)}).parentElement.open`)).toBe(true);
      expect(await client.eval<string[]>(`[...document.querySelectorAll(${JSON.stringify(summary + ' + ul > li')})].filter(node => node.getBoundingClientRect().height > 0).map(node => node.textContent.trim())`)).toEqual(lines);
      expect(await visible('[data-usage-disconnected]')).toBe(true);
      for (let index = 1; index <= lines.length; index++) {
        expect(await visible(`${summary} + ul > li:nth-child(${index})`)).toBe(true);
      }
      expect(await client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(summary)}) && document.activeElement.matches(':focus-visible')`)).toBe(true);
      await pressCredentialKey(client, key, code);
      await waitFor(async () => await expanded() === false, "explanation collapsed");
      expect(await client.eval<boolean>(`!document.querySelector(${JSON.stringify(summary)}).parentElement.open`)).toBe(true);
      expect(await client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(summary)}) && document.activeElement.matches(':focus-visible')`)).toBe(true);
      expect(await client.eval<boolean>(`!document.querySelector(${JSON.stringify(summary)}).nextElementSibling.checkVisibility() && document.querySelector('[data-usage-disconnected]').getBoundingClientRect().height > 0`)).toBe(true);
      expect(await visible('[data-usage-disconnected]')).toBe(true);
    }
    await pressCredentialKey(client, "Tab", 9);
    expect(await client.eval<boolean>(`document.activeElement === document.querySelector('[aria-label="Search credential usage"]')`)).toBe(true);
    expect(fixture.unexpected).toEqual([]);
  });

  const addCredentialCases = [false, true].flatMap((nativeShell) =>
    [200, 640].flatMap((height) => [false, true].flatMap((multiline) =>
      [false, true].map((nameFocused) => ({ nativeShell, height, multiline, nameFocused }))))
  );

  it.each(addCredentialCases)(
    "keeps Add credential reachable at 320x$height (native-shell=$nativeShell, multiline=$multiline, name-focused=$nameFocused)",
    async ({ nativeShell, height, multiline, nameFocused }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const trigger = nativeShell ? ".sgw-native-action-add" : ".sgw-topbar [data-slot=dialog-trigger]";
      const dialog = "[data-slot=dialog-content]";
      const scroller = `document.querySelector('${dialog} [data-add-credential-scroll]') ?? document.querySelector('${dialog}')`;
      const nameField = 'input[placeholder="Name"]';
      const typeField = '[role="combobox"]';
      const providerField = 'input[placeholder^="Provider,"]';
      const envField = 'input[placeholder^="Inject env,"]';
      const commandField = 'input[placeholder^="Allowed command,"]';
      const valueField = 'textarea[placeholder="Credential value"]';
      const create = "[data-add-credential-create]";
      const discard = "[data-add-credential-discard]";
      const back = "[data-add-credential-back]";
      const close = "[data-slot=dialog-close]";
      const errorMessage = "Synthetic Create failure";
      const name = "Synthetic test credential";
      const value = multiline
        ? "  \tSynthetic café\n\n" + Array.from({ length: 48 }, (_, i) => `  generated line ${i} \t`).join("\n") + "\n  \n"
        : "synthetic-unbroken-" + "x".repeat(4096);

      const focusIs = (selector: string) => client.eval<boolean>(
        `document.activeElement === document.querySelector(${JSON.stringify(selector)})`
      );
      const tabTo = async (selector: string) => {
        await pressCredentialKey(client, "Tab", 9);
        await waitFor(() => focusIs(`${dialog} ${selector}`), `focus on ${selector}`);
      };
      const insert = (text: string) => client.send("Input.insertText", { text });
      const centerIsHittable = (selector: string) => client.eval<boolean>(`(() => {
        const target = document.querySelector(${JSON.stringify(selector)});
        const { x, y, width, height } = target.getBoundingClientRect();
        return target.contains(document.elementFromPoint(x + width / 2, y + height / 2));
      })()`);

      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(trigger)}))`), "Add credential trigger");
      await waitFor(() => fixture.refreshes > 0, "initial mocked state");
      await waitFor(() => centerIsHittable(trigger), "Add credential trigger can be clicked");
      await client.eval(`document.querySelector(${JSON.stringify(trigger)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${dialog}'))`), "keyboard opens Add credential");
      await openSingleValueForm(client, `${dialog} ${nameField}`);
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      await insert(name);
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      if (multiline) {
        await tabTo(typeField);
        await chooseSelectOption(client, `${dialog} ${typeField}`, "Private key");
        await waitFor(() => focusIs(`${dialog} ${typeField}`), "focus returns from the type picker");
        await tabTo(providerField);
        await insert("synthetic-provider");
        await tabTo(envField);
        await insert("SYNTHETIC_TEST_VALUE");
        await tabTo(commandField);
        await insert("synthetic-command");
      } else {
        for (const field of [typeField, providerField, envField, commandField]) await tabTo(field);
      }
      await tabTo(valueField);
      await insert(value);
      await waitFor(() => client.eval<boolean>(`!document.querySelector('${dialog} ${create}').disabled`), "Create becomes enabled");

      const layout = await client.eval<{ top: number; bottom: number; horizontalOverflow: number }>(`(() => {
        const dialog = document.querySelector('${dialog}');
        const { top, bottom } = dialog.getBoundingClientRect();
        const centerY = (selector) => {
          const { top, height } = dialog.querySelector(selector).getBoundingClientRect();
          return top + height / 2;
        };
        return {
          top, bottom, horizontalOverflow: dialog.scrollWidth - dialog.clientWidth,
          createY: centerY('${create}'), closeY: centerY('${close}')
        };
      })()`);
      expect(layout.top, `dialog outside viewport: ${JSON.stringify(layout)}`).toBeGreaterThanOrEqual(0);
      expect(layout.bottom).toBeLessThanOrEqual(height);
      expect(layout.horizontalOverflow).toBeLessThanOrEqual(1);
      const valuePoint = await client.eval<{ x: number; y: number }>(`(() => {
        const field = document.querySelector(${JSON.stringify(valueField)});
        field.scrollIntoView({ block: "center" });
        field.scrollTop = 0;
        const { left, top, width, height } = field.getBoundingClientRect();
        return { x: left + width / 2, y: top + height / 2 };
      })()`);
      await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...valuePoint, deltaX: 0, deltaY: 600 });
      await waitFor(
        () => client.eval<boolean>(`document.querySelector(${JSON.stringify(valueField)}).scrollTop > 0`),
        "wheel scrolls the long credential value"
      );
      await tabTo(create);
      expect(await centerIsHittable(`${dialog} ${create}`)).toBe(true);
      await tabTo(discard);
      await tabTo(back);
      await tabTo(close);
      expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);
      await pressCredentialKey(client, "Tab", 9);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "focus wraps to name");
      await client.eval(`(${scroller}).scrollTop = 0`);
      if (height === 200 || !(await centerIsHittable(`${dialog} ${create}`))) {
        const rect = await client.eval<{ x: number; y: number }>(`(() => {
          const { left, top } = (${scroller}).getBoundingClientRect();
          return { x: left + 8, y: top + 12 };
        })()`);
        // the footer also holds Back, so Create sits lower than one 600 px wheel step at this height
        await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...rect, deltaX: 0, deltaY: 1200 });
        await waitFor(() => client.eval<boolean>(`(${scroller}).scrollTop > 0`), "wheel scrolls dialog");
        expect(await centerIsHittable(`${dialog} ${create}`)).toBe(true);
      }

      const expected = JSON.stringify({
        name,
        type: multiline ? "private-key" : "api-token",
        ...(multiline ? { provider: "synthetic-provider", injectEnv: "SYNTHETIC_TEST_VALUE" } : {}),
        allowedCommands: multiline ? ["synthetic-command"] : [],
        value,
        backend: "keychain"
      });
      await clickElement(client, `${dialog} ${create}`);
      await waitFor(() => fixture.posts.length === 1, "mock receives Create POST");
      expect(fixture.posts[0]!.body === expected).toBe(true);
      expect(await client.eval<boolean>(`document.querySelector('${dialog} ${create}').disabled`)).toBe(true);
      await clickElement(client, `${dialog} ${create}`);
      expect(fixture.posts).toHaveLength(1);

      const expectVisibleFailure = async (post: number) => {
        if (nameFocused) {
          await client.eval(`document.querySelector(${JSON.stringify(nameField)}).scrollIntoView({ block: "nearest" })`);
          await clickElement(client, `${dialog} ${nameField}`);
          await waitFor(() => focusIs(`${dialog} ${nameField}`), "user focuses Name while Create is pending");
        }
        await fixture.reply(fixture.posts[post]!.id, 503, { error: errorMessage });
        await waitFor(() => client.eval<boolean>(`[...document.querySelectorAll('[data-sonner-toast] [data-title]')]
          .filter((node) => node.textContent === ${JSON.stringify(errorMessage)}).length === ${post + 1}
          && !document.querySelector('${dialog} ${create}').disabled`), "one original error toast per Create attempt");
        const errorState = await client.eval(`(() => {
          const modal = document.querySelector('${dialog}');
          const feedback = modal.querySelector('[role=alert]');
          const range = document.createRange();
          if (feedback) range.selectNodeContents(feedback);
          const rects = [...range.getClientRects()];
          const visible = rects.length > 0 && rects.every(({ left, top, right, bottom }) =>
            left >= 0 && top >= 0 && right <= innerWidth && bottom <= innerHeight
            && feedback.contains(document.elementFromPoint((left + right) / 2, (top + bottom) / 2)));
          const submit = modal.querySelector('${create}');
          return {
            text: feedback?.textContent,
            unoccluded: visible,
            focus: document.activeElement === submit
              ? "Retry Create"
              : document.activeElement?.getAttribute("placeholder") ?? document.activeElement?.getAttribute("data-slot")
          };
        })()`);
        expect(errorState).toEqual({ text: "Save unconfirmed", unoccluded: true, focus: nameFocused ? "Name" : "Retry Create" });
        expect(await client.eval<boolean>(`document.querySelector('${dialog}')?.innerText.includes('Attempt ${post + 1} may still take effect')`)).toBe(true);
        expect(await centerIsHittable(`${dialog} ${nameFocused ? nameField : create}`)).toBe(true);
        expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);

        const { root } = await client.send("DOM.getDocument") as { root: { nodeId: number } };
        const { nodeId } = await client.send("DOM.querySelector", {
          nodeId: root.nodeId, selector: `${dialog} [role=alert]`
        }) as { nodeId: number };
        const { nodes } = await client.send("Accessibility.getPartialAXTree", {
          nodeId, fetchRelatives: false
        }) as { nodes: Array<{ ignored: boolean; role: { value: string } }> };
        expect(nodes[0]).toMatchObject({ ignored: false, role: { value: "alert" } });
        expect((await client.eval<string>(`document.querySelector(${JSON.stringify(valueField)}).value`)) === value).toBe(true);
        expect(fixture.posts).toHaveLength(post + 1);
      };

      await expectVisibleFailure(0);
      if (nameFocused) {
        for (const field of [typeField, providerField, envField, commandField, valueField, create]) await tabTo(field);
      }
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => fixture.posts.length === 2, "mock receives keyboard retry");
      expect(fixture.posts[1]!.body === expected).toBe(true);
      expect(await client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`)).toBe(false);
      await expectVisibleFailure(1);

      if (nameFocused && !(await centerIsHittable(`${dialog} ${create}`))) {
        const wheelTarget = await client.eval<{ x: number; y: number }>(`(() => {
          const { left, top } = (${scroller}).getBoundingClientRect();
          return { x: left + 8, y: top + 12 };
        })()`);
        await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", ...wheelTarget, deltaX: 0, deltaY: 1200 });
        await waitFor(() => centerIsHittable(`${dialog} ${create}`), "pointer can reach Create after scrolling");
      }
      await clickElement(client, `${dialog} ${create}`);
      await waitFor(() => fixture.posts.length === 3, "mock receives pointer retry");
      expect(fixture.posts[2]!.body === expected).toBe(true);
      const refreshes = fixture.refreshes;
      await fixture.reply(fixture.posts[2]!.id, 200, { handle: "synthetic-handle" });
      await waitFor(() => fixture.refreshes > refreshes, "success refreshes mocked state");
      await waitFor(() => focusIs(trigger), "focus returns after success");

      // Moving away from the submit point lets a hovered toast stack collapse.
      const hadExpandedToast = await client.eval<boolean>(`Boolean(document.querySelector('[data-sonner-toast][data-expanded="true"]'))`);
      await client.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
      if (hadExpandedToast) {
        await waitFor(() => client.eval<boolean>(`!document.querySelector('[data-sonner-toast][data-expanded="true"]')`), "toast stack collapses as the pointer leaves");
      }
      await waitFor(() => centerIsHittable(trigger), "Add credential trigger can be clicked again");
      await clickElement(client, trigger);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "pointer reopen");
      expect(await client.eval<string>(`document.querySelector(${JSON.stringify(valueField)}).value`)).toBe("");
      expect(await client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`)).toBe(true);
      expect(await centerIsHittable(`${dialog} ${close}`)).toBe(true);
      await clickElement(client, `${dialog} ${close}`);
      await waitFor(() => focusIs(trigger), "focus returns after Close");

      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => focusIs(`${dialog} ${nameField}`), "keyboard reopen after Close");
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => focusIs(trigger), "focus returns after Escape");
      expect(fixture.posts).toHaveLength(3);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const pendingDraftCases = [false, true].flatMap((nativeShell) =>
    [200, 640].flatMap((height) =>
      ["all", "optional", "type", "restored", "unchanged"].map((mode) => ({ nativeShell, height, mode }))
    )
  );

  it.each(pendingDraftCases)(
    "preserves edits made during Create (native=$nativeShell, height=$height, mode=$mode)",
    async ({ nativeShell, height, mode }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const fields = {
        name: form.name,
        value: form.value,
        provider: `${form.dialog} input[placeholder^="Provider,"]`,
        injectEnv: `${form.dialog} input[placeholder^="Inject env,"]`,
        command: `${form.dialog} input[placeholder^="Allowed command,"]`
      };
      const type = `${form.dialog} [role=combobox]`;
      const initial = {
        name: "Synthetic submitted draft",
        value: "  \tsynthetic first line\nsynthetic café \t\n",
        provider: "synthetic-original-provider",
        injectEnv: "SYNTHETIC_ORIGINAL_ENV",
        command: "synthetic-original-command",
        type: "API token"
      };
      const newer = {
        name: "Synthetic unsent draft",
        value: "  \tsynthetic newer line\n\nβ  \t\n",
        provider: "synthetic-new-provider",
        injectEnv: "SYNTHETIC_NEW_ENV",
        command: "synthetic-new-command",
        type: initial.type
      };
      const expectedBody = (draft: typeof initial) => JSON.stringify({
        name: draft.name,
        type: draft.type === "Private key" ? "private-key" : "api-token",
        provider: draft.provider,
        injectEnv: draft.injectEnv,
        allowedCommands: [draft.command],
        value: draft.value,
        backend: "keychain"
      });
      const readDraft = () => client.eval<typeof initial>(`(() => {
        const fields = ${JSON.stringify(fields)};
        return {
          ...Object.fromEntries(Object.entries(fields).map(([key, selector]) => [key, document.querySelector(selector).value])),
          type: document.querySelector(${JSON.stringify(type)}).textContent.trim()
        };
      })()`);
      const submit = () => client.eval(`document.querySelector('${form.create}').click()`);
      const dialogOpen = () => client.eval<boolean>(`Boolean(document.querySelector('${form.dialog}'))`);

      await form.open();
      for (const field of Object.keys(fields) as Array<keyof typeof fields>) {
        await form.enter(fields[field], initial[field]);
      }
      await submit();
      await waitFor(() => fixture.posts.length === 1, "original Create request");
      expect(fixture.posts[0]!.body === expectedBody(initial)).toBe(true);
      expect(await form.disabled()).toBe(true);

      const expectedDraft = { ...initial };
      let focusAfterEdit = fields.command;
      if (mode === "all" || mode === "optional") {
        for (const field of ["provider", "injectEnv", "command", "name", "value"] as const) {
          if (mode === "optional" && (field === "name" || field === "value")) continue;
          await form.enter(fields[field], newer[field]);
          expectedDraft[field] = newer[field];
          focusAfterEdit = fields[field];
        }
      } else if (mode === "type") {
        await client.eval(`document.querySelector(${JSON.stringify(type)}).scrollIntoView({ block: "nearest" })`);
        await chooseSelectOption(client, type, "Private key");
        await waitFor(() => form.focused(type), "focus returns to selected type");
        expectedDraft.type = "Private key";
        focusAfterEdit = type;
      } else if (mode === "restored") {
        await form.enter(fields.name, newer.name);
        expect(await form.read(fields.name)).toBe(newer.name);
        await form.enter(fields.name, initial.name);
        focusAfterEdit = fields.name;
      }
      const pendingDraft = await readDraft();
      expect(JSON.stringify(pendingDraft) === JSON.stringify(expectedDraft)).toBe(true);
      expect(await form.focused(focusAfterEdit)).toBe(true);
      expect(await form.disabled()).toBe(true);
      expect(fixture.posts).toHaveLength(1);

      const before = fixture.refreshes;
      await client.eval(`(() => {
        window.syntheticSuccessAt = null;
        new MutationObserver(() => {
          if (window.syntheticSuccessAt === null && [...document.querySelectorAll('[data-sonner-toast] [data-title]')]
              .some((title) => title.textContent === "Credential handle created")) {
            window.syntheticSuccessAt = performance.now();
          }
        }).observe(document.body, { subtree: true, childList: true });
      })()`);
      const releasedAt = await client.eval<number>("performance.now()");
      await fixture.reply(fixture.posts[0]!.id, 200, { handle: "synthetic-original-handle" });
      await waitFor(() => fixture.refreshes === before + 1, "original success refreshes once");
      await waitFor(() => client.eval<boolean>("window.syntheticSuccessAt !== null"), "immediate success toast");
      const toastDelay = await client.eval<number>(`window.syntheticSuccessAt - ${releasedAt}`);
      expect(toastDelay).toBeGreaterThanOrEqual(0);
      expect(toastDelay).toBeLessThan(500);
      const stayedOpen = await dialogOpen();
      const keptFocus = await form.focused(focusAfterEdit);
      if (!stayedOpen) await form.open();
      const after = await readDraft();
      const receipt = {
        submittedMatches: fixture.posts[0]!.body === expectedBody(initial),
        pendingMatches: JSON.stringify(pendingDraft) === JSON.stringify(expectedDraft),
        afterMatches: JSON.stringify(after) === JSON.stringify(mode === "unchanged" ? { ...initial, name: "", value: "" } : expectedDraft),
        stayedOpen, keptFocus,
        refreshes: fixture.refreshes - before, posts: fixture.posts.length, toastDelay
      };
      const key = `${nativeShell ? "compact" : "regular"}-${height}-${mode}`;
      // receipts are only for manual review runs; CI checks the assertions below
      if (probeRoot) writeFileSync(path.join(probeRoot, key + ".json"), JSON.stringify(receipt, null, 2) + "\n");

      expect(fixture.posts).toHaveLength(1);
      expect(fixture.refreshes).toBe(before + 1);
      if (mode === "unchanged") {
        expect(stayedOpen).toBe(false);
        expect(JSON.stringify(after) === JSON.stringify({ ...initial, name: "", value: "" })).toBe(true);
        expect(await form.focused(form.name)).toBe(true);
      } else {
        expect(stayedOpen).toBe(true);
        expect(JSON.stringify(after) === JSON.stringify(expectedDraft)).toBe(true);
        expect(keptFocus).toBe(true);
        expect(await form.disabled()).toBe(false);
        expect(await form.inlineAlert()).toBe(false);
        await submit();
        await waitFor(() => fixture.posts.length === 2, "explicitly submits the retained draft");
        expect(fixture.posts[1]!.body === expectedBody(expectedDraft)).toBe(true);
        await fixture.reply(fixture.posts[1]!.id, 200, { handle: "synthetic-second-handle" });
        await waitFor(() => fixture.refreshes === before + 2, "explicit success refreshes once");
        await waitFor(async () => !(await dialogOpen()), "next unchanged submission clears and closes");
      }
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const deferredCredentialCases = [
    { nativeShell: false, reopen: true, success: false, type: "API token", kind: "api-token" },
    { nativeShell: false, reopen: true, success: true, type: "Private key", kind: "private-key" },
    { nativeShell: false, reopen: false, success: false, type: "Password", kind: "password" },
    { nativeShell: false, reopen: false, success: true, type: "Credential pair", kind: "credential" },
    { nativeShell: true, reopen: true, success: false, type: "Access key", kind: "access-key" },
    { nativeShell: true, reopen: true, success: true, type: "Private key", kind: "private-key" },
    { nativeShell: true, reopen: false, success: false, type: "Password", kind: "password" },
    { nativeShell: true, reopen: false, success: true, type: "API token", kind: "api-token" }
  ];

  it.each(deferredCredentialCases)(
    "isolates Add credential deferred results (native-shell=$nativeShell, reopened=$reopen, success=$success)",
    async ({ nativeShell, reopen, success, type, kind }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, reopen ? 200 : 640);
      const form = credentialFixtureControls(client, nativeShell);
      const marker = "SYNTHETIC-OLD-" + "XY".repeat(18);
      const original = `  \t${marker}\r\n\r\nsynthetic café \t\r\n`;
      const expectedValue = original.replaceAll("\r\n", "\n");
      const newName = "new synthetic draft";
      const newValue = "  \tNEW-SYNTHETIC-DRAFT\n\nβ  \n";
      const reason = "Credential helper status 17. Unlock the user keyring.";

      await form.open();
      await form.enter(form.name, "old synthetic draft");
      await client.eval(`document.querySelector('${form.dialog} [role=combobox]').scrollIntoView({ block: "nearest" })`);
      await chooseSelectOption(client, `${form.dialog} [role=combobox]`, type);
      await waitFor(() => form.focused(`${form.dialog} [role=combobox]`), "focus returns from the type picker");
      await form.enter(form.value, original);
      expect((await form.read(form.value)) === expectedValue).toBe(true);
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "old POST");
      expect(fixture.posts[0]!.body === JSON.stringify({
        name: "old synthetic draft", type: kind, allowedCommands: [], value: expectedValue, backend: "keychain"
      })).toBe(true);
      await form.escape();
      await form.open();
      await form.enter(form.name, newName);
      await form.enter(form.value, newValue);
      expect(await form.disabled()).toBe(true);
      if (!reopen) await form.escape();

      const beforeResponse = fixture.refreshes;
      const legacyError = `${reason} Input: ${JSON.stringify(expectedValue)}`;
      if (success) {
        await fixture.reply(fixture.posts[0]!.id, 200, { handle: "synthetic-old-handle" });
        await waitFor(() => fixture.refreshes === beforeResponse + 1, "old success refreshes once");
      } else {
        await fixture.reply(fixture.posts[0]!.id, 503, { error: legacyError });
        await waitFor(() => client.eval<boolean>(`document.querySelector('[data-sonner-toast] [data-title]')
          ?.textContent === ${JSON.stringify(legacyError)}`), "old failure uses immediate legacy toast");
        if (reopen) await waitFor(async () => !(await form.disabled()), "old failure releases busy state");
      }

      if (reopen) {
        expect((await form.read(form.name)) === newName).toBe(true);
        expect((await form.read(form.value)) === newValue).toBe(true);
        expect(await form.focused(form.value)).toBe(true);
        expect(await form.inlineAlert()).toBe(!success);
        await form.escape();
      }
      const toastText = success ? "Credential handle created" : reason;
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes(${JSON.stringify(toastText)})`), "old result toast after close");
      expect(await client.eval<boolean>(`document.body.innerText.includes(${JSON.stringify(marker)})`)).toBe(!success);
      if (!success) expect(fixture.refreshes).toBe(beforeResponse);

      await form.open();
      expect((await form.read(form.name)) === newName).toBe(true);
      expect((await form.read(form.value)) === newValue).toBe(true);
      expect(await form.inlineAlert()).toBe(!success);
      expect(await form.disabled()).toBe(false);
      expect(fixture.posts).toHaveLength(1);
      await form.escape();
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "does not restore a late check after navigation (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST before navigation");
      await client.eval(`(() => {
        const original = location.pathname + location.search;
        history.pushState({}, '', '/overview' + location.search);
        window.dispatchEvent(new PopStateEvent('popstate'));
        history.pushState({}, '', original);
        window.dispatchEvent(new PopStateEvent('popstate'));
        window.dispatchEvent(new PopStateEvent('popstate'));
      })()`);
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => form.inlineAlert(), "late failure is visible");
      expect(await client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`)).toBe(false);
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "serializes checks across invalidated attempts (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "first Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "first check action");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        window.__credentialChecks = [];
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__credentialChecks.push(() => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }); })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`window.__credentialChecks.length === 1`), "first check is pending");
      await form.enter(form.name, "changed draft");
      await form.submit();
      await waitFor(() => fixture.posts.length === 2, "explicit second Create POST");
      await fixture.reply(fixture.posts[1]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === true`), "second check waits for first");
      expect(await client.eval<number>(`window.__credentialChecks.length`)).toBe(1);
      await client.eval(`window.__credentialChecks[0]()`);
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === false`), "second check becomes available");
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`window.__credentialChecks.length === 2`), "explicit second check");
      await client.eval(`window.__credentialChecks[1]()`);
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes('Matching label not seen in this check.')`), "second check hint");
      expect(fixture.posts).toHaveLength(2);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true].flatMap((nativeShell) => [200, 640].map((height) => ({ nativeShell, height }))))(
    "retains earlier uncertainty across discard and edited retry success (native-shell=$nativeShell, height=$height)",
    async ({ nativeShell, height }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const discard = `${form.dialog} [data-add-credential-discard]`;
      const warningAssociated = () => client.eval<boolean>(`(() => {
        const submit = document.querySelector(${JSON.stringify(form.create)});
        const warning = document.getElementById(submit?.getAttribute('aria-describedby'));
        return Boolean(warning?.textContent?.includes('Attempt 1 may still take effect'));
      })()`);
      await form.open();
      await form.enter(form.name, "first example");
      await form.enter(form.value, "first value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "first Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => form.inlineAlert(), "first outcome remains unconfirmed");
      await client.eval(`document.querySelector(${JSON.stringify(discard)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-slot=alert-dialog-action]'))`), "discard confirmation");
      await client.eval(`document.querySelector('[data-slot=alert-dialog-action]').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => form.focused(form.name), "discard completes");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      await form.enter(form.name, "second example");
      await form.enter(form.value, "second value");
      expect(await warningAssociated()).toBe(true);
      await form.submit();
      await waitFor(() => fixture.posts.length === 2, "explicit retry POST");
      expect(await warningAssociated()).toBe(true);
      await form.enter(form.name, "later draft");
      const refreshes = fixture.refreshes;
      await fixture.reply(fixture.posts[1]!.id, 200, { handle: "fixture-handle" });
      await waitFor(() => fixture.refreshes > refreshes, "successful retry refreshes");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      expect(await warningAssociated()).toBe(true);
      expect((await form.read(form.name)) === "later draft").toBe(true);
      expect(fixture.posts).toHaveLength(2);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "shows a still-pending check after reopening (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__finishPendingCheck = () => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }; })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`typeof window.__finishPendingCheck === 'function'`), "check is pending");
      await form.escape();
      await form.open();
      expect(await client.eval<boolean>(`document.body.innerText.includes('A credential check is still running')`)).toBe(true);
      await client.eval(`window.__finishPendingCheck()`);
      await waitFor(() => client.eval<boolean>(`!document.body.innerText.includes('A credential check is still running')`), "pending warning clears on response");
      expect(await client.eval<boolean>(`document.body.innerText.includes('Attempt 1 may still take effect')`)).toBe(true);
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "keeps an unknown check warning after reopening (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? Promise.reject(new Error('Synthetic transport failure')) : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`document.body.innerText.includes('Check did not return.')`), "unknown check warning");
      expect(await client.eval<boolean>(`document.querySelector('[data-add-credential-check]')?.disabled === true`)).toBe(true);
      await form.escape();
      await form.open();
      expect(await client.eval<boolean>(`document.body.innerText.includes('Checking again could overlap recovery.')`)).toBe(true);
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "drops a credential check after the draft changes (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 640);
      const form = credentialFixtureControls(client, nativeShell);
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await form.submit();
      await waitFor(() => fixture.posts.length === 1, "initial Create POST");
      await fixture.reply(fixture.posts[0]!.id, 503, { error: "Example provider error" });
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-add-credential-check]'))`), "check action appears");
      await client.eval(`(() => {
        window.SGW_CONSOLE_TOKEN = 'synthetic-console-token';
        const original = window.fetch;
        window.fetch = (input, options) => input === '/api/state'
          ? new Promise((resolve) => { window.__resolveCredentialCheck = () => {
              const reply = new Response(JSON.stringify({ status: { daemonRunning: true }, handles: [] }),
                { status: 200, headers: { 'Content-Type': 'application/json' } });
              Object.defineProperty(reply, 'url', { value: location.origin + '/api/state' });
              resolve(reply);
            }; })
          : original(input, options);
      })()`);
      await clickElement(client, "[data-add-credential-check]");
      await waitFor(() => client.eval<boolean>(`typeof window.__resolveCredentialCheck === 'function'`), "check is pending");
      await form.enter(form.name, "changed draft");
      await client.eval(`window.__resolveCredentialCheck()`);
      await client.eval(`new Promise((resolve) => setTimeout(resolve, 0))`);
      expect(await client.eval<boolean>(`document.body.innerText.includes('Matching label')`)).toBe(false);
      expect(await form.read(form.name)).toBe("changed draft");
      expect(await form.read(form.value)).toBe("example value");
      expect(fixture.posts).toHaveLength(1);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "keeps and discards a draft with keyboard confirmation (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 200);
      const form = credentialFixtureControls(client, nativeShell);
      const discard = `${form.dialog} [data-add-credential-discard]`;
      await form.open();
      await form.enter(form.name, "example handle");
      await form.enter(form.value, "example value");
      await client.eval(`document.querySelector(${JSON.stringify(discard)}).focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`document.activeElement?.textContent === "Keep draft"`), "focus Keep draft");
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => form.focused(discard), "Escape returns to discard action");
      expect(await form.read(form.name)).toBe("example handle");
      expect(await form.read(form.value)).toBe("example value");
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-slot=alert-dialog-content]'))`), "discard confirmation");
      await client.eval(`document.querySelector('[data-slot=alert-dialog-action]').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await waitFor(() => form.focused(form.name), "discard returns focus to name");
      expect(await form.read(form.name)).toBe("");
      expect(await form.read(form.value)).toBe("");
      expect(fixture.posts).toHaveLength(0);
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each([false, true])(
    "guards Add credential same-task submits and echoed errors (native-shell=%s)",
    async (nativeShell) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, 320);
      const form = credentialFixtureControls(client, nativeShell);
      const marker = "SYNTHETIC-CREATE-" + "ZX".repeat(18);
      const value = `  \t${marker}\n\nsynthetic café \t\n`;
      const reason = "Credential helper status 17. Unlock the user keyring. " +
        Array.from({ length: 10 }, (_, index) => `Synthetic provider diagnostic ${index + 1}.`).join(" ");
      await form.open();
      await form.enter(form.name, "synthetic double submit");
      await form.enter(form.value, value);
      const beforeCommit = await client.eval<boolean>(`(() => {
        const submit = document.querySelector('${form.create}');
        submit.click();
        const enabledBeforeSecond = !submit.disabled;
        submit.click();
        return enabledBeforeSecond;
      })()`);
      expect(beforeCommit).toBe(true);
      await waitFor(() => fixture.posts.length > 0, "intercept same-task Create");
      const legacyError = `${reason} Input: ${value.trim()}`;
      await fixture.reply(fixture.posts[0]!.id, 503, { error: legacyError });
      await waitFor(() => client.eval<boolean>(`document.querySelector('[data-sonner-toast] [data-title]')
        ?.textContent === ${JSON.stringify(legacyError)}`), "unmodified legacy diagnostic");
      expect((await form.read(form.value)) === value).toBe(true);
      expect(fixture.posts).toHaveLength(1);
      expect(await client.eval<string>(`document.querySelector('${form.dialog} [role=alert]')?.textContent`)).toBe("Save unconfirmed");
      await form.escape();
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  const transportFault = process.env.SGW_TOAST_PROBE_TRANSPORT;
  const toastExposureCases = [false, true].flatMap((nativeShell) => {
    if (transportFault) {
      return [200, 640].map((height) => ({ nativeShell, height, state: "active", size: 12 }));
    }
    if (process.env.SGW_TOAST_PROBE_FALLBACK) {
      return [200, 640].flatMap((height) => ["active", "closed", "reopened"].flatMap((state) =>
        [12, 4096].map((size) => ({ nativeShell, height, state, size }))));
    }
    if (process.env.SGW_TOAST_PROBE_BOUNDARY) {
      return ["active", "reopened"].flatMap((state) =>
        [12, 100, 156, 220, 300].map((size) => ({ nativeShell, height: 640, state, size })));
    }
    return [200, 640].flatMap((height) =>
      ["active", "closed", "reopened"].map((state) => ({ nativeShell, height, state, size: 4096 })));
  });

  it.each(toastExposureCases)(
    "compares viewport and AX toast exposure (native=$nativeShell, height=$height, state=$state, size=$size)",
    async ({ nativeShell, height, state, size }) => {
      const client = await launchAddCredentialChrome();
      const fixture = await mockAddCredentialConsole(client, nativeShell, height);
      const form = credentialFixtureControls(client, nativeShell);
      const visualSample = "Example provider detail";
      const value = "Example visual sample " + "x".repeat(size);
      const fallback = !!process.env.SGW_TOAST_PROBE_FALLBACK;
      const diagnostic = transportFault === "abort" ? "Failed to fetch"
        : transportFault === "malformed" ? "HTTP 503"
        : fallback ? "Provider status 17. Unlock the user keyring."
        : "Provider status 17. Input excerpt: " + visualSample;
      await form.open();
      await form.enter(form.name, "synthetic toast exposure");
      await form.enter(form.value, value);
      await client.eval(`document.querySelector('${form.create}').click()`);
      await waitFor(() => fixture.posts.length === 1, "Create POST");
      expect(fixture.posts[0]!.body === JSON.stringify({
        name: "synthetic toast exposure", type: "api-token", allowedCommands: [], value, backend: "keychain"
      })).toBe(true);
      if (state !== "active") await form.escape();
      if (state === "reopened") {
        await form.open();
        await form.enter(form.name, "synthetic newer opening");
        await form.enter(form.value, value + "new");
      }
      if (state !== "closed") {
        await client.eval(`document.querySelector(${JSON.stringify(form.name)}).focus()`);
        expect(await form.focused(form.name)).toBe(true);
      }

      const title = "[data-sonner-toast] [data-title]";
      await client.eval(`(() => {
        const style = document.createElement("style");
        style.textContent = "* { caret-color: transparent !important; }";
        document.head.append(style);
        if (${fallback && state !== "closed"}) {
          document.querySelector('[data-slot="dialog-overlay"]').style.setProperty("backdrop-filter", "none", "important");
        }
        window.syntheticToastAt = null;
        new MutationObserver(() => {
          if (window.syntheticToastAt === null && document.querySelector('${title}')) {
            window.syntheticToastAt = performance.now();
          }
        }).observe(document.body, { subtree: true, childList: true });
      })()`);
      if (fallback && state !== "closed") {
        await waitFor(() => client.eval<boolean>(`getComputedStyle(document.querySelector('[data-slot="dialog-overlay"]')).backdropFilter === "none"`), "optional backdrop filter disabled");
      }
      const bounds = () => client.eval<{ top: number; height: number } | null>(`(() => {
        const rect = document.querySelector('${form.dialog}')?.getBoundingClientRect();
        return rect ? { top: rect.top, height: rect.height } : null;
      })()`);
      const beforeBounds = await bounds();
      const releasedAt = await client.eval<number>("performance.now()");
      const requestId = fixture.posts[0]!.id;
      if (transportFault === "abort") {
        await client.send("Fetch.failRequest", { requestId, errorReason: "Failed" });
      } else if (transportFault === "malformed") {
        await client.send("Fetch.fulfillRequest", {
          requestId,
          responseCode: 503,
          responseHeaders: [{ name: "Content-Type", value: "application/json" }],
          body: Buffer.from("SYNTHETIC-INVALID-JSON").toString("base64")
        });
      } else {
        await fixture.reply(requestId, 503, { error: diagnostic });
      }
      await waitFor(() => client.eval<boolean>(`document.querySelector('${title}')?.textContent === ${JSON.stringify(diagnostic)}`), "one immediate legacy toast");
      await delay(500);
      const { nodes } = await client.send("Accessibility.getFullAXTree") as {
        nodes: Array<{ ignored: boolean; role?: { value?: string }; name?: { value?: string }; description?: { value?: string } }>;
      };
      const scene = await client.eval<{
        toastCount: number; elapsed: number; inlineText: string | null; coveredByDialog: boolean;
        inlineUnoccluded: boolean;
        dialogBottom: number | null;
        toastAriaHidden: boolean; clip: { x: number; y: number; width: number; height: number; scale: number };
      }>(`(() => {
        const text = document.querySelector('${title}');
        const modal = document.querySelector('${form.dialog}');
        const range = document.createRange();
        range.selectNodeContents(text);
        const rect = range.getBoundingClientRect();
        const { left, top, right, bottom } = rect;
        const x = Math.max(0, Math.floor(left));
        const y = Math.max(0, Math.floor(top));
        const inline = modal?.querySelector('[role=alert]');
        const inlineRect = inline?.getBoundingClientRect();
        const inlineUnoccluded = !!inlineRect && inlineRect.top >= 0 && inlineRect.bottom <= innerHeight
          && inline.contains(document.elementFromPoint(inlineRect.x + inlineRect.width / 2, inlineRect.y + inlineRect.height / 2));
        return {
          toastCount: document.querySelectorAll('${title}').length,
          elapsed: window.syntheticToastAt - ${releasedAt},
          inlineText: inline?.textContent ?? null,
          inlineUnoccluded,
          coveredByDialog: !!modal?.contains(document.elementFromPoint((left + right) / 2, (top + bottom) / 2)),
          dialogBottom: modal?.getBoundingClientRect().bottom ?? null,
          toastAriaHidden: !!text.closest('[aria-hidden="true"]'),
          clip: { x, y, width: Math.min(innerWidth, Math.ceil(right)) - x,
            height: Math.min(innerHeight, Math.ceil(bottom)) - y, scale: 1 }
        };
      })()`);
      expect(scene.toastCount).toBe(1);
      expect(scene.elapsed).toBeLessThan(500);
      expect(scene.inlineText?.includes(visualSample) ?? false).toBe(false);
      if (state !== "closed") expect(await form.focused(form.name)).toBe(true);
      const rawAX = nodes.some((node) => !node.ignored && node.name?.value?.includes(diagnostic));
      const alertAX = nodes.some((node) => !node.ignored && node.role?.value === "alert");
      const dialogDescription = nodes.find((node) => !node.ignored && node.role?.value === "dialog")?.description?.value ?? null;
      const afterBounds = await bounds();
      if (scene.inlineText !== null) {
        expect(scene.inlineUnoccluded).toBe(true);
        expect(alertAX).toBe(true);
        expect(afterBounds).toEqual(beforeBounds);
      }
      if (state !== "closed") {
        expect(dialogDescription).toBe("The value is sent only to the local s-gw daemon and stored using the configured local backend.");
      }
      const take = async (clip?: typeof scene.clip) => {
        const result = await client.send("Page.captureScreenshot", { format: "png", ...(clip ? { clip } : {}) }) as { data: string };
        return result.data;
      };
      const visible = await take(scene.clip);
      await client.eval(`document.querySelector('${title}').style.visibility = "hidden"`);
      const textHidden = await take(scene.clip);
      await client.eval(`document.querySelector('${title}').style.removeProperty("visibility")`);
      const restored = await take(scene.clip);
      expect(restored).toBe(visible);
      const key = `${nativeShell ? "compact" : "regular"}-${height}-${state}${size === 4096 ? "" : "-" + size}`;
      const paintProof = { ...scene, beforeBounds, afterBounds, rawAX, alertAX, dialogDescription, rawPaint: visible !== textHidden };
      if (probeRoot) {
        writeFileSync(path.join(probeRoot, key + ".json"), JSON.stringify(paintProof, null, 2) + "\n");
        writeFileSync(path.join(probeRoot, key + ".png"), Buffer.from(await take(), "base64"));
        writeFileSync(path.join(probeRoot, key + "-text.png"), Buffer.from(visible, "base64"));
        writeFileSync(path.join(probeRoot, key + "-text-hidden.png"), Buffer.from(textHidden, "base64"));
      }
      if (fallback && size === 12 && state === "closed" && height === 640) {
        await waitFor(() => client.eval<boolean>(
          `!document.querySelector('${title}') || document.querySelector('[data-sonner-toast]')?.getAttribute('data-removed') === 'true'`
        ), "legacy toast expires");
        const lifetime = await client.eval<number>("performance.now() - window.syntheticToastAt");
        if (probeRoot) writeFileSync(path.join(probeRoot, key + "-lifetime.txt"), String(lifetime) + "\n");
      }
      expect(fixture.unexpected).toEqual([]);
    },
    45_000
  );

  it.each(["desktop", "native shell", "narrow web"])("keeps the queue visible and supports deliberate legacy metadata lookup on %s", async (surface) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic metadata parity passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const addCredential = (name: string) => api<{ handle: string }>("api/secrets", {
      name, type: "api-token", value: `synthetic-parity-token-${name}-1234567890`,
      injectEnv: "SGW_PARITY_TEST_TOKEN", allowedCommands: [process.execPath]
    });
    const known = await addCredential("known");
    const other = await addCredential("other");
    const knownTarget = path.join(tmpHome, "synthetic-parity-destination");
    mkdirSync(knownTarget);
    const createRequest = (index: number, matching: boolean) => api<{ id: string }>("api/requests", {
      handle: matching ? known.handle : other.handle,
      command: process.execPath, args: ["-e", String(index)],
      injectEnv: "SGW_PARITY_TEST_TOKEN", workingDir: matching ? knownTarget : tmpHome,
      agentName: "Codex", reason: matching ? "synthetic-parity-private-reason" : "synthetic unrelated request"
    });
    const expected = await createRequest(0, true);
    for (let index = 1; index < 10; index++) await createRequest(index, false);

    cdp = (await launchChrome("about:blank", true)).cdp;
    const url = new URL(surface === "native shell" ? "credentials?native-shell=1" : "credentials", running.url);
    if (surface === "narrow web") {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 720, deviceScaleFactor: 1, mobile: true });
    }
    await cdp.send("Page.navigate", { url: url.toString() });
    const credentials = 'input[placeholder="Search credentials"]';
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('${credentials}'))`), "credential search");
    await clickElement(cdp, credentials);
    await cdp.send("Input.insertText", { text: "synthetic-unrelated-credential-filter" });
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('No credentials match')"), "unrelated credential search");
    await clickElement(cdp, 'button[aria-label^="Approve Queue."]');
    const rowCount = () => cdp!.eval<number>("document.querySelectorAll('[data-review-request]').length");
    await waitFor(async () => (await rowCount()) === 10, "all ten requests are visible");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("10 pending requests");

    const summary = 'summary[data-approval-metadata-toggle]';
    const search = 'input[aria-label="Search request metadata"]';
    const clear = 'button[data-clear-approval-metadata]';
    expect(await cdp.eval<boolean>(`Boolean(document.querySelector('${summary}'))`)).toBe(true);
    await clickElement(cdp, '[data-approval-queue-search]');
    await key(cdp, "Tab", 8);
    expect(await cdp.eval<boolean>(`document.activeElement.matches('${summary}')`)).toBe(true);
    await key(cdp, "Enter");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement.matches('${search}')`)).toBe(true);

    for (const query of [known.handle.toUpperCase(), expected.id, "synthetic-parity-private-reason", "synthetic-parity-destination"]) {
      await cdp.send("Input.insertText", { text: query });
      await waitFor(async () => (await rowCount()) === 1, "explicit legacy lookup selects one request");
      expect(await cdp.eval<boolean>(`(() => {
        const query = ${JSON.stringify(query)};
        return [...document.querySelectorAll('body *')].some(node => [...node.attributes].some(attribute => attribute.value.includes(query)));
      })()`)).toBe(false);
      const ax = await cdp.send("Accessibility.getFullAXTree") as { nodes: Array<{ role?: { value: string }; name?: { value: string }; description?: { value: string } }> };
      const controls = ax.nodes.filter(({ role }) => ["DisclosureTriangle", "textbox", "button"].includes(role?.value ?? ""));
      expect(controls.some(({ name, description }) => name?.value?.includes(query) || description?.value?.includes(query))).toBe(false);
      expect(await cdp.eval<string>("document.querySelector('[data-review-request]').getAttribute('aria-label')")).toBe("Review pending request, row 1");
      await key(cdp, "Tab");
      expect(await cdp.eval<boolean>(`document.activeElement.matches('${clear}')`)).toBe(true);
      await key(cdp, "Enter");
      await waitFor(async () => (await rowCount()) === 10, "clear restores the complete queue");
      expect(await cdp.eval<boolean>(`document.activeElement.matches('${search}') && document.activeElement.value === ''`)).toBe(true);
    }
    await cdp.send("Input.insertText", { text: "synthetic-unknown-request-metadata" });
    await waitFor(async () => (await rowCount()) === 0, "explicit metadata search reports no match");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("10 pending requests");
    await key(cdp, "Tab", 8);
    await key(cdp, "Enter");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement.matches('${clear}')`)).toBe(true);
    await key(cdp, "Enter");
    await waitFor(async () => (await rowCount()) === 10, "collapsed metadata search can still be cleared");
    expect(await cdp.eval<boolean>("document.activeElement.matches('[data-approval-queue-search]')")).toBe(true);
    await key(cdp, "Tab", 8);
    await key(cdp, "Enter");
    await key(cdp, "Tab");
    await cdp.send("Input.insertText", { text: known.handle });
    await waitFor(async () => (await rowCount()) === 1, "known handle isolates the expected row");
    await clickElement(cdp, reviewAt(0));
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${expected.id}"]'))`), "metadata lookup opens the exact Review");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement.matches('[data-review-request]')"), "Escape returns to Review");
    expect((await api<{ pendingRequests: unknown[] }>("api/state")).pendingRequests).toHaveLength(10);
  }, 45_000);

  it.each(["desktop", "narrow web"])("shows ten pending requests with direct Approve and Deny on %s without expanding anything", async (surface) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic direct queue passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic direct queue", type: "api-token", value: "synthetic-direct-queue-value-1234567890",
      injectEnv: "SGW_DIRECT_QUEUE_TOKEN", allowedCommands: [process.execPath]
    });
    const ids: string[] = [];
    for (let index = 0; index < 10; index++) {
      const created = await api<{ id: string; state: string }>("api/requests", {
        handle: credential.handle, command: process.execPath, args: [`direct-target-${index}`],
        injectEnv: "SGW_DIRECT_QUEUE_TOKEN", agentName: "Codex", reason: `synthetic direct queue ${index}`
      });
      expect(created.state).toBe("pending");
      ids.push(created.id);
    }
    const stateOf = async (index: number) =>
      (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.find((item) => item.id === ids[index])?.state;
    // rows carry no request IDs, so find each one by the target text it shows
    const rowAction = (index: number, action: "approve" | "deny") => `(() => {
      const row = [...document.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('direct-target-${index}'));
      return row ? row.querySelector('[data-row-${action}]') : null;
    })()`;
    const clickRow = async (index: number, action: "approve" | "deny") => {
      const point = await cdp!.eval<{ x: number; y: number }>(`(() => {
        const button = ${rowAction(index, action)};
        button.scrollIntoView({ block: "center", inline: "nearest" });
        const r = button.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      })()`);
      await cdp!.send("Input.dispatchMouseEvent", { type: "mousePressed", ...point, button: "left", clickCount: 1 });
      await cdp!.send("Input.dispatchMouseEvent", { type: "mouseReleased", ...point, button: "left", clickCount: 1 });
    };

    const launched = await launchChrome("about:blank", true);
    cdp = launched.cdp;
    if (surface === "narrow web") {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 720, deviceScaleFactor: 1, mobile: true });
    }
    await cdp.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>("document.querySelectorAll('[data-row-approve]').length === 10"), "ten direct Approve buttons");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("10 pending requests");

    // Every pending row carries its own enabled Approve and Deny, reachable by scrolling only.
    const reachable = await cdp.eval<boolean[]>(`Array.from({ length: 10 }, (_, index) => {
      const row = [...document.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('direct-target-' + index));
      const buttons = row ? [row.querySelector('[data-row-approve]'), row.querySelector('[data-row-deny]')] : [];
      return buttons.length === 2 && buttons.every((button) => {
        if (!button || button.disabled) return false;
        button.scrollIntoView({ block: "center", inline: "nearest" });
        const r = button.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && button.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
      });
    })`);
    expect(reachable).toEqual(Array(10).fill(true));
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))")).toBe(false);

    await clickRow(0, "approve");
    await waitFor(async () => (await stateOf(0)) === "approved", "row Approve approves only that request");
    await waitFor(() => cdp!.eval<boolean>(`!${rowAction(0, "approve")} && document.querySelectorAll('[data-row-approve]:not(:disabled)').length === 9`), "approved row leaves the pending actions");

    await clickRow(1, "deny");
    await waitFor(async () => (await stateOf(1)) === "denied", "row Deny denies only that request");
    await waitFor(() => cdp!.eval<boolean>("document.querySelectorAll('[data-row-approve]:not(:disabled)').length === 8"), "denied row leaves the pending actions");

    // Another surface denies a request the page still shows as pending; the row Approve must be rechecked and refused.
    await api(`api/requests/${encodeURIComponent(ids[2])}/deny`, {});
    await clickRow(2, "approve");
    await waitFor(() => cdp!.eval<boolean>(`!${rowAction(2, "approve")}`), "stale row clears after the refused decision");
    const after = await api<{ pendingRequests: Array<{ id: string }> }>("api/state");
    expect(await stateOf(2)).toBe("denied");
    expect(after.pendingRequests.map((item) => item.id).sort()).toEqual(ids.slice(3).sort());
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))")).toBe(false);
    expect(launched.approvePostCount()).toBe(2);
  }, 45_000);

  it("bulk approves once per selected request and reports approved, settled, failed and unknown outcomes", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic bulk queue passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic bulk queue", type: "api-token", value: "synthetic-bulk-queue-value-1234567890",
      injectEnv: "SGW_BULK_QUEUE_TOKEN", allowedCommands: [process.execPath]
    });
    const ids: string[] = [];
    for (let index = 0; index < 5; index++) {
      const created = await api<{ id: string; state: string }>("api/requests", {
        handle: credential.handle, command: process.execPath, args: [`bulk-target-${index}`],
        injectEnv: "SGW_BULK_QUEUE_TOKEN", agentName: "Codex", reason: `synthetic bulk queue ${index}`
      });
      expect(created.state).toBe("pending");
      ids.push(created.id);
    }
    const stateOf = async (index: number) =>
      (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.find((item) => item.id === ids[index])?.state;

    const launched = await launchChrome("about:blank", true);
    cdp = launched.cdp;
    const client = cdp;
    const posts: Array<{ id: string; action: string; body: unknown }> = [];
    client.on((message) => {
      if (message.method !== "Network.requestWillBeSent") return;
      const request = message.params?.request as { method: string; url: string; postData?: string };
      const hit = /\/api\/requests\/([^/]+)\/([a-z-]+)$/.exec(new URL(request.url).pathname);
      if (request.method === "POST" && hit) posts.push({ id: decodeURIComponent(hit[1]), action: hit[2], body: JSON.parse(request.postData || "null") });
    });
    // Row 1 is denied by another surface while its approve is in flight, row 2 gets a server
    // error and row 3's connection drops before any response.
    await client.send("Fetch.enable", { patterns: [{ urlPattern: "*/api/requests/*", requestStage: "Request" }] });
    client.on((message) => {
      if (message.method !== "Fetch.requestPaused") return;
      const params = message.params as { requestId: string; request: { url: string } };
      const url = params.request.url;
      void (async () => {
        if (url.includes(encodeURIComponent(ids[1]))) {
          await api(`api/requests/${encodeURIComponent(ids[1])}/deny`, {});
          await client.send("Fetch.continueRequest", { requestId: params.requestId });
          return;
        }
        if (url.includes(encodeURIComponent(ids[2]))) {
          await client.send("Fetch.fulfillRequest", {
            requestId: params.requestId, responseCode: 500,
            responseHeaders: [{ name: "Content-Type", value: "application/json" }],
            body: Buffer.from(JSON.stringify({ error: "Synthetic store write failed." })).toString("base64")
          });
          return;
        }
        if (url.includes(encodeURIComponent(ids[3]))) {
          await client.send("Fetch.failRequest", { requestId: params.requestId, errorReason: "ConnectionReset" });
          return;
        }
        await client.send("Fetch.continueRequest", { requestId: params.requestId });
      })();
    });

    const rowBox = (index: number) => `(() => {
      const row = [...document.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes('bulk-target-${index}'));
      return row ? row.querySelector('[data-bulk-select]') : null;
    })()`;
    const mouseClick = async (expr: string) => {
      const point = await client.eval<{ x: number; y: number }>(`(() => {
        const node = ${expr};
        node.scrollIntoView({ block: "center", inline: "nearest" });
        const r = node.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
      })()`);
      await client.send("Input.dispatchMouseEvent", { type: "mousePressed", ...point, button: "left", clickCount: 1 });
      await client.send("Input.dispatchMouseEvent", { type: "mouseReleased", ...point, button: "left", clickCount: 1 });
    };

    await client.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-row-approve]').length === 5"), "five pending rows");
    // the default queue is unchanged until selection is turned on
    expect(await client.eval<boolean>("!document.querySelector('[data-bulk-select], [data-bulk-toolbar]')")).toBe(true);
    await mouseClick("document.querySelector('[data-bulk-mode]')");
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-bulk-select]').length === 5"), "five selectable rows");
    expect(await client.eval<boolean>("[...document.querySelectorAll('[data-bulk-select]')].every((box) => !box.checked)")).toBe(true);
    expect(await client.eval<string>("document.querySelector('[data-bulk-count]').textContent")).toBe("No requests selected");
    expect(await client.eval<boolean>("document.querySelector('[data-bulk-approve]').disabled && document.querySelector('[data-bulk-deny]').disabled")).toBe(true);

    await mouseClick("document.querySelector('[data-bulk-select-all]')");
    await waitFor(async () => (await client.eval<string>("document.querySelector('[data-bulk-count]').textContent")) === "5 of 5 pending selected", "select all visible");
    await mouseClick(rowBox(4));
    await waitFor(async () => (await client.eval<string>("document.querySelector('[data-bulk-count]').textContent")) === "4 of 5 pending selected", "row 4 unselected");
    expect(await client.eval<boolean>("document.querySelector('[data-bulk-select-all]').indeterminate")).toBe(true);
    // the checkbox cell must not open the review sheet
    expect(await client.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))")).toBe(false);
    expect(await client.eval<string>("document.querySelector('[data-bulk-approve]').textContent")).toContain("Approve once (4)");
    // Always allow and timed grants are not offered in bulk
    expect(await client.eval<string>("document.querySelector('[data-bulk-toolbar]').textContent")).not.toMatch(/Always|minutes|hour|session/i);

    await mouseClick("document.querySelector('[data-bulk-approve]')");
    // the dialog zooms in, so wait for it to settle before aiming the click
    const dialogSettled = "(() => { const d = document.querySelector('[role=alertdialog]'); return Boolean(d && document.querySelector('[data-bulk-confirm]') && d.getAnimations().length === 0); })()";
    await waitFor(() => client.eval<boolean>(dialogSettled), "bulk confirm dialog");
    expect(posts).toHaveLength(0);
    await client.eval("document.querySelector('[data-bulk-confirm]').focus()");
    await key(client, "Enter");
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-bulk-outcome]').length === 4 && !document.querySelector('[data-bulk-approve] .animate-spin')"), "four bulk outcomes");

    const outcomes = await client.eval<Array<{ id: string; kind: string; text: string }>>(`[...document.querySelectorAll('[data-bulk-outcome]')].map((li) => ({ id: li.dataset.bulkOutcomeId, kind: li.dataset.bulkOutcome, text: li.textContent }))`);
    const outcomeOf = (index: number) => outcomes.find((item) => item.id === ids[index]);
    expect([0, 1, 2, 3].map((index) => outcomeOf(index)?.kind)).toEqual(["approved", "settled", "failed", "unknown"]);
    expect(outcomeOf(1)?.text).toContain("Already denied");
    expect(outcomeOf(2)?.text).toContain("Synthetic store write failed.");
    expect(await client.eval<string>("document.querySelector('[data-bulk-outcomes]').textContent")).toContain("1 approved, 1 already settled, 1 failed, 1 unknown");

    expect(await stateOf(0)).toBe("approved");
    expect(await stateOf(1)).toBe("denied");
    expect(await stateOf(2)).toBe("pending");
    expect(await stateOf(3)).toBe("pending");
    expect(await stateOf(4)).toBe("pending");
    // one call per selected request, each the same one-time approve the row button sends
    expect(posts.map((post) => post.id).sort()).toEqual(ids.slice(0, 4).sort());
    for (const post of posts) {
      expect(post.action).toBe("approve");
      expect(post.body).toEqual({ mode: "per-transaction", agentScope: "same-agent" });
    }
    expect(await client.eval<string>("document.querySelector('[data-bulk-count]').textContent")).toBe("No requests selected");

    // Nothing uncertain is retried, even across a refresh, and the row buttons still work.
    await delay(5_500);
    expect(posts).toHaveLength(4);
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-row-approve]').length === 3"), "three rows still pending");

    await mouseClick(rowBox(4));
    await mouseClick("document.querySelector('[data-bulk-deny]')");

    await waitFor(() => client.eval<boolean>(dialogSettled), "bulk deny confirm");
    await client.eval("document.querySelector('[data-bulk-confirm]').focus()");
    await key(client, "Enter");
    await waitFor(async () => (await stateOf(4)) === "denied", "bulk deny denies the selected request");
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-bulk-outcome=denied]').length === 1"), "denied outcome");
    expect(posts.slice(4).map((post) => [post.id, post.action])).toEqual([[ids[4], "deny"]]);
  }, 60_000);

  it.each(["pointer", "touch", "keyboard"])("reaches and submits both 320 by 640 approval decisions by %s", async (input) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic phone approval passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic phone review", type: "api-token", value: "synthetic-phone-review-value-1234567890",
      injectEnv: "SGW_PHONE_TEST_TOKEN", allowedCommands: [process.execPath]
    });
    const longAgent = `PhoneAgent${"x".repeat(800)}`;
    const createRequest = (agentName: string, index: string) => api<{ id: string; action: unknown }>("api/requests", {
      handle: credential.handle, command: process.execPath, args: ["-e", index],
      injectEnv: "SGW_PHONE_TEST_TOKEN", workingDir: tmpHome, agentName
    });
    const approved = await createRequest(longAgent, "0");
    const denied = await createRequest("PhoneAgent", "1");
    const readQueue = () => api<{
      pendingRequests: Array<{ id: string }>;
      requests: Array<{ id: string; state: string; action: unknown }>;
      approvalGrants: unknown[];
      approvalPolicyRules: unknown[];
    }>("api/state");
    const pending = (await readQueue()).pendingRequests;
    cdp = (await launchChrome("about:blank", true)).cdp;
    const client = cdp;
    const posts: Array<{ path: string; body: unknown }> = [];
    client.on((message) => {
      if (message.method !== "Network.requestWillBeSent") return;
      const request = message.params?.request as { method: string; url: string; postData?: string };
      const pathname = new URL(request.url).pathname;
      if (request.method === "POST" && /^\/api\/requests\/[^/]+\//.test(pathname)) {
        posts.push({ path: pathname, body: JSON.parse(request.postData || "null") });
      }
    });
    await client.send("Emulation.setDeviceMetricsOverride", { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
    if (input === "touch") await client.send("Emulation.setTouchEmulationEnabled", { enabled: true });
    await client.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-review-request]').length === 2"), "phone queue");

    const sheet = '[data-slot="sheet-content"]';
    const buttonAt = (index: number) => `${sheet} [data-slot="sheet-footer"] > button:nth-child(${index})`;
    const hitPoint = (selector: string) => client.eval<{ x: number; y: number } | null>(`(() => {
      const node = document.querySelector(${JSON.stringify(selector)});
      const rect = node?.getBoundingClientRect();
      if (!rect) return null;
      const x = Math.round(rect.left + rect.width / 2);
      const y = Math.round(rect.top + rect.height / 2);
      return node.contains(document.elementFromPoint(x, y)) ? { x, y } : null;
    })()`);
    // A target can stay at the same position while its fling is still live. Wait for its
    // scrollend, but do not let a removed scroller block every later tap.
    if (input === "touch") await client.eval(`(() => {
      const touch = window.__phoneTouch = { active: new Set(), history: [], tap: null };
      const ids = new WeakMap();
      let nextId = 0;
      const describe = (target) => {
        if (!ids.has(target)) ids.set(target, ++nextId);
        return { id: ids.get(target), name: target === document ? "document" : "element",
          slot: target instanceof Element && target.getAttribute("data-slot") === "sheet-content" ? "sheet-content" : null,
          connected: target.isConnected };
      };
      touch.blocked = () => [...touch.active].some((target) => target.isConnected);
      touch.snapshot = () => ({ active: [...touch.active].map(describe), history: touch.history });
      for (const type of ["scroll", "scrollend"]) document.addEventListener(type, (event) => {
        if (type === "scroll") touch.active.add(event.target);
        else touch.active.delete(event.target);
        touch.history.push({ type, ...describe(event.target) });
        if (touch.history.length > 80) touch.history.shift();
      }, true);
      document.addEventListener("touchend", () => { if (touch.tap) touch.tap.touchends++; }, true);
      document.addEventListener("click", (event) => {
        const tap = touch.tap;
        if (!tap) return;
        const node = event.target instanceof Element ? event.target : null;
        if (node?.closest(tap.selector)) tap.clicks++;
        else tap.missed.push("other target");
      }, true);
    })()`);
    const waitForScrollEnd = (label: string) => waitForTouch(
      () => client.eval<boolean>("!window.__phoneTouch.blocked()"), label, 12_000,
      () => client.eval("window.__phoneTouch.snapshot()")
    );
    const steadyPoint = async (selector: string) => {
      await waitForScrollEnd(`scrolling to end before tapping ${selector}`);
      let point: { x: number; y: number } | null = null;
      await waitForTouch(async () => {
        const prev = point;
        point = await hitPoint(selector);
        if (!point || !prev || point.x !== prev.x || point.y !== prev.y) return false;
        return client.eval<boolean>("!window.__phoneTouch.blocked()");
      }, `steady tap target ${selector}`, 12_000, () => client.eval("window.__phoneTouch.snapshot()"));
      return point as unknown as { x: number; y: number };
    };
    type TapRecord = { touchends: number; clicks: number; missed: string[] };
    const tapRecord = () => client.eval<TapRecord>("window.__phoneTouch.tap");
    // Footer targets like Allow for are toggles, so tap again only when the page saw no click at
    // all; once the target got its click, wait for the effect instead of undoing it.
    const tap = async (selector: string, done: () => Promise<boolean>) => {
      await client.eval(`window.__phoneTouch.tap = { selector: ${JSON.stringify(selector)}, touchends: 0, clicks: 0, missed: [] }`);
      await runTouchTap({
        steadyPoint: () => steadyPoint(selector),
        tapRecord,
        dispatch: async (point) => {
          await client.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
          await client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        },
        waitClick: () => waitForTouch(async () => (await tapRecord()).clicks > 0, `click from tapping ${selector}`, 3000),
        waitEffect: () => waitForTouch(done, `touch effect for ${selector}`)
      });
    };
    const open = async (review: string, id: string) => {
      await client.eval(`document.querySelector(${JSON.stringify(review)}).scrollIntoView({ block: 'center' })`);
      if (input === "keyboard") {
        await client.eval("document.querySelector('[data-approval-queue-search]').focus()");
        // the bulk Select toggle sits between the search box and the first row
        await key(client, "Tab");
        expect(await client.eval<boolean>("document.activeElement.matches('[data-bulk-mode]')")).toBe(true);
        await key(client, "Tab");
        // each pending row also has direct Approve and Deny after its Review
        if (review === reviewAt(1)) for (let step = 0; step < 3; step++) await key(client, "Tab");
        expect(await client.eval<boolean>(`document.activeElement.matches(${JSON.stringify(review)})`)).toBe(true);
        await key(client, "Enter");
      } else if (input === "touch") await tap(review, () => client.eval<boolean>(`Boolean(document.querySelector('[data-approve="${id}"]'))`));
      else await clickElement(client, review);
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[data-approve="${id}"]'))`), "exact phone request opened");
    };
    const activateFooter = async (selector: string, done: () => Promise<boolean>) => {
      if (input === "keyboard") {
        await tabToDialogControl(client, selector);
        await waitFor(() => hitPoint(selector), "keyboard scrolls the focused decision into view");
        await key(client, "Enter");
        return;
      }
      const x = await client.eval<number>(`document.querySelector(${JSON.stringify(sheet)}).getBoundingClientRect().left + 8`);
      for (let step = 0; step < 6 && !(await hitPoint(selector)); step++) {
        if (input === "touch") {
          await client.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y: 580 }] });
          for (const y of [530, 470, 400, 330, 250, 170, 100]) {
            await client.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x, y }] });
            await delay(20);
          }
          await client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        } else {
          await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", x, y: 520, deltaY: 550, deltaX: 0 });
        }
        await delay(120);
      }
      expect(await hitPoint(selector)).not.toBeNull();
      expect(await client.eval<number>(`document.querySelector(${JSON.stringify(sheet)}).scrollTop`)).toBeGreaterThan(0);
      if (input === "touch") await tap(selector, done);
      else await clickElement(client, selector);
    };

    let detachedScrollId = 0;
    if (input === "touch") {
      const detached = await client.eval<{ id: number; blocked: boolean; connected: boolean; sawEnd: boolean }>(`new Promise((resolve) => {
        const scroller = document.createElement("div");
        scroller.style.cssText = "position:fixed;width:20px;height:20px;overflow:auto;top:0;left:0";
        scroller.innerHTML = "<div style=height:200px></div>";
        document.body.appendChild(scroller);
        scroller.addEventListener("scroll", () => {
          scroller.remove();
          setTimeout(() => {
            const state = window.__phoneTouch.snapshot();
            const id = state.active.find((target) => !target.connected)?.id;
            resolve({ id, blocked: window.__phoneTouch.blocked(), connected: scroller.isConnected,
              sawEnd: state.history.some((event) => event.id === id && event.type === "scrollend") });
          }, 250);
        }, { once: true });
        scroller.scrollTop = 100;
      })`);
      expect(detached).toEqual({ id: expect.any(Number), blocked: false, connected: false, sawEnd: false });
      detachedScrollId = detached.id;
      await waitForScrollEnd("detached scroller does not block a tap");

      const connected = await client.eval<{ active: boolean; unrelatedEnd: boolean; ended: boolean }>(`(() => {
        const scroller = document.createElement("div");
        const other = document.createElement("div");
        document.body.append(scroller, other);
        scroller.dispatchEvent(new Event("scroll"));
        const active = window.__phoneTouch.blocked();
        other.dispatchEvent(new Event("scrollend"));
        const unrelatedEnd = window.__phoneTouch.blocked();
        scroller.dispatchEvent(new Event("scrollend"));
        const ended = window.__phoneTouch.blocked();
        scroller.remove();
        other.remove();
        return { active, unrelatedEnd, ended };
      })()`);
      expect(connected).toEqual({ active: true, unrelatedEnd: true, ended: false });
    }

    await open(reviewAt(pending.findIndex((item) => item.id === approved.id)), approved.id);
    const geometry = await client.eval<{ top: number; height: number; scrollHeight: number; horizontal: boolean; footerBelow: boolean; overflow: string }>(`(() => {
      const sheet = document.querySelector('[data-slot="sheet-content"]');
      return { top: sheet.scrollTop, height: sheet.clientHeight, scrollHeight: sheet.scrollHeight,
        horizontal: sheet.scrollWidth > sheet.clientWidth, footerBelow: sheet.querySelector('[data-approve]').getBoundingClientRect().top > innerHeight,
        overflow: getComputedStyle(sheet).overflowY };
    })()`);
    expect(geometry).toMatchObject({ top: 0, height: 640, horizontal: false, footerBelow: true, overflow: "auto" });
    expect(geometry.scrollHeight).toBeGreaterThan(640);
    expect(await client.eval<string>(`document.querySelector(${JSON.stringify(sheet)}).innerText`)).toContain(longAgent);
    await waitFor(() => client.eval<boolean>("document.activeElement.matches('[data-slot=sheet-title]')"), "Review starts at its title");
    const choices = '[data-slot="popover-content"] button';
    const postsSent = (before: number) => async () => posts.length > before;
    await activateFooter(buttonAt(2), () => client.eval<boolean>(`document.querySelectorAll(${JSON.stringify(choices)}).length === 5`));
    await waitFor(() => client.eval<boolean>(`document.querySelectorAll(${JSON.stringify(choices)}).length === 5`), "phone scoped choices");
    expect(await client.eval<string[]>(`Array.from(document.querySelectorAll(${JSON.stringify(choices)}), button => button.textContent.trim())`)).toEqual([
      "15 minutes", "1 hour", "1 day", "Current login session", "Always allow this request scope"
    ]);
    for (const index of [1, 2, 3, 4, 6]) {
      await waitFor(() => hitPoint(`${choices}:nth-child(${index})`), "phone choice is in the viewport", 3000);
    }
    await key(client, "Escape");
    await waitFor(() => client.eval<boolean>(`!document.querySelector(${JSON.stringify(choices)})`), "Escape closes only the choices");
    if (input === "keyboard") {
      await waitFor(() => client.eval<boolean>(`document.activeElement.matches(${JSON.stringify(buttonAt(2))})`), "keyboard focus returns to Allow for");
    }
    expect(posts).toEqual([]);
    await activateFooter(buttonAt(1), postsSent(posts.length));
    await waitFor(async () => (await readQueue()).requests.some((item) => item.id === approved.id && item.state === "approved"), "phone approval persisted");
    await waitFor(() => client.eval<boolean>("document.querySelectorAll('[data-pending-review-cell]').length === 1 && !document.querySelector('[role=dialog]')"), "remaining phone Review");
    expect((await readQueue()).pendingRequests.map(({ id }) => id)).toEqual([denied.id]);

    await open(reviewAt(0), denied.id);
    if (input === "touch") {
      expect(await client.eval<boolean>(`window.__phoneTouch.snapshot().active.some((target) => target.id === ${detachedScrollId} && !target.connected)`)).toBe(true);
    }
    expect(await hitPoint(buttonAt(3))).toBeNull();
    await activateFooter(buttonAt(3), postsSent(posts.length));
    await waitFor(async () => (await readQueue()).requests.some((item) => item.id === denied.id && item.state === "denied"), "phone denial persisted");
    const result = await readQueue();
    expect(result.pendingRequests).toEqual([]);
    expect(result.requests.find((item) => item.id === approved.id)?.action).toEqual(approved.action);
    expect(result.requests.find((item) => item.id === denied.id)?.action).toEqual(denied.action);
    expect(result.approvalGrants).toEqual([]);
    expect(result.approvalPolicyRules).toEqual([]);
    expect(posts).toEqual([
      { path: `/api/requests/${approved.id}/approve`, body: { mode: "per-transaction", agentScope: "same-agent" } },
      { path: `/api/requests/${denied.id}/deny`, body: {} }
    ]);
    if (input === "touch") {
      const trace = sanitizeScrollDiagnostics(await client.eval("window.__phoneTouch.snapshot()"));
      process.stderr.write(`touch trace: ${JSON.stringify(trace)}\n`);
      const history = await client.eval<Array<{ type: string; id: number; connected: boolean }>>(`(() => {
        for (let i = 0; i < 50; i++) {
          document.dispatchEvent(new Event("scroll"));
          document.dispatchEvent(new Event("scrollend"));
        }
        return window.__phoneTouch.snapshot().history;
      })()`);
      expect(history).toHaveLength(80);
      expect(history.at(-1)).toMatchObject({ type: "scrollend", connected: true });
      expect(history.at(-1)?.id).toBe(history.at(-2)?.id);
    }
  }, 45_000);

  it.each(["wheel", "touch", "keyboard"])("keeps the named Allow for choices reachable at 320 by 200 by %s", async (input) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic short approval menu passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const secret = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic short approval menu", type: "api-token", value: "synthetic-short-menu-value-1234567890",
      injectEnv: "SGW_SHORT_MENU_TEST", allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; action: unknown }>("api/requests", {
      handle: secret.handle, command: process.execPath, args: ["-e", "0"],
      injectEnv: "SGW_SHORT_MENU_TEST", workingDir: tmpHome, agentName: "Codex"
    });
    cdp = (await launchChrome("about:blank", true)).cdp;
    const client = cdp;
    const posts: Array<{ path: string; body: unknown }> = [];
    client.on((message) => {
      if (message.method !== "Network.requestWillBeSent") return;
      const req = message.params?.request as { method: string; url: string; postData?: string };
      const pathname = new URL(req.url).pathname;
      if (req.method === "POST" && pathname.startsWith("/api/requests/")) {
        posts.push({ path: pathname, body: JSON.parse(req.postData || "null") });
      }
    });
    const resize = (height: number) => client.send("Emulation.setDeviceMetricsOverride", { width: 320, height, deviceScaleFactor: 1, mobile: true });
    await resize(640);
    if (input === "touch") await client.send("Emulation.setTouchEmulationEnabled", { enabled: true });
    await client.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    const review = reviewAt(0);
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${review}'))`), "short viewport queue");
    await client.eval(`document.querySelector('${review}').focus()`);
    await key(client, "Enter");
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${request.id}"]'))`), "exact Review request");
    const trigger = '[data-slot="sheet-footer"] [data-slot="popover-trigger"]';
    const panel = '[data-slot="popover-content"]';
    const choices = `${panel} button`;
    const choiceLabels = ["15 minutes", "1 hour", "1 day", "Current login session", "Always allow this request scope"];
    await tabToDialogControl(client, trigger);
    await key(client, "Enter");
    await waitFor(() => client.eval<boolean>(`document.querySelectorAll(${JSON.stringify(choices)}).length === 5`), "Allow for choices open");

    const ax = await client.send("Accessibility.getFullAXTree") as { nodes: Array<{ role?: { value: string }; name?: { value: string } }> };
    expect.soft(ax.nodes.some((node) => node.role?.value === "dialog" && node.name?.value === "Allow for")).toBe(true);
    expect(await client.eval<string[]>(`Array.from(document.querySelectorAll(${JSON.stringify(choices)}), button => button.textContent.trim())`)).toEqual(choiceLabels);
    await resize(200);
    const readViewport = () => client.eval<{ bottom: number; top: number; height: number; clientHeight: number; scrollHeight: number; available: string; visualHeight: number }>(`(() => {
      const panel = document.querySelector(${JSON.stringify(panel)});
      const rect = panel.getBoundingClientRect();
      return { top: rect.top, bottom: rect.bottom, height: innerHeight, clientHeight: panel.clientHeight, scrollHeight: panel.scrollHeight,
        available: getComputedStyle(panel).getPropertyValue('--radix-popover-content-available-height'), visualHeight: visualViewport.height };
    })()`);
    const fits = (box: Awaited<ReturnType<typeof readViewport>>) => box.height === 200 && box.top >= 0 && box.bottom <= 200 && box.scrollHeight > box.clientHeight;
    try {
      await waitFor(async () => fits(await readViewport()), "the open menu fits after the viewport shrinks", 2000);
    } catch {
      const box = await readViewport();
      expect.soft(fits(box), JSON.stringify(box)).toBe(true);
    }
    await waitFor(() => client.eval<boolean>(`(() => {
      const first = document.querySelector(${JSON.stringify(choices)});
      const rect = first.getBoundingClientRect();
      return document.activeElement === first && first.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    })()`), "the open menu retains a visible focused choice after resize", 2500);

    await key(client, "Escape");
    await waitFor(() => client.eval<boolean>(`!document.querySelector(${JSON.stringify(panel)}) && document.activeElement.matches(${JSON.stringify(trigger)})`), "Escape returns to Allow for in the open Review");
    expect(posts).toEqual([]);
    if (input === "wheel") {
      await key(client, "Escape");
      await waitFor(() => client.eval<boolean>(`!document.querySelector('[data-slot="sheet-content"]') && document.activeElement.matches('${review}')`), "Escape restores Review in the short queue");
      await key(client, "Enter");
      await waitFor(() => client.eval<boolean>(`document.activeElement.matches('[data-slot="sheet-title"]') && Boolean(document.querySelector('[data-approve="${request.id}"]'))`), "fresh Review opens at 320 by 200");
      await tabToDialogControl(client, trigger);
    }
    const selector = (index: number) => `${choices}:nth-of-type(${index + 1})`;
    const hitPoint = (target: string) => client.eval<{ x: number; y: number } | null>(`(() => {
      const node = document.querySelector(${JSON.stringify(target)});
      const rect = node.getBoundingClientRect();
      const x = Math.round(rect.left + rect.width / 2);
      const y = Math.round(rect.top + rect.height / 2);
      return node.contains(document.elementFromPoint(x, y)) ? { x, y } : null;
    })()`);
    await waitFor(() => hitPoint(trigger), "Allow for trigger remains reachable after resize");
    if (input === "touch") {
      const point = await hitPoint(trigger);
      await client.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
      await client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    } else if (input === "wheel") await clickElement(client, trigger);
    else await key(client, "Enter");
    await waitFor(() => client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(choices)})`), "first choice receives focus on reopening");

    let endpoint = "approve";
    let body: Record<string, unknown>;
    if (input === "keyboard") {
      for (const [index, label] of choiceLabels.entries()) {
        if (index > 0) await key(client, "Tab");
        expect(await client.eval<string>("document.activeElement.textContent.trim()")).toBe(label);
        await waitFor(() => hitPoint(selector(index)), `focused choice is in view: ${label}`, 2500);
      }
      await key(client, "Tab", 8);
      expect(await client.eval<string>("document.activeElement.textContent.trim()")).toBe("Current login session");
      await key(client, "Enter");
      body = { mode: "login-session", agentScope: "same-agent" };
    } else {
      const index = input === "touch" ? 4 : 2;
      const target = selector(index);
      expect(await hitPoint(selector(4))).toBeNull();
      const box = await client.eval<{ x: number; top: number; bottom: number }>(`(() => {
        const rect = document.querySelector(${JSON.stringify(panel)}).getBoundingClientRect();
        return { x: Math.round(rect.left + rect.width / 2), top: Math.ceil(rect.top + 6), bottom: Math.floor(rect.bottom - 6) };
      })()`);
      if (input === "touch") {
        for (let attempt = 0; attempt < 6 && !(await hitPoint(target)); attempt++) {
          await client.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: box.x, y: box.bottom }] });
          for (const part of [0.2, 0.4, 0.6, 0.8, 1]) {
            const y = Math.round(box.bottom - part * (box.bottom - box.top));
            await client.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: box.x, y }] });
            await delay(20);
          }
          await client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
          await delay(160);
        }
        const point = await hitPoint(target);
        expect(point).not.toBeNull();
        await client.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
        await client.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
        endpoint = "approve-policy";
        body = {};
      } else {
        const y = Math.round((box.bottom + box.top) / 2);
        await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: box.x, y, deltaY: 250, deltaX: 0 });
        await waitFor(() => hitPoint(selector(4)), "wheel scroll reaches the last choice", 2500);
        if (!(await hitPoint(target))) {
          const movement = await client.eval<number>(`(() => {
            const rect = document.querySelector(${JSON.stringify(target)}).getBoundingClientRect();
            return Math.round(rect.top + rect.height / 2 - ${y});
          })()`);
          await client.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: box.x, y, deltaY: movement, deltaX: 0 });
        }
        await waitFor(() => hitPoint(target), "wheel brings timed choice into view", 2500);
        await clickElement(client, target);
        body = { mode: "timed-session", durationMs: 24 * 60 * 60 * 1000, agentScope: "same-agent" };
      }
    }

    const state = () => api<{ requests: Array<{ id: string; state: string; action: unknown }>; approvalGrants: unknown[]; approvalPolicyRules: unknown[] }>("api/state");
    await waitFor(async () => (await state()).requests.find((row) => row.id === request.id)?.state === "approved", "short viewport selection persisted");
    const result = await state();
    expect(posts).toEqual([{ path: `/api/requests/${request.id}/${endpoint}`, body }]);
    expect(result.requests.find((row) => row.id === request.id)?.action).toEqual(request.action);
    expect(result.approvalGrants).toHaveLength(input === "touch" ? 0 : 1);
    expect(result.approvalPolicyRules).toHaveLength(input === "touch" ? 1 : 0);
    if (input === "touch") {
      expect(result.approvalPolicyRules[0]).toMatchObject({ decision: "allow", conditions: { handles: [secret.handle], agents: ["codex"], actionKinds: ["env_command"] } });
    } else {
      expect(result.approvalGrants[0]).toMatchObject({ handle: secret.handle, mode: body.mode, agentScope: "same-agent", agentName: "Codex" });
    }
  }, 45_000);

  it.each(["desktop", "mobile"].flatMap(viewport =>
    ["wrap", "durable resize", "login resize"].map(journey => ({ viewport, journey }))
  ))("keeps the focused Allow for option visible during $journey on $viewport", async ({ viewport, journey }) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval menu focus passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const { handle } = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic approval menu focus", type: "api-token", value: "synthetic-menu-focus-value-1234567890",
      injectEnv: "SGW_MENU_FOCUS_TEST", allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string }>("api/requests", {
      handle, command: process.execPath, args: ["-e", "0"],
      injectEnv: "SGW_MENU_FOCUS_TEST", workingDir: tmpHome, agentName: "Codex"
    });
    cdp = (await launchChrome("about:blank", true)).cdp;
    const client = cdp;
    const posts: string[] = [];
    client.on((message) => {
      if (message.method !== "Network.requestWillBeSent") return;
      const sent = message.params?.request as { method: string; url: string };
      if (sent.method === "POST") posts.push(new URL(sent.url).pathname);
    });
    const resize = (height: number) => client.send("Emulation.setDeviceMetricsOverride", { width: 320, height, deviceScaleFactor: 1, mobile: viewport === "mobile" });
    await resize(journey === "wrap" ? 200 : 640);
    await client.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    const review = reviewAt(0);
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${review}'))`), "approval row");
    await client.eval(`document.querySelector('${review}').focus()`);
    await key(client, "Enter");
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${request.id}"]'))`), "exact Review");
    const trigger = '[data-slot="sheet-footer"] [data-slot="popover-trigger"]';
    const menu = '[data-slot="popover-content"]';
    await tabToDialogControl(client, trigger);
    await key(client, "Enter");
    const first = "15 minutes";
    const durable = "Always allow this request scope";
    const login = "Current login session";

    const measureFocus = () => client.eval<{
      label: string; fullyVisible: boolean; focusRingVisible: boolean; labelVisible: boolean; labelLines: number;
      width: number; height: number; horizontalOverflow: number; rightOverhang: number; fittedShort: boolean; scrollbarEnabled: boolean;
    }>(`(() => {
      const panel = document.querySelector(${JSON.stringify(menu)});
      const active = document.activeElement;
      const bounds = active.getBoundingClientRect();
      const frame = panel.getBoundingClientRect();
      const clipTop = Math.max(0, frame.top + panel.clientTop);
      const clipBottom = Math.min(innerHeight, frame.top + panel.clientTop + panel.clientHeight);
      const clipLeft = Math.max(0, frame.left + panel.clientLeft);
      const clipRight = Math.min(innerWidth, frame.left + panel.clientLeft + panel.clientWidth);
      const hit = (x, y) => active.contains(document.elementFromPoint(x, y));
      const centerX = (bounds.left + bounds.right) / 2;
      const centerY = (bounds.top + bounds.bottom) / 2;
      const withinClip = rect => rect.top >= clipTop && rect.bottom <= clipBottom && rect.left >= clipLeft && rect.right <= clipRight;
      const labelRects = [];
      const walker = document.createTreeWalker(active, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (!node.textContent.trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(node);
        labelRects.push(...range.getClientRects());
      }
      const ring = 3;
      const panelStyle = getComputedStyle(panel);
      return {
        label: active.textContent.trim(), width: innerWidth, height: innerHeight,
        horizontalOverflow: panel.scrollWidth - panel.clientWidth, rightOverhang: bounds.right - clipRight,
        scrollbarEnabled: panelStyle.overflowY === 'auto' && panelStyle.scrollbarWidth !== 'none',
        fittedShort: innerHeight === 200 && frame.top >= 0 && frame.bottom <= 200 && panel.clientHeight < panel.scrollHeight,
        fullyVisible: panel.contains(active) && withinClip(bounds) && hit(centerX, centerY)
          && hit(bounds.left + 0.5, centerY) && hit(bounds.right - 0.5, centerY)
          && hit(centerX, bounds.top + 2) && hit(centerX, bounds.bottom - 2),
        focusRingVisible: active.matches(':focus-visible') && bounds.top - clipTop >= ring && clipBottom - bounds.bottom >= ring
          && bounds.left - clipLeft >= ring && clipRight - bounds.right >= ring,
        labelVisible: labelRects.length > 0 && labelRects.every(rect => withinClip(rect)
          && rect.left >= bounds.left && rect.right <= bounds.right && rect.top >= bounds.top && rect.bottom <= bounds.bottom
          && hit((rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2)),
        labelLines: new Set(labelRects.map(rect => rect.top)).size
      };
    })()`);
    const visible = (reading: Awaited<ReturnType<typeof measureFocus>>, label: string, height: number) => reading.label === label
      && reading.width === 320 && reading.height === height && reading.scrollbarEnabled
      && reading.horizontalOverflow === 0 && reading.fullyVisible && reading.focusRingVisible && reading.labelVisible;
    const expectVisibleFocus = async (label: string, height: number, step: string) => {
      try {
        await waitFor(async () => visible(await measureFocus(), label, height), step, 1000);
      } catch {
        const reading = await measureFocus();
        expect.soft(visible(reading, label, height), `${step}: ${JSON.stringify(reading)}`).toBe(true);
      }
    };
    const expectRecentlyScrolledFocus = async (label: string, step: string) => {
      // Sample before a transient overlay scrollbar can fade. Polling could miss the overlap.
      await delay(225);
      const reading = await measureFocus();
      expect.soft(visible(reading, label, 200), `${step}, just scrolled: ${JSON.stringify(reading)}`).toBe(true);
      if (viewport === "desktop") await delay(1500);
      await expectVisibleFocus(label, 200, `${step}, settled`);
    };

    if (journey === "wrap") {
      await expectVisibleFocus(first, 200, "first choice on open");
      await key(client, "Tab", 8);
      await expectRecentlyScrolledFocus(durable, "reverse wrap reveals the last choice");
      await key(client, "Tab", 8);
      await key(client, "Tab");
      await expectVisibleFocus(durable, 200, "last choice before forward wrap");
      await key(client, "Tab");
      await expectRecentlyScrolledFocus(first, "forward wrap reveals the first choice");

      const longLabel = "ExtremelyLongSyntheticApprovalOption".repeat(2);
      await client.eval(`(() => {
        const button = document.querySelector(${JSON.stringify(`${menu} [data-approve-policy]`)});
        const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
        let node = walker.nextNode();
        while (node && !node.textContent.trim()) node = walker.nextNode();
        node.textContent = ${JSON.stringify(longLabel)};
      })()`);
      await key(client, "Tab", 8);
      await expectRecentlyScrolledFocus(longLabel, "unbroken fixture label wraps within the entire focused button");
      expect.soft((await measureFocus()).labelLines).toBeGreaterThan(1);
    } else {
      const label = journey === "durable resize" ? durable : login;
      await expectVisibleFocus(first, 640, "first choice before resize");
      if (journey === "durable resize") {
        await key(client, "Tab", 8);
        await expectVisibleFocus(durable, 640, "reverse wrap at full height");
        await key(client, "Tab");
        await expectVisibleFocus(first, 640, "forward wrap at full height");
      }
      for (let index = 0; index < (label === durable ? 4 : 3); index++) await key(client, "Tab");
      await expectVisibleFocus(label, 640, "later choice before resize");
      await resize(200);
      await waitFor(async () => (await measureFocus()).fittedShort, "popover fits the short viewport");
      await expectRecentlyScrolledFocus(label, "resize preserves and reveals the same choice");
    }

    await key(client, "Escape");
    await waitFor(() => client.eval<boolean>(`(() => {
      const active = document.activeElement;
      const rect = active.getBoundingClientRect();
      return !document.querySelector(${JSON.stringify(menu)}) && active.matches(${JSON.stringify(trigger)})
        && active.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    })()`), "Escape restores focus to the visible Allow for trigger");
    await key(client, "Escape");
    await waitFor(() => client.eval<boolean>(`!document.querySelector('[data-slot="sheet-content"]') && document.activeElement.matches('${review}')`), "Escape restores focus to the opening Review");
    expect(posts).toEqual([]);
    const state = await api<{ pendingRequests: Array<{ id: string }>; approvalGrants: unknown[]; approvalPolicyRules: unknown[] }>("api/state");
    expect(state.pendingRequests.map(({ id }) => id)).toEqual([request.id]);
    expect(state.approvalGrants).toEqual([]);
    expect(state.approvalPolicyRules).toEqual([]);
  }, 30_000);

  it("settles initial loading when an accepted failure precedes an outstanding quiet poll", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic initial approval loading passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const empty = await api<Record<string, unknown>>("api/state");
    cdp = (await launchChrome("about:blank", true)).cdp;
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      window.__loadingPolls = [];
      const fetchActual = window.fetch.bind(window);
      window.fetch = (input, options) => input === '/api/state'
        ? new Promise(resolve => window.__loadingPolls.push((data, status) => {
            resolve(new Response(JSON.stringify(data), { status }));
          }))
        : fetchActual(input, options);
    ` });
    await cdp.send("Page.navigate", { url: new URL("approvals?native-shell=1", running.url).toString() });
    const polls = (count: number) =>
      waitFor(() => cdp!.eval<boolean>(`window.__loadingPolls?.length >= ${count}`), `${count} in-flight snapshot requests`);
    const finish = (index: number, data: unknown, status = 200) =>
      cdp!.eval(`window.__loadingPolls[${index}](${JSON.stringify(data)}, ${status})`);
    const hasSkeleton = () => cdp!.eval<boolean>("Boolean(document.querySelector('main.sgw-page-bg [data-slot=skeleton]'))");
    const refreshIsBusy = () => cdp!.eval<boolean>(`
      Boolean([...document.querySelectorAll('.sgw-native-actions button')]
        .find(button => button.textContent.trim() === 'Refresh')?.querySelector('.animate-spin'))
    `);

    await polls(2);
    expect(await hasSkeleton()).toBe(true);
    await finish(0, { error: "Synthetic initial state failure" }, 503);
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('Synthetic initial state failure')"), "accepted initial failure");
    expect(await hasSkeleton()).toBe(false);
    expect(await refreshIsBusy()).toBe(false);
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[data-approval-queue-status]'))")).toBe(false);
    await finish(1, empty);
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('No pending requests in the live queue')"), "quiet poll recovers the initial load");

    await polls(3);
    await cdp.eval("[...document.querySelectorAll('.sgw-native-actions button')].find(button => button.textContent.trim() === 'Refresh').click()");
    await polls(4);
    expect(await refreshIsBusy()).toBe(true);
    await finish(2, { error: "Synthetic quiet failure during manual refresh" }, 503);
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('Synthetic quiet failure during manual refresh')"), "accepted earlier quiet failure");
    expect(await refreshIsBusy()).toBe(true);
    await finish(3, empty);
    await waitFor(() => cdp!.eval<boolean>("!document.body.innerText.includes('Synthetic quiet failure during manual refresh')"), "manual refresh recovers");
    expect(await refreshIsBusy()).toBe(false);
  }, 30_000);

  it("qualifies the compact empty message when its last loaded snapshot is cached", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic compact cached queue passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    cdp = (await launchChrome("about:blank", true)).cdp;
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      const fetchActual = window.fetch.bind(window);
      window.fetch = (input, options) => input === '/api/state' && window.__failCompactPoll
        ? Promise.resolve(new Response(JSON.stringify({ error: 'Synthetic compact poll failure' }), { status: 503 }))
        : fetchActual(input, options);
    ` });
    await cdp.send("Page.navigate", { url: new URL("menubar", running.url).toString() });
    const compactLines = () => cdp!.eval<string[]>("document.body.innerText.split('\\n').map(line => line.trim())");
    await waitFor(async () => (await compactLines()).includes("No pending approvals."), "fresh compact empty message");
    await cdp.eval("window.__failCompactPoll = true");
    await waitFor(async () => (await compactLines()).includes("Last loaded live queue had no pending requests"), "cached compact count");
    expect(await compactLines()).not.toContain("No pending approvals.");
    expect(await compactLines()).toContain("No pending approvals in the last loaded queue.");
    await cdp.eval("window.__failCompactPoll = false");
    await waitFor(async () => (await compactLines()).includes("No pending approvals."), "compact poll recovers to fresh wording");
    expect(await compactLines()).not.toContain("No pending approvals in the last loaded queue.");
  }, 25_000);

  it("keeps newer approval snapshots and errors when older polls finish last", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic ordered approval refresh passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const empty = await api<Record<string, unknown>>("api/state");
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic ordered approval refresh", type: "api-token",
      value: "synthetic-ordered-refresh-value-1234567890",
      injectEnv: "SGW_ORDERED_REFRESH_TOKEN", allowedCommands: [process.execPath]
    });
    for (let index = 0; index < 10; index++) {
      await api("api/requests", {
        handle: credential.handle, command: process.execPath, args: ["-e", String(index)],
        injectEnv: "SGW_ORDERED_REFRESH_TOKEN", workingDir: tmpHome, agentName: "Codex"
      });
    }
    const populated = await api<Record<string, unknown>>("api/state");
    cdp = (await launchChrome("about:blank", true)).cdp;
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      window.__approvalPolls = [];
      const fetchActual = window.fetch.bind(window);
      window.fetch = (input, options) => input === '/api/state'
        ? new Promise(resolve => window.__approvalPolls.push((data, status) => {
            resolve(new Response(JSON.stringify(data), { status }));
          }))
        : fetchActual(input, options);
    ` });
    await cdp.send("Page.navigate", { url: new URL("approvals?native-shell=1", running.url).toString() });
    const waitForPoll = (index: number) => waitFor(() => cdp!.eval<boolean>(`window.__approvalPolls?.length > ${index}`), `snapshot request ${index}`);
    const refresh = async (index: number) => {
      await cdp!.eval("[...document.querySelectorAll('.sgw-native-actions button')].find(button => button.textContent.trim() === 'Refresh').click()");
      await waitForPoll(index);
    };
    const resolve = (index: number, data: unknown, status = 200) =>
      cdp!.eval(`window.__approvalPolls[${index}](${JSON.stringify(data)}, ${status})`);
    const queueText = () => cdp!.eval<string>("document.querySelector('[data-approval-queue-status]')?.textContent");
    await waitForPoll(0);
    await refresh(1);
    await resolve(1, populated);
    await waitFor(async () => (await queueText())?.includes("10 pending requests"), "newer populated snapshot");
    await resolve(0, empty);
    await cdp.eval("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    expect(await queueText()).toContain("10 pending requests");
    expect(await cdp.eval<number>("document.querySelectorAll('[data-review-request]').length")).toBe(10);

    await refresh(2);
    await refresh(3);
    await resolve(3, { error: "Synthetic newer connection error" }, 503);
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('Synthetic newer connection error')"), "newer failure");
    await resolve(2, empty);
    await cdp.eval("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    expect(await queueText()).toContain("10 pending requests");
    expect(await cdp.eval<boolean>("document.body.innerText.includes('Synthetic newer connection error')")).toBe(true);

    await refresh(4);
    await refresh(5);
    await resolve(5, populated);
    await waitFor(() => cdp!.eval<boolean>("!document.body.innerText.includes('Synthetic newer connection error')"), "next successful refresh clears error");
    await resolve(4, { error: "Synthetic superseded error" }, 503);
    await cdp.eval("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
    expect(await queueText()).toContain("10 pending requests");
    expect(await cdp.eval<boolean>("document.body.innerText.includes('Synthetic superseded error')")).toBe(false);

    await refresh(6);
    await refresh(7);
    await resolve(6, empty);
    await waitFor(async () => (await queueText())?.includes("No pending requests"), "an available snapshot renders while a newer poll is pending");
    await resolve(7, populated);
    await waitFor(async () => (await queueText())?.includes("10 pending requests"), "normal completion order recovers");
  }, 30_000);

  it("keeps private metadata in the legacy toolbar search and out of new Review labels", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval privacy passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const snapshot = await api<Record<string, unknown>>("api/state");
    const common = {
      handle: "private-handle-marker",
      agentName: "caller-attribution-marker",
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z"
    };
    const pending = {
      ...common, id: "req_pending_id_marker", state: "pending", reason: "private-reason-marker",
      action: { kind: "env_command", command: "synthetic-tool", args: ["arg-target-marker"], injectEnv: "SGW_TEST", timeoutMs: 1 }
    };
    const historical = {
      ...common, id: "req_history_id_marker", state: "denied", reason: "history-reason-marker",
      action: {
        kind: "http_request", command: "synthetic-http", args: [], injectEnv: "", timeoutMs: 1,
        http: {
          method: "POST", url: "https://example.invalid/path?value=url-query-marker",
          auth: { kind: "bearer" }, headers: { "X-Synthetic": "history-header-marker" }, body: "history-body-marker"
        }
      }
    };
    const state = { ...snapshot, requests: [historical, pending], pendingRequests: [pending] };
    cdp = (await launchChrome("about:blank", true)).cdp;
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      const originalFetch = window.fetch.bind(window);
      window.fetch = (input, options) => input === '/api/state'
        ? Promise.resolve(new Response(JSON.stringify(${JSON.stringify(state)}), { status: 200 }))
        : originalFetch(input, options);
    ` });
    await cdp.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>("document.querySelectorAll('[data-review-request]').length === 2"), "privacy fixture rows");
    const rawMarkers = /arg-target-marker|url-query-marker|private-(reason|handle)-marker|caller-attribution-marker|req_(pending|history)_id_marker|history-(reason|header|body)-marker/;
    const dom = await cdp.eval<{ text: string; attributes: string }>(`(() => {
      const rows = document.querySelector('tbody');
      return {
        text: rows.textContent,
        attributes: [...rows.querySelectorAll('*')].flatMap((node) => [...node.attributes].map((attribute) => attribute.value)).join(' ')
      };
    })()`);
    expect(dom.text).toContain("arg-target-marker");
    expect(dom.text).toContain("url-query-marker");
    expect(dom.text).toContain("caller-attribution-marker");
    expect(dom.text).not.toMatch(/private-(reason|handle)-marker|history-(reason|header|body)-marker|req_(pending|history)_id_marker/);
    expect(dom.attributes).not.toMatch(rawMarkers);
    const ax = await cdp.send("Accessibility.getFullAXTree") as { nodes: Array<{ role?: { value: string }; name?: { value: string } }> };
    const names = ax.nodes.filter((node) => node.role?.value === "button").map((node) => node.name?.value || "");
    expect(names.filter((name) => /^(Review|View details for) .* request, row /.test(name))).toEqual(["Review pending request, row 1", "View details for denied request, row 2"]);
    expect(names.join(" ")).not.toMatch(rawMarkers);

    const denied = 'button[aria-label="View details for denied request, row 2"]';
    await cdp.eval("document.querySelector('[data-review-request]').focus()");
    for (let step = 0; step < 3; step++) await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement.matches(${JSON.stringify(denied)})`)).toBe(true);
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[role=dialog]')?.innerText.includes('Request details')"), "settled request opens read-only details");
    const history = await cdp.eval<string>("document.querySelector('[role=dialog]').innerText");
    expect(history).toContain("Denied");
    expect(history).toContain("https://example.invalid/path");
    expect(history).not.toMatch(/url-query-marker|history-(reason|header|body)-marker|Approve once|Allow for|Request is already denied/);
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement.matches(${JSON.stringify(denied)})`), "settled Review restores keyboard focus");

    const local = '[data-approval-queue-search]';
    for (const query of ["private-reason-marker", "private-handle-marker", "url-query-marker", "arg-target-marker"]) {
      await clickElement(cdp, local);
      await cdp.send("Input.insertText", { text: query });
      await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('No requests match this search.')"), `local filter excludes ${query}`);
      await cdp.eval("[...document.querySelectorAll('main button')].find(button => button.textContent.trim() === 'Clear search').click()");
    }
    const toolbar = 'input[placeholder="Search or run a command..."]';
    for (const [query, expected] of [["private-reason-marker", 1], ["private-handle-marker", 2]] as const) {
      await clickElement(cdp, toolbar);
      await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))"), "existing toolbar palette");
      await key(cdp, "Escape");
      await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${toolbar}')`), "toolbar regains focus");
      await cdp.send("Input.insertText", { text: query });
      await waitFor(() => cdp!.eval<boolean>(`document.querySelectorAll('[data-review-request]').length === ${expected} && document.body.innerText.includes('Clear metadata search')`), "legacy toolbar search retains its matches");
      await cdp.eval("document.querySelector('[data-clear-approval-metadata]').click()");
    }
  }, 30_000);

  it("shows ten pending requests after leaving a filtered view", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval queue passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic approval queue",
      type: "api-token",
      value: "synthetic-approval-queue-value-1234567890",
      injectEnv: "SGW_QUEUE_TEST_TOKEN",
      allowedCommands: [process.execPath]
    });
    const createRequest = (index: number) => api<{ id: string; state: string }>("api/requests", {
      handle: credential.handle,
      command: process.execPath,
      args: ["-e", `"synthetic-argument-marker-${index}"`],
      workingDir: tmpHome,
      injectEnv: "SGW_QUEUE_TEST_TOKEN",
      agentName: index === 9 ? "SyntheticAgent" + "L".repeat(800) : "Codex",
      reason: `synthetic-reason-marker-${index}`
    });
    for (let index = 0; index < 10; index++) {
      expect((await createRequest(index)).state).toBe("pending");
    }
    const historical = await createRequest(10);
    await api(`api/requests/${historical.id}/deny`, {});
    const state = await api<{ pendingRequests: Array<{ id: string }> }>("api/state");
    const pendingIds = state.pendingRequests.map((request) => request.id);
    expect(pendingIds).toHaveLength(10);

    cdp = (await launchChrome(new URL("credentials?native-shell=1", running.url).toString(), true)).cdp;
    const credentialSearch = 'input[placeholder="Search credentials"]';
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('${credentialSearch}'))`), "credentials search");
    await clickElement(cdp, credentialSearch);
    await cdp.send("Input.insertText", { text: "synthetic-no-matching-credential" });
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('No credentials match')"), "credentials filter applied");
    await clickElement(cdp, '[data-nav="overview"]');
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('main [data-approve]'))"), "dashboard still sees a pending request");
    await clickElement(cdp, '[data-nav="approvals"]');
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('main h1')?.textContent === 'Approvals'"), "approvals page");
    const reviewNames = () => cdp!.eval<string[]>("Array.from(document.querySelectorAll('[data-review-request]'), button => button.getAttribute('aria-label'))");
    expect(await reviewNames()).toEqual([
      ...pendingIds.map((_id, index) => `Review pending request, row ${index + 1}`),
      "View details for denied request, row 11"
    ]);
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("10 pending requests");
    const pageText = await cdp.eval<string>("document.querySelector('main').innerText + Array.from(document.querySelectorAll('main [aria-label]'), node => node.getAttribute('aria-label')).join(' ')");
    expect(pageText).not.toMatch(/synthetic-(reason|argument)-marker|synthetic-approval-queue-value/);
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('main [data-approve], main [data-queue-approve], main [data-queue-deny]'))")).toBe(false);

    const approvalSearch = 'input[aria-label="Search approval requests"]';
    await clickElement(cdp, approvalSearch);
    await cdp.send("Input.insertText", { text: "pending" });
    await waitFor(async () => (await reviewNames()).length === 10, "local approval filter");
    expect(await reviewNames()).toHaveLength(10);
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("10 pending requests");
    await clickElement(cdp, '[data-nav="credentials"]');
    await waitFor(() => cdp!.eval<boolean>(`document.querySelector('${credentialSearch}')?.value === 'synthetic-no-matching-credential'`), "credentials filter retained");
    await clickElement(cdp, '[data-nav="approvals"]');
    await waitFor(async () => (await reviewNames()).length === 10, "local approval filter retained");
    await clickElement(cdp, approvalSearch);
    await cdp.send("Input.insertText", { text: "no-such-suffix" });
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('No requests match this search.')"), "filtered empty result");
    expect(await reviewNames()).toEqual([]);
    await key(cdp, "Tab");
    expect(await cdp.eval<string>("document.activeElement.textContent.trim()")).toBe("Clear search");
    await key(cdp, "Enter");
    await waitFor(async () => (await reviewNames()).length === 11, "clear approval filter");
    expect(await cdp.eval<boolean>(`document.activeElement === document.querySelector('${approvalSearch}')`)).toBe(true);
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>("document.activeElement.matches('[data-bulk-mode]')")).toBe(true);
    await key(cdp, "Tab");
    const review = reviewAt(0);
    expect(await cdp.eval<boolean>(`document.activeElement === document.querySelector('${review}')`)).toBe(true);
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${pendingIds[0]}"]'))`), "existing Review sheet");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${review}')`), "Review focus returns");

    for (const width of [320, 1024]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 420, deviceScaleFactor: 1, mobile: width === 320 });
      await cdp.eval(`document.querySelector('${review}').closest('tr').scrollIntoView({ block: 'center' })`);
      await waitFor(() => cdp!.eval<boolean>(`(() => {
        const button = document.querySelector('${review}');
        const wrap = button.closest('[data-slot="table-container"]');
        const rect = button.getBoundingClientRect();
        const row = button.closest('tr');
        const hits = (el) => {
          if (!el) return false;
          const box = el.getBoundingClientRect();
          return el === document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        };
        // CI Chrome draws classic scrollbars, so the page's vertical scrollbar eats into clientWidth
        const page = document.documentElement;
        return innerWidth === ${width} && page.scrollWidth === page.clientWidth
          && wrap.scrollWidth > wrap.clientWidth
          && button === document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2)
          && hits(row.querySelector('[data-row-approve]')) && hits(row.querySelector('[data-row-deny]'));
      })()`), `Review is reachable in an overflowing ${width}px table`);
      await clickElement(cdp, review);
      await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${pendingIds[0]}"]'))`), `narrow Review opens at ${width}px`);
      await key(cdp, "Escape");
      await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${review}')`), "narrow Escape returns focus");
    }
    expect((await api<{ pendingRequests: unknown[] }>("api/state")).pendingRequests).toHaveLength(10);
  }, 45_000);

  it("keeps the full sidebar footer version readable with an empty or pending queue", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic footer version test passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    cdp = (await launchChrome("about:blank", true)).cdp;
    const longVersion = "0.1.22-preview.20261219";
    // Swap in a long synthetic version so the check covers more than today's short release numbers
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      const fetchReal = window.fetch.bind(window);
      window.fetch = async (input, options) => {
        const res = await fetchReal(input, options);
        if (input !== '/api/state' || !res.ok) return res;
        const body = await res.json();
        body.version = ${JSON.stringify(longVersion)};
        return new Response(JSON.stringify(body), { status: res.status, headers: res.headers });
      };
    ` });
    const footer = () => cdp!.eval<{ text: string; clipped: boolean; inside: boolean; queue: string | null; queueClipped: boolean }>(`(() => {
      const el = document.querySelector('[data-sidebar-version]');
      const card = el.closest('.sgw-glass-panel').getBoundingClientRect();
      const box = el.getBoundingClientRect();
      const queue = document.querySelector('[data-sidebar-approval-count]');
      return {
        text: el.textContent,
        clipped: el.scrollWidth > el.clientWidth || getComputedStyle(el).textOverflow === 'ellipsis',
        inside: box.left >= card.left && box.right <= card.right && box.width > 0,
        queue: queue ? queue.textContent : null,
        queueClipped: queue ? queue.scrollWidth > queue.clientWidth || queue.getBoundingClientRect().right > card.right : false
      };
    })()`);

    await cdp.send("Page.navigate", { url: new URL("?native-shell=1", running.url).toString() });
    await waitFor(async () => (await footer().catch(() => null))?.text === `v${longVersion}`, "footer shows the long version");
    // 980px is the macOS app's minimum window width
    for (const width of [980, 1024, 1440]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: false });
      await waitFor(() => cdp!.eval<boolean>(`innerWidth === ${width}`), `${width}px viewport`);
      const empty = await footer();
      expect(empty.text).toBe(`v${longVersion}`);
      expect(empty.clipped).toBe(false);
      expect(empty.inside).toBe(true);
      expect(empty.queue).toBeNull();
    }
    expect(await cdp.eval<boolean>("document.querySelector('[data-slot=sidebar-footer]').innerText.includes('live queue')")).toBe(false);

    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic footer queue",
      type: "api-token",
      value: "synthetic-footer-queue-value-1234567890",
      injectEnv: "SGW_FOOTER_QUEUE_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: credential.handle, command: process.execPath, args: ["-e", "0"],
      workingDir: tmpHome, injectEnv: "SGW_FOOTER_QUEUE_TOKEN"
    });
    await waitFor(async () => (await footer()).queue === "1 pending", "footer shows the pending count");
    for (const width of [980, 1440]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: false });
      await waitFor(() => cdp!.eval<boolean>(`innerWidth === ${width}`), `${width}px viewport with a pending request`);
      const pending = await footer();
      expect(pending.text).toBe(`v${longVersion}`);
      expect(pending.clipped).toBe(false);
      expect(pending.inside).toBe(true);
      expect(pending.queueClipped).toBe(false);
    }
  }, 30_000);

  it("distinguishes an unavailable queue, a loaded empty queue and cached rows", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval stale test passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    cdp = (await launchChrome("about:blank", true)).cdp;
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      window.__failQueuePoll = true;
      const originalFetch = window.fetch.bind(window);
      window.fetch = (input, options) => {
        if (input === '/api/state' && window.__failQueuePoll) {
          return Promise.resolve(new Response(JSON.stringify({ error: 'Synthetic queue unavailable' }), { status: 503 }));
        }
        return originalFetch(input, options);
      };
    ` });
    await cdp.send("Page.navigate", { url: new URL("approvals?native-shell=1", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[role=alert]')?.innerText.includes('Synthetic queue unavailable')"), "initial queue error");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[data-approval-queue-status]'))")).toBe(false);
    expect(await cdp.eval<string>("document.querySelector('[data-sidebar-approval-count]').textContent")).toBe("Unavailable");
    await cdp.eval("window.__failQueuePoll = false");
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('New requests will appear here for review.')"), "recovered empty queue");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("No pending requests");
    const credential = await api<{ handle: string }>("api/secrets", {
      name: "Synthetic queue refresh",
      type: "api-token",
      value: "synthetic-queue-refresh-value-1234567890",
      injectEnv: "SGW_QUEUE_REFRESH_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: credential.handle, command: process.execPath, args: ["-e", "0"],
      workingDir: tmpHome, injectEnv: "SGW_QUEUE_REFRESH_TOKEN"
    });
    const review = reviewAt(0);
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('${review}'))`), "request appears after poll");
    await cdp.eval("window.__failQueuePoll = true");
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[data-approval-queue-status]')?.textContent.includes('Last loaded')"), "cached queue identified");
    expect(await cdp.eval<string>("document.querySelector('[data-sidebar-approval-count]').textContent")).toBe("1 pendingCached");
    expect(await cdp.eval<boolean>(`Boolean(document.querySelector('${review}'))`)).toBe(true);
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toContain("1 pending request");
    await cdp.eval("window.__failQueuePoll = false");
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[data-approval-queue-status]')?.textContent === '1 pending request in the live queue'"), "recovered queue count");
    expect(await cdp.eval<boolean>("document.body.innerText.includes('Synthetic queue unavailable')")).toBe(false);
  }, 45_000);

  it("preserves Review for static samples and the live console demo overlay", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval sample test passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    cdp = (await launchChrome("about:blank", true)).cdp;
    const decisions: string[] = [];
    cdp.on((message) => {
      if (message.method !== "Network.requestWillBeSent") return;
      const request = message.params.request as { method: string; url: string };
      if (request.method === "POST" && /\/api\/requests\//.test(request.url)) decisions.push(request.url);
    });
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `
      const params = new URLSearchParams(location.search);
      if (params.has("queue-static")) {
        Object.defineProperties(window, {
          SGW_CONSOLE_LIVE: { get: () => false, set: () => {} },
          SGW_CONSOLE_TOKEN: { get: () => "", set: () => {} }
        });
      }
      if (params.has("queue-demo")) localStorage.setItem("sgw.demo-data", "1");
    ` });
    const sampleReview = reviewAt(0);
    const demoReview = reviewAt(1);
    await cdp.send("Page.navigate", { url: new URL("approvals?queue-static=1", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('${sampleReview}'))`), "static sample row");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toBe("3 pending sample requests");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('main [data-approve], main [data-queue-approve], main [data-queue-deny]'))")).toBe(false);
    await clickElement(cdp, sampleReview);
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[role=dialog]')?.innerText.includes('Approval needed')"), "static sample review");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${sampleReview}')`), "static sample focus");

    await cdp.send("Page.navigate", { url: new URL("approvals?queue-demo=1", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>(`Boolean(window.SGW_CONSOLE_LIVE && document.querySelector('${demoReview}'))`), "live console demo row");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-queue-status]').textContent")).toBe("No pending requests in the live queue · 3 pending demo requests");
    expect(await cdp.eval<string>("document.querySelector('[data-sidebar-approval-count]').textContent")).toBe("3 demo");
    await clickElement(cdp, demoReview);
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[role=dialog]')?.innerText.includes('Demo requests are read-only')"), "live demo review");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog] [data-approve]'))")).toBe(false);
    expect((await api<{ requests: unknown[] }>("api/state")).requests).toHaveLength(0);
    expect(decisions).toEqual([]);
  }, 30_000);

  it.each(["key", "pointer", "move", "reuse"])("keeps dashboard focus correct after delayed refresh: %s", async (scenario) => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic delayed refresh passphrase";
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "synthetic-delayed-refresh", type: "api-token", value: "synthetic-delayed-refresh-value-1234567890",
      injectEnv: "SGW_DELAYED_TEST_TOKEN", allowedCommands: [process.execPath]
    });
    const createRequest = (arg: string) => api<{ id: string; action: unknown }>("api/requests", {
      handle: created.handle, command: process.execPath, args: ["-e", arg],
      injectEnv: "SGW_DELAYED_TEST_TOKEN", workingDir: tmpHome, agentName: "Codex"
    });
    await createRequest("0");
    if (scenario === "reuse") await createRequest("1");
    const initial = await api<{ pendingRequests: Array<{ id: string; action: unknown }> }>("api/state");
    const first = initial.pendingRequests[0];
    const next = initial.pendingRequests[1];
    cdp = (await launchChrome(new URL("overview", running.url).toString(), true)).cdp;
    const control = `[data-approve="${first.id}"]`;
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(control)}))`), "dashboard review control");
    await cdp.eval(`window.__reviewControl = document.querySelector(${JSON.stringify(control)}); document.querySelector('main.sgw-page-bg').focus(); true`);
    for (let i = 0; i < 40 && !await cdp.eval<boolean>("document.activeElement === window.__reviewControl"); i++) {
      await key(cdp, "Tab");
    }
    expect(await cdp.eval<boolean>("document.activeElement === window.__reviewControl")).toBe(true);
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[role=dialog] ${control}'))`), "approval sheet");
    await tabToDialogControl(cdp, `[role=dialog] ${control}`);
    await cdp.eval(`(() => {
      const originalFetch = window.fetch.bind(window);
      window.__holdState = true; window.__stateWaiters = [];
      window.fetch = async (...args) => {
        const response = await originalFetch(...args);
        const url = typeof args[0] === 'string' ? args[0] : args[0].url;
        if (window.__holdState && new URL(url, location.href).pathname === '/api/state') {
          await new Promise(resolve => window.__stateWaiters.push(resolve));
        }
        return response;
      };
      return true;
    })()`);
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]') && document.activeElement === window.__reviewControl"), "restored review focus");
    await waitFor(() => cdp!.eval<boolean>("window.__stateWaiters.length > 0"), "delayed state response");
    if (scenario === "key") {
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Shift", code: "ShiftLeft", windowsVirtualKeyCode: 16 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Shift", code: "ShiftLeft", windowsVirtualKeyCode: 16 });
    } else if (scenario === "pointer") {
      const point = await cdp.eval<{ x: number; y: number }>("(() => { const r = window.__reviewControl.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()");
      await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: point.x, y: point.y, button: "left", clickCount: 1 });
      await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: 0, y: 0, button: "left", clickCount: 1 });
      expect(await cdp.eval<boolean>("document.activeElement === window.__reviewControl")).toBe(true);
    } else if (scenario === "move") {
      await key(cdp, "Tab");
      expect(await cdp.eval<boolean>("document.activeElement !== window.__reviewControl && document.activeElement !== document.body")).toBe(true);
      await cdp.eval("window.__movedFocus = document.activeElement; true");
    }
    await cdp.eval("window.__holdState = false; for (const resolve of window.__stateWaiters.splice(0)) resolve(); true");
    if (scenario === "reuse") {
      await waitFor(() => cdp!.eval<boolean>(`document.querySelector('[data-approve="${next.id}"]') === window.__reviewControl`), "dashboard control reused for next request");
      expect(await cdp.eval<boolean>("document.activeElement === window.__reviewControl")).toBe(true);
      await key(cdp, "Enter");
      await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[role=dialog] [data-approve="${next.id}"]'))`), "next request sheet");
      await tabToDialogControl(cdp, "[role=dialog] button", "Deny");
      await key(cdp, "Enter");
      await waitFor(async () => (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.some((item) => item.id === next.id && item.state === "denied"), "next request denied");
      await waitFor(() => cdp!.eval<boolean>("!window.__reviewControl.isConnected && document.activeElement === document.querySelector('main.sgw-page-bg')"), "focus fallback after denying reused control");
      await key(cdp, "Tab");
      expect(await cdp.eval<boolean>("document.activeElement !== document.body && document.activeElement !== document.querySelector('main.sgw-page-bg')")).toBe(true);
    } else {
      await waitFor(() => cdp!.eval<boolean>("!window.__reviewControl.isConnected"), "removed review control");
      if (scenario === "move") {
        expect(await cdp.eval<boolean>("document.activeElement === window.__movedFocus")).toBe(true);
      } else {
        await waitFor(() => cdp!.eval<boolean>("document.activeElement === document.querySelector('main.sgw-page-bg')"), "focus fallback after non-navigating input");
        await key(cdp, "Tab");
        expect(await cdp.eval<boolean>("document.activeElement !== document.body && document.activeElement !== document.querySelector('main.sgw-page-bg')")).toBe(true);
      }
    }
    const final = await api<{ requests: Array<{ id: string; state: string; action: unknown }>; approvalGrants: unknown[]; approvalPolicyRules: unknown[] }>("api/state");
    expect(final.requests.find(item => item.id === first.id)).toMatchObject({ state: "approved", action: first.action });
    expect(final.approvalGrants).toHaveLength(0);
    expect(final.approvalPolicyRules).toHaveLength(0);
    if (next) expect(final.requests.find(item => item.id === next.id)).toMatchObject({ state: "denied", action: next.action });
  }, 45_000);

  it("returns focus safely when an approved dashboard request leaves the queue", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic dashboard test passphrase";
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "synthetic-dashboard-test", type: "api-token", value: "synthetic-dashboard-value-1234567890",
      injectEnv: "SGW_DASHBOARD_TEST_TOKEN", allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string }>("api/requests", {
      handle: created.handle, command: process.execPath, args: ["-e", "0"],
      injectEnv: "SGW_DASHBOARD_TEST_TOKEN", workingDir: tmpHome, agentName: "Codex"
    });
    cdp = (await launchChrome(new URL("overview", running.url).toString(), true)).cdp;
    const control = `[data-approve="${request.id}"]`;
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(control)}))`), "dashboard review control");
    await cdp.eval(`document.querySelector(${JSON.stringify(control)}).focus()`);
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))"), "dashboard review sheet");
    await cdp.eval(`document.querySelector(${JSON.stringify(`[role=dialog] ${control}`)}).focus()`);
    await key(cdp, "Enter");
    await waitFor(async () => (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.some((item) => item.id === request.id && item.state === "approved"), "approved dashboard request");
    await waitFor(() => cdp!.eval<boolean>(`!document.querySelector(${JSON.stringify(control)}) && !document.querySelector('[role=dialog]')`), "dashboard request removed");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement === document.querySelector('main.sgw-page-bg')"), "dashboard focus fallback");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>("document.activeElement !== document.body && document.activeElement !== document.querySelector('main.sgw-page-bg')")).toBe(true);
  }, 45_000);

  it("returns focus to the page when an approval row disappears", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic fallback test passphrase";
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "synthetic-fallback-test", type: "api-token", value: "synthetic-fallback-value-1234567890",
      injectEnv: "SGW_FALLBACK_TEST_TOKEN", allowedCommands: [process.execPath]
    });
    const createRequest = (script: string) => api<{ id: string }>("api/requests", {
      handle: created.handle, command: process.execPath, args: ["-e", script],
      injectEnv: "SGW_FALLBACK_TEST_TOKEN", workingDir: tmpHome, agentName: "Codex"
    });
    const removed = await createRequest("0");
    await createRequest("1");
    const queued = await api<{ pendingRequests: Array<{ id: string }> }>("api/state");
    const rowIndex = queued.pendingRequests.findIndex((request) => request.id === removed.id);
    const review = reviewAt(rowIndex);
    cdp = (await launchChrome(new URL("approvals", running.url).toString(), true)).cdp;
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('${review}'))`), "review row");
    await clickElement(cdp, `tbody tr:nth-child(${rowIndex + 1}) td:first-child`);
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${removed.id}"]'))`), "review sheet");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${review}')`), "review focus after Escape");
    await clickElement(cdp, review);
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${removed.id}"]'))`), "reopened review sheet");
    await cdp.eval(`document.querySelector('${review}').closest('tr').remove()`);
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement === document.querySelector('main.sgw-page-bg')"), "focus returned to page");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>("document.activeElement.matches('summary[data-approval-metadata-toggle]')")).toBe(true);
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>("document.activeElement.matches('input[aria-label=\"Search approval requests\"]')")).toBe(true);
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>("document.activeElement.matches('[data-bulk-mode]')")).toBe(true);
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement === document.querySelector('${reviewAt(0)}')`)).toBe(true);
    const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
    expect(state.requests.find((item) => item.id === removed.id)?.state).toBe("pending");
  }, 45_000);

  it("closes the search palette and continues keyboard navigation", async () => {
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    cdp = (await launchChrome(new URL("approvals", running.url).toString(), true)).cdp;
    const search = 'input[placeholder="Search or run a command..."]';
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(search)}))`), "search control");
    await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console");
    await cdp.eval("document.activeElement.blur(); document.body.focus()");
    let opened = false;
    for (let i = 0; i < 40; i++) {
      await key(cdp, "Tab");
      if (await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog] input[placeholder=\"Search commands...\"]'))")) { opened = true; break; }
    }
    expect(opened).toBe(true);
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]')"), "closed search palette");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(search)})`), "focus returned to search");
    await key(cdp, "Enter");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog] input[placeholder=\"Search commands...\"]'))"), "reopened palette with Enter");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(search)})`), "search focus after reopening");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement !== document.querySelector(${JSON.stringify(search)}) && !document.querySelector('[role=dialog]')`)).toBe(true);
    await cdp.eval("window.__shortcutFocus = document.activeElement; true");
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "k", code: "KeyK", windowsVirtualKeyCode: 75, modifiers: 2 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "k", code: "KeyK", windowsVirtualKeyCode: 75, modifiers: 2 });
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog] input[placeholder=\"Search commands...\"]'))"), "shortcut opens palette");
    await key(cdp, "Escape");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement === window.__shortcutFocus"), "focus returned after shortcut");
    await clickElement(cdp, search);
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog] input[placeholder=\"Search commands...\"]'))"), "mouse opens palette");
  }, 45_000);

  it("reviews and decides requests with a keyboard from the approvals table", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic keyboard test passphrase";
    process.env.SGW_DISABLE_UPDATE_CHECK = "1";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "synthetic-keyboard-test",
      type: "api-token",
      value: "synthetic-keyboard-token-1234567890",
      injectEnv: "SGW_KEYBOARD_TEST_TOKEN",
      allowedCommands: [process.execPath]
    });
    const createRequest = (script: string) => api<{ id: string; state: string; action: unknown }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", script],
      injectEnv: "SGW_KEYBOARD_TEST_TOKEN",
      workingDir: tmpHome,
      reason: "Synthetic keyboard review",
      agentName: "Codex"
    });
    const approved = await createRequest("'synthetic-approval-argument-marker'");
    const denied = await createRequest("'synthetic-denial-argument-marker'");
    expect(approved.state).toBe("pending");
    expect(denied.state).toBe("pending");

    const launched = await launchChrome(new URL("approvals", running.url).toString(), true);
    cdp = launched.cdp;
    const queued = await api<{ pendingRequests: Array<{ id: string }> }>("api/state");
    const review = reviewAt(queued.pendingRequests.findIndex((request) => request.id === approved.id));
    try {
      await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console flag");
    } catch (error) {
      throw new Error(`${String(error)}: ${await cdp.eval<string>("location.href + ' ' + document.body.innerText.slice(0, 300)")}`);
    }
    await waitFor(() => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length === 2"), "request rows");
    expect(await cdp.eval<boolean>(`Boolean(document.querySelector('${review}'))`)).toBe(true);
    const control = await cdp.eval<{ name: string; tag: string }>(`(() => {
      const button = document.querySelector('${review}');
      return { name: button.getAttribute('aria-label'), tag: button.tagName };
    })()`);
    expect(control.tag).toBe("BUTTON");
    expect(control.name).toMatch(/^Review pending request, row [12]$/);

    const direction = await cdp.eval<number>(`(() => {
      const buttons = [...document.querySelectorAll('[data-review-request]')];
      const index = buttons.indexOf(document.querySelector('${review}'));
      buttons[index === 0 ? 1 : 0].focus();
      return index === 0 ? 1 : 0;
    })()`);
    // Approve and Deny sit between neighbouring Review buttons
    for (let step = 0; step < 3; step++) {
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, modifiers: direction ? 8 : 0 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, modifiers: direction ? 8 : 0 });
    }
    expect(await cdp.eval<boolean>(`document.activeElement === document.querySelector('${review}')`)).toBe(true);
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))")).toBe(false);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${approved.id}"]'))`), "keyboard opened approval");
    const details = await cdp.eval<string>("document.querySelector('[role=dialog]').innerText");
    expect(details).toContain("Action");
    expect(details).toContain("Target");
    expect(details).toContain(tmpHome);
    expect(details).toContain(path.basename(process.execPath));
    expect(details).not.toContain("synthetic-approval-argument-marker");
    expect(approved.action).not.toEqual(denied.action);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]')"), "dismissed review");
    await waitFor(() => cdp!.eval<boolean>(`document.activeElement === document.querySelector('${review}')`), "focus returned after Escape");
    await tabAwayAndBack(cdp, review);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${approved.id}"]'))`), "reopened approval");
    await cdp.eval(`document.querySelector('[data-approve="${approved.id}"]').focus()`);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await waitFor(async () => (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.some((item) => item.id === approved.id && item.state === "approved"), "approved request");
    await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]')"), "closed approval");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement.matches('[data-pending-review-cell]')"), "focus is before the remaining pending Review");
    await key(cdp, "Tab");
    expect(await cdp.eval<boolean>(`document.activeElement === document.querySelector('${reviewAt(0)}')`)).toBe(true);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await waitFor(() => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${denied.id}"]'))`), "deny sheet");
    await cdp.eval("[...document.querySelectorAll('[role=dialog] button')].find(button => button.textContent.trim() === 'Deny').focus()");
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await waitFor(async () => (await api<{ requests: Array<{ id: string; state: string }> }>("api/state")).requests.some((item) => item.id === denied.id && item.state === "denied"), "denied request");
    await waitFor(() => cdp!.eval<boolean>("document.activeElement.matches('[data-approval-queue-search]')"), "focus returns to search when queue is finished");
    const result = await api<{ requests: Array<{ id: string; state: string; action: unknown }>; approvalGrants: unknown[]; approvalPolicyRules: unknown[] }>("api/state");
    expect(result.requests.find((item) => item.id === approved.id)?.action).toEqual(approved.action);
    expect(result.requests.find((item) => item.id === denied.id)?.action).toEqual(denied.action);
    expect(result.approvalGrants).toHaveLength(0);
    expect(result.approvalPolicyRules).toHaveLength(0);
    expect(launched.approvePostCount()).toBe(1);

    const execute = (id: string) => browserFetch("execute request", new URL(`api/requests/${id}/execute`, running!.url), {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SGW-Console-Token": running!.token },
      body: "{}"
    });
    expect((await execute(denied.id)).status).toBe(409);
    const execution = await execute(approved.id);
    expect(execution.status).toBe(200);
    expect(await browserStep("read execution response", execution.json())).toMatchObject({ exitCode: 0 });
    expect((await execute(approved.id)).status).toBe(409);
  }, 45_000);

  it("adds and completely removes display-only demo data from the native menu", async () => {
    running = await startConsoleServer({ port: 0 });
    const url = new URL("overview", running.url);
    url.searchParams.set("native-shell", "1");
    const launched = await launchChrome(url.toString());
    cdp = launched.cdp;

    await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console flag");
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector("[data-native-more-actions]"))'),
      "native more actions"
    );
    await clickElement(cdp, "[data-native-more-actions]");
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector("[data-demo-data-toggle]"))'),
      "demo data menu item"
    );
    await clickElement(cdp, "[data-demo-data-toggle]");

    await waitFor(
      () => cdp!.eval<boolean>(`localStorage.getItem("sgw.demo-data") === "1" && document.body.innerText.includes("Demo")`),
      "demo data"
    );
    await cdp.eval('history.pushState({}, "", "/policies?native-shell=1"); window.dispatchEvent(new PopStateEvent("popstate"))');
    await waitFor(
      () => cdp!.eval<boolean>('document.querySelectorAll("[data-policy-row]").length === 17'),
      "demo policies"
    );
    expect(await cdp.eval<boolean>('Array.from(document.querySelectorAll("[data-policy-row] button")).every((button) => button.disabled)')).toBe(true);

    await clickElement(cdp, "[data-native-more-actions]");
    await waitFor(
      () => cdp!.eval<boolean>('document.querySelector("[data-demo-data-toggle]")?.innerText.includes("Remove demo data")'),
      "remove demo data menu item"
    );
    await clickElement(cdp, "[data-demo-data-toggle]");
    await waitFor(
      () => cdp!.eval<boolean>('localStorage.getItem("sgw.demo-data") === null && document.querySelectorAll("[data-policy-row]").length === 0'),
      "removed demo data"
    );
  }, 45_000);

  it("expands a policy without changing its hardened edit path", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "policy-detail-browser-passphrase";
    running = await startConsoleServer({ port: 0 });
    const policy = await api<{ id: string }>("api/approval/policies", {
      name: "Detailed SSH policy",
      decision: "ask",
      priority: 7,
      agents: ["Codex"],
      actionKinds: ["ssh_session"],
      commands: ["ssh"],
      sshTargets: ["git@github.com"],
      sshPorts: [2222]
    });
    const launched = await launchChrome(new URL("policies", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-expand="${policy.id}"]'))`),
      "policy detail control"
    );
    await clickElement(cdp, `[data-policy-expand="${policy.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-detail="${policy.id}"]'))`),
      "expanded policy detail"
    );
    const detail = await cdp.eval<string>(`document.querySelector('[data-policy-detail="${policy.id}"]').innerText`);
    expect(detail).toContain("Evaluation order");
    expect(detail).toContain("git@github.com");
    expect(detail).toContain("2222");

    await clickElement(cdp, `[data-policy-edit="${policy.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog]'))"),
      "policy editor"
    );
    expect(await cdp.eval<boolean>(`Boolean(document.querySelector('[data-policy-detail="${policy.id}"]'))`)).toBe(true);
  }, 45_000);

  it("shows a release notification from the public update feed", async () => {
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
    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-update-banner]'))"),
      "update banner"
    );
    const banner = await cdp.eval<{ text: string; href: string }>(`(() => {
      const root = document.querySelector('[data-update-banner]');
      return { text: root.innerText, href: root.querySelector('a').href };
    })()`);
    expect(banner.text).toContain("s-gw 0.1.1 is available");
    expect(banner.href).toBe("https://github.com/sgateway/s-gw/releases/tag/v0.1.1");
  }, 45_000);

  it("opens actionable agent configuration and copies the MCP snippet", async () => {
    const binDir = path.join(tmpHome, "bin");
    mkdirSync(binDir, { recursive: true });
    const codexPath = path.join(binDir, "codex");
    writeFileSync(codexPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    chmodSync(codexPath, 0o755);
    const mcpPath = path.join(binDir, "s-gw-mcp");
    writeFileSync(mcpPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    chmodSync(mcpPath, 0o755);
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: binDir });
    const launched = await launchChrome(new URL("agents", running.url).toString());
    cdp = launched.cdp;

    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-mcp="codex"]\'))'),
      "Codex MCP action"
    );
    // found on this Mac but not set up: plain chip, Connect action, nothing counted yet
    const before = await cdp.eval<{ status: string; chip: string; action: string; summary: string; badge: string | null; quiet: string[] }>(`(() => {
      const card = document.querySelector('[data-agent-card="codex"]');
      return {
        status: card.dataset.agentStatus,
        chip: card.querySelector('[data-agent-chip]')?.textContent ?? '',
        action: card.querySelector('[data-agent-mcp]').textContent,
        summary: document.querySelector('[data-agent-summary]').textContent,
        badge: document.querySelector('[data-nav-count="agents"]')?.textContent ?? null,
        quiet: Array.from(document.querySelectorAll('[data-agent-group="not-found"] [data-agent-card]')).map((el) => el.dataset.agentStatus)
      };
    })()`);
    expect(before.status).toBe("not-connected");
    expect(before.chip).toBe("Not connected");
    expect(before.action).toBe("Connect");
    expect(before.summary).toBe("No agents connected yet");
    expect(before.badge).toBeNull();
    expect(before.quiet.length).toBeGreaterThan(0);
    expect(new Set(before.quiet)).toEqual(new Set(["not-found"]));
    const actionPoint = await cdp.eval<{ x: number; y: number }>(`(() => {
      const rect = document.querySelector('[data-agent-mcp="codex"]').getBoundingClientRect();
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    })()`);
    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });

    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-detail="codex"]\'))'),
      "Codex configuration sheet"
    );
    await waitFor(
      () => cdp!.eval<boolean>(`Array.from(document.querySelector('[data-agent-detail="codex"]').getAnimations({ subtree: true }))
        .every((animation) => animation.playState === 'finished')`),
      "Codex sheet animation"
    );
    const detailText = await cdp.eval<string>('document.querySelector(\'[data-agent-detail="codex"]\').innerText');
    expect(detailText).toContain("[mcp_servers.s-gw]");
    expect(detailText).toContain("s-gw run codex");
    expect(detailText).toContain("CodeGuard integration");
    expect(detailText).toContain("Connect");
    await cdp.eval('document.querySelector(\'[data-agent-install="codex"]\').click()');
    await waitFor(async () => {
      const state = await api<{ agents: Array<{ id: string; integration: { state: string } }> }>("api/state");
      return state.agents.find((agent) => agent.id === "codex")?.integration.state === "installed";
    }, "Codex managed installation");
    await waitFor(
      () => cdp!.eval<boolean>('!document.querySelector(\'[data-agent-detail="codex"]\')'),
      "Codex sheet closes after install"
    );
    await waitFor(
      () => cdp!.eval<boolean>(`document.querySelector('[data-agent-card="codex"]')?.dataset.agentStatus === 'connected'`),
      "Codex card shows Connected"
    );
    const after = await cdp.eval<{ chip: string; action: string; summary: string; badge: string | null; connectedCards: number }>(`(() => {
      const card = document.querySelector('[data-agent-card="codex"]');
      return {
        chip: card.querySelector('[data-agent-chip]').textContent,
        action: card.querySelector('[data-agent-mcp]').textContent,
        summary: document.querySelector('[data-agent-summary]').textContent,
        badge: document.querySelector('[data-nav-count="agents"]')?.textContent ?? null,
        connectedCards: document.querySelectorAll('[data-agent-status="connected"], [data-agent-status="update"]').length
      };
    })()`);
    expect(after.chip).toBe("Connected");
    expect(after.action).toBe("Manage");
    expect(after.connectedCards).toBe(1);
    expect(after.summary).toBe("1 connected");
    expect(after.badge).toBe("1");
    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: actionPoint.x, y: actionPoint.y, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>('Boolean(document.querySelector(\'[data-agent-uninstall="codex"]\'))'),
      "Codex managed uninstall action"
    );
    await cdp.eval(`(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async (value) => { window.__sgwCopiedSnippet = value; } }
      });
    })()`);

    await cdp.eval('document.querySelector("[data-copy-agent-snippet]").click()');
    await waitFor(
      () => cdp!.eval<boolean>('document.body.innerText.includes("MCP snippet copied")'),
      "MCP snippet copied toast"
    );
  }, 45_000);

  it("loads the shadcn console, shows readiness, and collapses repeated approve clicks to one POST", async () => {
    running = await startConsoleServer({ port: 0 });
    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;

    await waitFor(() => cdp!.eval<boolean>("Boolean(window.SGW_CONSOLE_LIVE)"), "live console flag");
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-readiness-banner]'))"),
      "readiness banner"
    );
    const readiness = await cdp.eval<string>("document.querySelector('[data-readiness-banner]').innerText");
    expect(readiness).toMatch(/s-gw setup/);

    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-browser",
      type: "api-token",
      value: "react-browser-secret-value-1234567890",
      injectEnv: "SGW_REACT_BROWSER_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_BROWSER_TOKEN",
      reason: "Codex React browser e2e"
    });
    expect(request.state).toBe("pending");

    await cdp.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0 && document.body.innerText.includes('Codex')"),
      "request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "approval sheet button"
    );
    await cdp.eval(`(function () {
      var btn = document.querySelector('[data-approve="${request.id}"]');
      for (var i = 0; i < 3; i++) {
        btn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      }
      return true;
    })()`);

    await waitFor(async () => {
      const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved";
    }, "request approved");
    expect(launched.approvePostCount()).toBe(1);
  }, 45_000);

  it("creates a scoped policy from the approval sheet without widening access", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser scoped policy passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-scoped-policy",
      type: "api-token",
      value: "react-scoped-policy-secret-value-1234567890",
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('scoped policy')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("approvals", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0"),
      "scoped policy request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "scoped policy approval sheet"
    );
    await cdp.eval(`(() => {
      const button = [...document.querySelectorAll('button')]
        .find((item) => item.textContent?.trim().startsWith('Allow for'));
      // the summary can push the footer below the fold, so bring it on screen like a user would
      button?.scrollIntoView({ block: "center" });
      button?.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      return Boolean(button);
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve-policy="${request.id}"]'))`),
      "scoped policy approval action"
    );
    await clickElement(cdp, `[data-approve-policy="${request.id}"]`);

    await waitFor(async () => {
      const state = await api<{
        requests: Array<{ id: string; state: string }>;
        approvalPolicyRules: Array<unknown>;
      }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved"
        && state.approvalPolicyRules.length === 1;
    }, "scoped policy approval");

    const state = await api<{
      approvalPolicyRules: Array<{
        id: string;
        decision: string;
        conditions: {
          handles?: string[];
          agents?: string[];
          actionKinds?: string[];
          commands?: string[];
          injectEnvs?: string[];
          workingDirs?: string[];
        };
      }>;
    }>("api/state");
    const rule = state.approvalPolicyRules[0];
    expect(rule).toBeDefined();
    if (!rule) {
      throw new Error("Expected the approval sheet to create one scoped policy rule.");
    }
    expect(rule.decision).toBe("allow");
    expect(rule.conditions).toMatchObject({
      handles: [created.handle],
      agents: ["codex"],
      actionKinds: ["env_command"],
      commands: [process.execPath],
      injectEnvs: ["SGW_REACT_SCOPED_POLICY_TOKEN"],
      workingDirs: [repoRoot]
    });

    const matchingRequest = await api<{
      state: string;
      approvalSource?: string;
      approvalPolicyRuleId?: string;
    }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('matching scope')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Matching scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(matchingRequest).toMatchObject({
      state: "approved",
      approvalSource: "policy",
      approvalPolicyRuleId: rule.id
    });

    const differentAgent = await api<{ state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('different agent')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: repoRoot,
      reason: "Different agent scoped policy browser e2e",
      agentName: "Claude"
    });
    expect(differentAgent.state).toBe("pending");

    const differentDirectory = await api<{ state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "console.log('different directory')"],
      injectEnv: "SGW_REACT_SCOPED_POLICY_TOKEN",
      workingDir: path.join(repoRoot, "other-directory"),
      reason: "Different directory scoped policy browser e2e",
      agentName: "Codex"
    });
    expect(differentDirectory.state).toBe("pending");

    await cdp.send("Page.navigate", { url: new URL("policies", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-policy-edit="${rule.id}"]'))`),
      "scoped policy edit action"
    );
    await clickElement(cdp, `[data-policy-edit="${rule.id}"]`);
    await waitFor(
      () => cdp!.eval<boolean>("document.body.innerText.includes('Exact credential bindings')"),
      "exact binding editor notice"
    );
    const lockedFields = await cdp.eval<{ credentialsLocked: boolean; envLocked: boolean }>(`(() => {
      const dialog = document.querySelector('[role="dialog"]');
      return {
        credentialsLocked: Boolean(dialog?.querySelector('[aria-label="Policy credentials"]')?.disabled),
        envLocked: Boolean(dialog?.querySelector('[aria-label="Policy environment variables"]')?.disabled)
      };
    })()`);
    expect(lockedFields).toEqual({ credentialsLocked: true, envLocked: true });

    expect(launched.approvePostCount()).toBe(0);
  }, 45_000);

  it("closes an approval sheet when another surface already approved the request", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser stale approval passphrase";
    running = await startConsoleServer({ port: 0 });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "browser-stale-approval",
      type: "api-token",
      value: "browser-stale-approval-secret-value-1234567890",
      injectEnv: "SGW_BROWSER_STALE_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "0"],
      injectEnv: "SGW_BROWSER_STALE_TOKEN",
      reason: "Codex stale approval browser e2e"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("approvals", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('tbody tr').length > 0"),
      "pending request row"
    );
    await cdp.eval("document.querySelector('tbody tr').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-approve="${request.id}"]'))`),
      "approval sheet button"
    );

    await api(`api/requests/${request.id}/approve`, {});
    await cdp.eval(`document.querySelector('[data-approve="${request.id}"]').click()`);

    await waitFor(
      () => cdp!.eval<boolean>(`!document.querySelector('[data-approve="${request.id}"]')`),
      "stale approval sheet closes"
    );
    const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
    expect(state.requests.find((item) => item.id === request.id)?.state).toBe("approved");
  }, 45_000);

  it("renders a real d3 Sankey chart and opens a shadcn Sheet for flow drill-in", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-sankey",
      type: "api-token",
      value: "react-sankey-secret-value-1234567890",
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      reason: "Codex React sankey"
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "2"],
      injectEnv: "SGW_REACT_SANKEY_TOKEN",
      reason: "Claude React sankey"
    });

    const ssh = await api<{ handle: string }>("api/secrets", {
      name: "react-sankey-ssh",
      type: "private-key",
      provider: "ssh",
      value: "react-sankey-ssh-private-key-value-1234567890",
      injectEnv: "SGW_REACT_SSH_KEY",
      allowedCommands: ["/usr/bin/ssh"]
    });
    const sshTargets = ["ubuntu@web-01.internal", "ubuntu@web-02.internal", "ec2-user@db-01.internal"];
    for (const target of sshTargets) {
      await api("api/requests", {
        handle: ssh.handle,
        command: "/usr/bin/ssh",
        args: [target],
        injectEnv: "SGW_REACT_SSH_KEY",
        reason: `Codex SSH access to ${target}`
      });
    }

    const launched = await launchChrome(new URL("usage-flow", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelector('[data-sankey]')?.getAttribute('data-engine') === 'd3-sankey'"),
      "d3 sankey"
    );

    const chart = await cdp.eval<{
      headings: string[];
      headingAnchors: string[];
      headingBounds: Array<{ left: number; right: number; text: string }>;
      links: number;
      nodes: number;
      rawSecretVisible: boolean;
      rows: number;
      svgBounds: { left: number; right: number };
    }>(`({
      headings: [...document.querySelectorAll('.sankey-heading')].map((node) => node.textContent),
      headingAnchors: [...document.querySelectorAll('.sankey-heading')].map((node) => node.getAttribute('text-anchor') || 'start'),
      headingBounds: [...document.querySelectorAll('.sankey-heading')].map((node) => {
        const rect = node.getBoundingClientRect();
        return { left: rect.left, right: rect.right, text: node.textContent };
      }),
      links: document.querySelectorAll('.sankey-link').length,
      nodes: document.querySelectorAll('.sankey-node').length,
      rawSecretVisible: document.body.innerText.includes('react-sankey-secret-value'),
      rows: document.querySelectorAll('tbody tr').length,
      svgBounds: (() => {
        const rect = document.querySelector('[data-sankey]').getBoundingClientRect();
        return { left: rect.left, right: rect.right };
      })()
    })`);
    expect(chart.headings).toEqual(["Agent", "Authentication type", "Target type"]);
    expect(chart.headingAnchors).toEqual(["start", "middle", "end"]);
    expect(chart.headingBounds[2].right).toBeLessThanOrEqual(chart.svgBounds.right);
    expect(chart.links).toBeGreaterThanOrEqual(2);
    expect(chart.nodes).toBeGreaterThanOrEqual(3);
    expect(chart.rows).toBeGreaterThanOrEqual(2);
    expect(chart.rawSecretVisible).toBe(false);

    await cdp.eval("document.querySelector('[data-flow-node=\"auth:ssh-private-key\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-slot=\"sheet-title\"]'))"),
      "flow sheet"
    );
    const sheetTitle = await cdp.eval<string>("document.querySelector('[data-slot=\"sheet-title\"]').textContent");
    expect(sheetTitle).toBe("SSH private key");
    const detail = await cdp.eval<{
      hasShadcnHandle: boolean;
      handleX: number;
      handleY: number;
      handleHeight: number;
      panelWidth: number;
      sheetWidth: number;
      entryCount: number;
      entryText: string;
    }>(`(() => {
      const handle = document.querySelector('[data-flow-detail-resize][data-slot="resizable-handle"]');
      const panel = document.querySelector('[data-flow-detail-panel]');
      const sheet = document.querySelector('[data-flow-detail-sheet]');
      const handleRect = handle?.getBoundingClientRect();
      const panelRect = panel?.getBoundingClientRect();
      const sheetRect = sheet?.getBoundingClientRect();
      return {
        hasShadcnHandle: Boolean(handle?.querySelector('div')),
        handleX: Math.round((handleRect?.left || 0) + (handleRect?.width || 0) / 2),
        handleY: Math.round((handleRect?.top || 0) + (handleRect?.height || 0) / 2),
        handleHeight: Math.round(handleRect?.height || 0),
        panelWidth: Math.round(panelRect?.width || 0),
        sheetWidth: Math.round(sheetRect?.width || 0),
        entryCount: document.querySelectorAll('[data-flow-entry]').length,
        entryText: document.querySelector('[data-flow-entries]')?.textContent || ''
      };
    })()`);
    expect(detail.hasShadcnHandle).toBe(true);
    expect(detail.handleHeight).toBeGreaterThan(500);
    expect(detail.panelWidth).toBeGreaterThan(450);
    expect(detail.sheetWidth).toBeGreaterThan(detail.panelWidth);
    expect(detail.entryCount).toBe(sshTargets.length);
    for (const target of sshTargets) expect(detail.entryText).toContain(target);

    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: detail.handleX, y: detail.handleY, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: detail.handleX - 120, y: detail.handleY, button: "left", buttons: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: detail.handleX - 120, y: detail.handleY, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>(`document.querySelector('[data-flow-detail-panel]').getBoundingClientRect().width > ${detail.panelWidth + 60}`),
      "resized flow sheet"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-slot=\"sheet-title\"]')?.textContent || ''")).toBe("SSH private key");

    await cdp.send("Input.dispatchMouseEvent", { type: "mousePressed", x: 20, y: 300, button: "left", clickCount: 1 });
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: 20, y: 300, button: "left", clickCount: 1 });
    await waitFor(
      () => cdp!.eval<boolean>("!document.querySelector('[data-slot=\"sheet-title\"]')"),
      "flow sheet dismissed outside"
    );
    expect(await cdp.eval<string>("location.pathname")).toBe("/usage-flow");
  }, 45_000);

  it("shows agents on the Overview card by most recent activity", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-agent-activity",
      type: "api-token",
      value: "react-agent-activity-secret-value-1234567890",
      injectEnv: "SGW_REACT_AGENT_ACTIVITY_TOKEN",
      allowedCommands: [process.execPath]
    });
    // Codex has the most requests, but Claude asked last, so it sorts first.
    const agents = ["Codex", "Codex", "Codex", "Cursor", "Claude", "claude-code"];
    for (const [index, agentName] of agents.entries()) {
      await api("api/requests", {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", String(index)],
        injectEnv: "SGW_REACT_AGENT_ACTIVITY_TOKEN",
        agentName
      });
      // keep created times distinct so the order does not depend on a same-millisecond tie
      await delay(5);
    }

    cdp = (await launchChrome(new URL("overview", running.url).toString())).cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-agent-activity-row]').length === 3"),
      "agent activity rows"
    );

    const read = () => cdp!.eval<{ range: string | null; rows: string[]; summary: string; trends: string[]; chips: string[] }>(`(() => ({
      range: document.querySelector('[data-agent-activity]')?.getAttribute('data-range') ?? null,
      rows: [...document.querySelectorAll('[data-agent-activity-row]')].map((row) => row.getAttribute('data-agent-activity-row')),
      summary: document.querySelector('[data-agent-activity-summary]')?.textContent ?? '',
      trends: [...document.querySelectorAll('[data-agent-activity-row] [data-trend]')].map((node) => node.getAttribute('data-trend')),
      chips: [...document.querySelectorAll('[data-agent-activity-row] .sgw-agent-activity-chip')].map((node) => node.textContent)
    }))()`);

    const initial = await read();
    expect(initial.range).toBe("14d");
    expect(initial.rows).toEqual(["profile:claudecode", "profile:cursor", "profile:codex"]);
    expect(initial.summary).toBe("3 agents with activity in 14 days · 3 active in the last 24 hours · 6 requests");
    expect(initial.trends).toEqual(["new", "new", "new"]);
    expect(initial.chips).toEqual(["Active", "Active", "Active"]);

    await cdp.eval("document.querySelector('[data-range-option=\"24h\"]').click()");
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[data-agent-activity]')?.getAttribute('data-range') === '24h'"), "24h range");
    expect((await read()).summary).toBe("3 agents with activity in the last 24 hours · 6 requests");
    expect(await cdp.eval<string | null>("localStorage.getItem('sgw.dashboard.agents.range')")).toBe("24h");

    const overflow = await cdp.eval<boolean>(`(() => {
      const panel = document.querySelector('[data-agent-activity]');
      return [...panel.querySelectorAll('[data-agent-activity-row]')].some((row) => row.scrollWidth > row.clientWidth + 1);
    })()`);
    expect(overflow).toBe(false);

    await cdp.eval("document.querySelector('.sgw-agent-activity-link').click()");
    await waitFor(() => cdp!.eval<boolean>("location.pathname === '/agents'"), "agents page link");
  }, 45_000);

  it("keeps every active agent reachable on the Overview card at every width", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-agent-reach",
      type: "api-token",
      value: "react-agent-reach-secret-value-1234567890",
      injectEnv: "SGW_REACT_AGENT_REACH_TOKEN",
      allowedCommands: [process.execPath]
    });
    const agents = ["Codex", "Claude", "Cursor", "Gemini", "Hermes", "OpenCode", "Windsurf", "Claude Desktop"];
    for (const [index, agentName] of agents.entries()) {
      await api("api/requests", {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", String(index)],
        injectEnv: "SGW_REACT_AGENT_REACH_TOKEN",
        agentName
      });
    }

    cdp = (await launchChrome(new URL("overview", running.url).toString())).cdp;
    for (const width of [360, 900, 1500]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 1000, deviceScaleFactor: 1, mobile: false });
      // The page from the last width still shows 8 rows, so tag it and wait for a
      // fresh document. Otherwise the row check can pass before the reload commits.
      await cdp.eval("window.__sgwBeforeReload = true; location.reload()");
      await waitFor(
        () => cdp!.eval<boolean>("!window.__sgwBeforeReload && document.querySelectorAll('[data-agent-activity-row]').length === 8"),
        `agent rows at ${width}px`
      );
      const panel = () => cdp!.eval<{ visible: number; hidden: number; inView: number; more: string | null }>(`(() => {
        const root = document.querySelector('[data-agent-activity]');
        const list = root.querySelector('[data-agent-activity-list]');
        const box = list.getBoundingClientRect();
        const inView = [...list.querySelectorAll('[data-agent-activity-row]')].filter((row) => {
          const r = row.getBoundingClientRect();
          return getComputedStyle(row).visibility !== 'hidden' && r.top >= box.top - 1 && r.bottom <= box.bottom + 1;
        }).length;
        return {
          visible: Number(root.getAttribute('data-visible-rows')),
          hidden: Number(root.getAttribute('data-hidden-rows')),
          inView,
          more: root.querySelector('[data-agent-activity-more]')?.textContent ?? null
        };
      })()`);
      await delay(150);
      const before = await panel();
      // nothing is dropped silently: every row is either whole on screen or counted on the button
      expect(before.visible + before.hidden, `width ${width}`).toBe(8);
      expect(before.inView, `width ${width}`).toBe(before.visible);
      // eight rows never fit the default card, so the expand path really runs
      expect(before.hidden, `width ${width}`).toBeGreaterThan(0);
      expect(before.more).toBe(`+${before.hidden} more`);

      await cdp.eval("document.querySelector('[data-agent-activity-more]').click()");
      await waitFor(() => cdp!.eval<boolean>("document.querySelector('[data-agent-activity]').getAttribute('data-expanded') === 'true'"), "expanded list");
      const reachable = await cdp.eval<number>(`(() => {
        const list = document.querySelector('[data-agent-activity-list]');
        let seen = 0;
        for (const row of list.querySelectorAll('[data-agent-activity-row]')) {
          row.scrollIntoView({ block: 'nearest' });
          const box = list.getBoundingClientRect();
          const r = row.getBoundingClientRect();
          if (getComputedStyle(row).visibility !== 'hidden' && r.top >= box.top - 1 && r.bottom <= box.bottom + 1) seen += 1;
        }
        return seen;
      })()`);
      expect(reachable, `width ${width}`).toBe(8);
      await cdp.eval("document.querySelector('[data-agent-activity-more]').click()");
    }
  }, 60_000);

  it("fits recent activity rows to the available panel height", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-recent-activity",
      type: "api-token",
      value: "react-recent-activity-secret-value-1234567890",
      injectEnv: "SGW_REACT_ACTIVITY_TOKEN",
      allowedCommands: [process.execPath]
    });
    for (let index = 0; index < 14; index++) {
      await api("api/requests", {
        handle: created.handle,
        command: process.execPath,
        args: ["-e", String(index)],
        injectEnv: "SGW_REACT_ACTIVITY_TOKEN",
        reason: `Codex adaptive activity ${index}`
      });
    }

    const launched = await launchChrome(new URL("overview", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-recent-activity-list] [data-overview-event-row]').length > 0"),
      "recent activity rows"
    );

    const resizeActivityPanel = async (height: number) => {
      await cdp!.eval(`(() => {
        const panel = document.querySelector('[data-recent-activity]')?.closest('.react-grid-item');
        if (!panel) return false;
        panel.style.height = '${height}px';
        return true;
      })()`);
      await waitFor(
        () => cdp!.eval<boolean>(`(() => {
          const list = document.querySelector('[data-recent-activity-list]');
          if (!list) return false;
          const panel = list.closest('.react-grid-item');
          const total = Number(list.getAttribute('data-total-rows'));
          const expected = Math.min(total, Math.max(1, Math.floor((list.getBoundingClientRect().height - 38) / 44)));
          const settled = Math.abs(panel.getBoundingClientRect().height - ${height}) < 2;
          return settled && Number(list.getAttribute('data-visible-rows')) === expected;
        })()`),
        `recent activity at ${height}px`
      );
      return cdp!.eval<{ availableHeight: number; contentHeight: number; detailCards: number; hasOldCompactRows: boolean; rows: number }>(`(() => {
        const list = document.querySelector('[data-recent-activity-list]');
        return {
          availableHeight: list.getBoundingClientRect().height,
          contentHeight: list.firstElementChild.getBoundingClientRect().height,
          detailCards: list.querySelectorAll('.sgw-event-flow-card').length,
          hasOldCompactRows: Boolean(list.querySelector('[data-activity-flow]')),
          rows: list.querySelectorAll('[data-overview-event-row]').length
        };
      })()`);
    };

    const shortPanel = await resizeActivityPanel(360);
    const tallPanel = await resizeActivityPanel(620);
    expect(tallPanel.rows).toBeGreaterThan(shortPanel.rows);
    expect(shortPanel.detailCards).toBe(0);
    expect(tallPanel.detailCards).toBe(0);
    expect(shortPanel.hasOldCompactRows).toBe(false);
    expect(tallPanel.hasOldCompactRows).toBe(false);
    expect(await cdp.eval<string>("document.querySelector('.sgw-recent-event-head span')?.textContent || ''")).toBe("Source");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[data-overview-event-row] > .sgw-event-source-cell .sgw-agent-icon'))")).toBe(true);
    const recentLayout = await cdp.eval<{ labels: string[]; widths: number[] }>(`(() => ({
      labels: [...document.querySelectorAll('[data-overview-event-row] .sgw-event-type-pill')].map((node) => node.textContent.trim()),
      widths: [...document.querySelectorAll('.sgw-recent-event-head > span')].map((node) => Math.round(node.getBoundingClientRect().width))
    }))()`);
    expect(recentLayout.labels.every((label) => /^\S+$/.test(label))).toBe(true);
    expect(recentLayout.widths[0]).toBeLessThan(recentLayout.widths[3]);
    expect(recentLayout.widths[1]).toBeLessThan(recentLayout.widths[2]);
    expect(shortPanel.contentHeight).toBeLessThanOrEqual(shortPanel.availableHeight + 1);
    expect(tallPanel.contentHeight).toBeLessThanOrEqual(tallPanel.availableHeight + 1);
  }, 45_000);

  it("keeps native-shell navigation and activity surfaces readable in light mode", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser light theme passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-light-theme",
      type: "api-token",
      value: "react-light-theme-secret-value-1234567890",
      injectEnv: "SGW_REACT_LIGHT_THEME_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_LIGHT_THEME_TOKEN",
      reason: "Codex light theme regression"
    });

    const launched = await launchChrome(new URL("overview?native-shell=1", running.url).toString());
    cdp = launched.cdp;
    await cdp.eval("localStorage.setItem('sgw.theme', 'light'); location.reload()");
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.classList.contains('light') && Boolean(document.querySelector('[data-recent-activity-list]'))"),
      "light overview"
    );

    const overviewTheme = await cdp.eval<{
      navText: number[][];
      recentBackground: number[];
      recentHeadText: number[];
      recentText: number[];
      recentStatusText: number[];
    }>(`(() => {
      const channels = (value) => (value.match(/[\\d.]+/g) || []).slice(0, 3).map(Number);
      const inactiveNav = [...document.querySelectorAll('.sgw-sidebar-nav-button')]
        .filter((node) => node.getAttribute('data-active') !== 'true');
      const recent = document.querySelector('.sgw-recent-event-list');
      const row = document.querySelector('[data-overview-event-row]');
      return {
        navText: inactiveNav.map((node) => channels(getComputedStyle(node).color)),
        recentBackground: channels(getComputedStyle(recent).backgroundColor),
        recentHeadText: channels(getComputedStyle(document.querySelector('.sgw-recent-event-head')).color),
        recentText: channels(getComputedStyle(row).color),
        recentStatusText: channels(getComputedStyle(row.querySelector('.sgw-event-status')).color)
      };
    })()`);
    expect(overviewTheme.navText.length).toBeGreaterThan(0);
    expect(overviewTheme.navText.every((color) => Math.max(...color) < 100)).toBe(true);
    expect(Math.min(...overviewTheme.recentBackground)).toBeGreaterThan(230);
    expect(Math.max(...overviewTheme.recentHeadText)).toBeLessThan(100);
    expect(Math.max(...overviewTheme.recentText)).toBeLessThan(100);
    expect(Math.max(...overviewTheme.recentStatusText)).toBeLessThan(210);

    await cdp.send("Page.navigate", { url: new URL("activity?native-shell=1", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.classList.contains('light') && Boolean(document.querySelector('[data-event-log-card] .sgw-event-flow-card'))"),
      "light activity"
    );
    const activityTheme = await cdp.eval<{
      cardBackground: number[];
      detailBackground: number[];
      detailCardBackground: number[];
      detailTitle: number[];
      queryBackground: number[];
      rowText: number[];
      rowStatusText: number[];
    }>(`(() => {
      const channels = (value) => (value.match(/[\\d.]+/g) || []).slice(0, 3).map(Number);
      return {
        cardBackground: channels(getComputedStyle(document.querySelector('[data-event-log-card]')).backgroundColor),
        detailBackground: channels(getComputedStyle(document.querySelector('.sgw-event-detail-stage')).backgroundColor),
        detailCardBackground: channels(getComputedStyle(document.querySelector('.sgw-event-flow-card')).backgroundColor),
        detailTitle: channels(getComputedStyle(document.querySelector('.sgw-event-flow-title')).color),
        queryBackground: channels(getComputedStyle(document.querySelector('.sgw-event-query')).backgroundColor),
        rowText: channels(getComputedStyle(document.querySelector('[data-event-row]')).color),
        rowStatusText: channels(getComputedStyle(document.querySelector('[data-event-row] .sgw-event-status')).color)
      };
    })()`);
    expect(Math.min(...activityTheme.cardBackground)).toBeGreaterThan(230);
    expect(Math.min(...activityTheme.detailBackground)).toBeGreaterThan(230);
    expect(Math.min(...activityTheme.detailCardBackground)).toBeGreaterThan(230);
    expect(Math.max(...activityTheme.detailTitle)).toBeLessThan(100);
    expect(Math.min(...activityTheme.queryBackground)).toBeGreaterThan(230);
    expect(Math.max(...activityTheme.rowText)).toBeLessThan(100);
    expect(Math.max(...activityTheme.rowStatusText)).toBeLessThan(210);
  }, 45_000);

  it("uses a compact settings switcher and saves readable duration choices", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser settings passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/approval", { mode: "per-transaction", durationMs: 42 * 60 * 1000 });
    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-settings-grant",
      type: "api-token",
      value: "react-settings-secret-value-1234567890",
      injectEnv: "SGW_REACT_SETTINGS_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_SETTINGS_TOKEN",
      reason: "Codex settings reusable grant",
      agentName: "Codex"
    });
    await api(`api/requests/${request.id}/approve`, {
      mode: "timed-session",
      durationMs: 15 * 60 * 1000,
      agentScope: "any-agent"
    });

    const launched = await launchChrome(new URL("settings?native-shell=1", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"approvals\"]'))"),
      "settings approval panel"
    );

    const desktop = await cdp.eval<{
      durationDisabled: boolean;
      nav: { bottom: number; height: number; left: number; width: number };
      panel: { left: number; top: number; width: number };
      rawMillisecondsVisible: boolean;
      selected: string[];
      tabTops: number[];
      tabs: number;
      warning: string;
    }>(`(() => {
      const nav = document.querySelector('[data-settings-nav]').getBoundingClientRect();
      const panelNode = document.querySelector('[data-settings-panel="approvals"]');
      const panel = panelNode.getBoundingClientRect();
      const tabs = [...document.querySelectorAll('[data-settings-tab]')];
      return {
        durationDisabled: document.querySelector('[data-settings-duration]').disabled,
        nav: { bottom: nav.bottom, height: nav.height, left: nav.left, width: nav.width },
        panel: { left: panel.left, top: panel.top, width: panel.width },
        rawMillisecondsVisible: document.body.innerText.includes(String(42 * 60 * 1000)),
        selected: tabs.filter((tab) => tab.getAttribute('aria-selected') === 'true').map((tab) => tab.getAttribute('data-settings-tab')),
        tabTops: tabs.map((tab) => Math.round(tab.getBoundingClientRect().top)),
        tabs: tabs.length,
        warning: panelNode.querySelector('[data-slot="card-footer"]').innerText
      };
    })()`);
    expect(desktop.tabs).toBe(3);
    expect(new Set(desktop.tabTops).size).toBe(1);
    expect(desktop.nav.height).toBeLessThan(100);
    expect(desktop.panel.top).toBeGreaterThan(desktop.nav.bottom);
    expect(Math.abs(desktop.panel.left - desktop.nav.left)).toBeLessThan(2);
    expect(Math.abs(desktop.panel.width - desktop.nav.width)).toBeLessThan(2);
    expect(desktop.durationDisabled).toBe(true);
    expect(desktop.rawMillisecondsVisible).toBe(false);
    expect(desktop.selected).toEqual(["approvals"]);
    expect(desktop.warning).toContain("Saving clears 1 active reusable grant");

    await clickElement(cdp, '[data-settings-tab="grants"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"grants\"]'))"),
      "settings grants panel"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-settings-tab=\"grants\"]').getAttribute('aria-selected')")).toBe("true");
    const grantsText = await cdp.eval<string>("document.querySelector('[data-settings-panel=\"grants\"]').innerText");
    expect(grantsText).toContain("1 active");
    expect(grantsText).toContain("Reuse for a time window");

    await clickElement(cdp, '[data-settings-tab="about"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"about\"]'))"),
      "settings about panel"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-settings-panel=\"about\"]').innerText")).toContain("Store location");

    await clickElement(cdp, '[data-settings-tab="approvals"]');
    await waitFor(
      () => cdp!.eval<boolean>("Boolean(document.querySelector('[data-settings-panel=\"approvals\"]'))"),
      "settings approval panel restored"
    );
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for a time window");
    await waitFor(
      () => cdp!.eval<boolean>("!document.querySelector('[data-settings-duration]').disabled"),
      "settings duration enabled"
    );
    await chooseSelectOption(cdp, "[data-settings-duration]", "1 hour");
    await chooseSelectOption(cdp, "[data-settings-duration]", "Current setting · 42 minutes");
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("Current setting · 42 minutes");
    await chooseSelectOption(cdp, "[data-settings-duration]", "1 hour");
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for this login session");
    expect(await cdp.eval<boolean>("document.querySelector('[data-settings-duration]').disabled")).toBe(true);
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("1 hour");
    await chooseSelectOption(cdp, "[data-settings-mode]", "Reuse for a time window");
    expect(await cdp.eval<boolean>("document.querySelector('[data-settings-duration]').disabled")).toBe(false);
    expect(await cdp.eval<string>("document.querySelector('[data-settings-duration]').innerText.trim()")).toBe("1 hour");

    await clickElement(cdp, "[data-settings-save]");
    await waitFor(async () => {
      const saved = await api<{
        approvalGrants: unknown[];
        approvalSettings: { durationMs: number; mode: string };
      }>("api/state");
      return saved.approvalSettings.mode === "timed-session"
        && saved.approvalSettings.durationMs === 60 * 60 * 1000
        && saved.approvalGrants.length === 0;
    }, "settings saved");

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 1,
      mobile: false
    });
    await waitFor(
      () => cdp!.eval<boolean>("document.documentElement.clientWidth === 390"),
      "settings mobile viewport"
    );
    const mobile = await cdp.eval<{ descriptionsHidden: boolean; navHeight: number; overflow: number; tabTops: number[] }>(`(() => {
      const nav = document.querySelector('[data-settings-nav]');
      const tabs = [...document.querySelectorAll('[data-settings-tab]')];
      const descriptions = tabs.map((tab) => tab.querySelector('.text-xs'));
      return {
        descriptionsHidden: descriptions.every((node) => getComputedStyle(node).display === 'none'),
        navHeight: nav.getBoundingClientRect().height,
        overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        tabTops: tabs.map((tab) => Math.round(tab.getBoundingClientRect().top))
      };
    })()`);
    expect(new Set(mobile.tabTops).size).toBe(1);
    expect(mobile.navHeight).toBeLessThan(130);
    expect(mobile.descriptionsHidden).toBe(true);
    expect(mobile.overflow).toBeLessThanOrEqual(1);
  }, 45_000);

  it("sorts, searches, and filters activity and audit columns", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-event-controls",
      type: "api-token",
      value: "react-event-controls-secret-value-1234567890",
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      allowedCommands: [process.execPath]
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      reason: "Activity controls alpha",
      agentName: "Codex"
    });
    await api("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "2"],
      injectEnv: "SGW_REACT_EVENT_TOKEN",
      reason: "Activity controls beta",
      agentName: "Claude"
    });

    const launched = await launchChrome(new URL("activity", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-event-row]').length >= 2"),
      "activity event rows"
    );

    const activityTable = await cdp.eval<{
      firstHeader: string;
      firstCellHasIcon: boolean;
      sortButtons: number;
    }>(`(() => ({
      firstHeader: document.querySelector('[data-sort-column]')?.textContent?.trim() || '',
      firstCellHasIcon: Boolean(document.querySelector('[data-event-row] td:first-child .sgw-agent-icon')),
      sortButtons: document.querySelectorAll('[data-sort-column]').length
    }))()`);
    expect(activityTable.firstHeader).toContain("Source");
    expect(activityTable.firstCellHasIcon).toBe(true);
    expect(activityTable.sortButtons).toBe(8);

    await setEventSearch(cdp, "Claude");
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Claude'));
      })()`),
      "activity global search"
    );
    await setEventSearch(cdp, "");

    await cdp.eval("document.querySelector('.sgw-event-filter-button').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-event-filter-row]'))"), "activity filter row");
    await cdp.eval(`(() => {
      const input = document.querySelector('[data-event-filter-row] input');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(input, 'Codex');
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const apply = [...document.querySelectorAll('[data-event-filter-row] button')].find((button) => button.textContent.includes('Apply filter'));
      apply.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Codex'));
      })()`),
      "activity source filter"
    );
    await cdp.eval("document.querySelector('.sgw-event-reset').dispatchEvent(new MouseEvent('click', { bubbles: true }))");

    await cdp.eval("document.querySelector('[data-sort-column=\"source\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column=\"source\"]').closest('th').getAttribute('aria-sort')")).toBe("ascending");
    await cdp.eval("document.querySelector('[data-sort-column=\"source\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column=\"source\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");

    await cdp.send("Page.navigate", { url: new URL("audit", running.url).toString() });
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-event-row]').length >= 2"),
      "audit event rows"
    );
    expect(await cdp.eval<string>("document.querySelector('[data-sort-column]')?.textContent?.trim() || ''")).toContain("Event type");
    await cdp.eval("document.querySelector('.sgw-event-filter-button').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-event-filter-row]'))"), "audit filter row");
    await cdp.eval(`(() => {
      const input = document.querySelector('[data-event-filter-row] input');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(input, 'Request');
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const apply = [...document.querySelectorAll('[data-event-filter-row] button')].find((button) => button.textContent.includes('Apply filter'));
      apply.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    })()`);
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const rows = [...document.querySelectorAll('[data-event-row]')];
        return rows.length > 0 && rows.every((row) => row.querySelector('td')?.textContent?.includes('Request'));
      })()`),
      "audit event type filter"
    );
  }, 45_000);

  it("shows duplicate settings in the credential list, details and review candidates", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic duplicate settings passphrase";
    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const value = ["synthetic", "duplicate", "settings", "value", "123456789"].join("-");
    for (const injectEnv of ["FIRST_TOKEN", "SECOND_TOKEN"]) {
      await api("api/secrets", { name: "Synthetic duplicate", type: "api-token", value, injectEnv, allowedCommands: [] });
    }
    cdp = (await launchChrome(new URL("credentials", running.url).toString())).cdp;
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-credential-row] [data-duplicate-settings]'))"), "duplicate settings marker");
    expect(await cdp.eval<number>("document.querySelectorAll('[data-credential-row]').length")).toBe(1);
    await cdp.eval("document.querySelector('[data-credential-row]').click()");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-duplicate-settings-detail]'))"), "duplicate settings detail");
    const detail = await cdp.eval<string>("document.querySelector('[data-duplicate-settings-detail]').textContent");
    expect(detail).toContain("FIRST_TOKEN, SECOND_TOKEN");
    expect(detail).toContain("Current injection setting: SECOND_TOKEN");
    expect(detail).not.toContain(value);
    await key(cdp, "Escape");
    await cdp.eval("document.querySelector('[data-nav=credential-usage]').click()");
    await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[data-usage-row] [data-duplicate-settings]'))"), "duplicate in review candidates");
    const review = await cdp.eval<string>("document.querySelector('[data-usage-row] [data-duplicate-settings]').textContent");
    expect(review).toContain("FIRST_TOKEN, SECOND_TOKEN");
    expect(review).toContain("Current injection setting: SECOND_TOKEN");
    expect(review).not.toContain(value);
    expect(await cdp.eval<string>("document.body.innerText")).not.toContain(value);
  }, 45_000);

  it("shows newest credentials first and supports credential search and sorting", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/secrets", {
      name: "Alpha older credential",
      type: "api-token",
      value: "alpha-credential-value-1234567890",
      injectEnv: "SGW_ALPHA_TOKEN",
      allowedCommands: [process.execPath]
    });
    await delay(10);
    await api("api/secrets", {
      name: "Zulu newest credential",
      type: "api-token",
      value: "zulu-credential-value-1234567890",
      injectEnv: "SGW_ZULU_TOKEN",
      allowedCommands: [process.execPath]
    });

    const launched = await launchChrome(new URL("credentials", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-credential-row]').length === 2"),
      "credential rows"
    );

    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"updated\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");
    expect(await firstCredentialName(cdp)).toBe("Zulu newest credential");

    await setCredentialSearch(cdp, "Alpha");
    await waitFor(
      async () => (await credentialNames(cdp!)).join(",") === "Alpha older credential",
      "credential search"
    );
    await setCredentialSearch(cdp, "");
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-credential-row]').length === 2"),
      "cleared credential search"
    );

    await cdp.eval("document.querySelector('[data-credential-sort=\"name\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => (await firstCredentialName(cdp!)) === "Alpha older credential", "ascending credential name sort");
    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"name\"]').closest('th').getAttribute('aria-sort')")).toBe("ascending");

    await cdp.eval("document.querySelector('[data-credential-sort=\"name\"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => (await firstCredentialName(cdp!)) === "Zulu newest credential", "descending credential name sort");
    expect(await cdp.eval<string>("document.querySelector('[data-credential-sort=\"name\"]').closest('th').getAttribute('aria-sort')")).toBe("descending");
  }, 45_000);

  it("pastes an AWS-shaped key, adds a custom Secret field, saves linked handles and lists them", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });
    // assembled at runtime so the source holds nothing that looks like a key
    const fakeKeyId = ["AK", "IA", "SYNTHETIC", "0".repeat(7)].join("");
    const fakeSecret = ["synthetic", "-secret-", "x".repeat(24)].join("");
    const fakeSession = ["synthetic", "-session-", "y".repeat(16)].join("");
    const dialog = "[data-slot=dialog-content]";
    const launched = await launchChrome("about:blank");
    cdp = launched.cdp;
    const client = cdp;
    const bodies: Array<Record<string, any>> = [];
    await client.send("Fetch.enable", { patterns: [{ urlPattern: "*/api/secrets", requestStage: "Request" }] });
    client.on((message) => {
      if (message.method !== "Fetch.requestPaused") return;
      const { requestId, request } = message.params as { requestId: string; request: { method: string; postData?: string } };
      if (request.method !== "POST") {
        void client.send("Fetch.continueRequest", { requestId });
        return;
      }
      const body = JSON.parse(request.postData ?? "{}");
      bodies.push(body);
      // the test daemon has no OS credential store, so keep these handles in the local store
      const postData = Buffer.from(JSON.stringify({ ...body, backend: "local" })).toString("base64");
      void client.send("Fetch.continueRequest", { requestId, postData });
    });
    await client.send("Page.navigate", { url: new URL("credentials", running.url).toString() });

    const trigger = ".sgw-topbar [data-slot=dialog-trigger]";
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector(${JSON.stringify(trigger)}))`), "Add credential trigger");
    await clickElement(client, trigger);
    await waitFor(() => client.eval<boolean>(`document.activeElement === document.querySelector('${dialog} [data-add-credential-paste]')`), "paste target focused");
    await client.eval(`(() => {
      const data = new DataTransfer();
      data.setData("text/plain", ${JSON.stringify(fakeKeyId)});
      document.querySelector('${dialog} [data-add-credential-paste]').dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
    })()`);
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${dialog} [data-add-credential-step=template]'))`), "template step");
    expect(await client.eval<string>(`document.querySelector('${dialog} [role=status]')?.textContent || ''`)).toContain("Detected AWS access key");
    expect(await client.eval<string>(`document.querySelector('${dialog} [data-focus-target=title]').value`)).toBe("AWS access key");
    expect(await client.eval<string[]>(`[...document.querySelectorAll('${dialog} [data-field-env]')].map((input) => input.value)`))
      .toEqual(["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"]);
    // the pasted value only lives in its input, never in visible text
    expect(await client.eval<boolean>(`document.body.innerText.includes(${JSON.stringify(fakeKeyId)})`)).toBe(false);
    expect(await client.eval<boolean>(`document.querySelector('${dialog} [data-add-credential-save]').disabled`)).toBe(true);

    const focusLabelled = (label: string) => client.eval(`(() => {
      const target = [...document.querySelectorAll('${dialog} label')].find((node) => node.textContent.trim() === ${JSON.stringify(label)});
      const input = document.getElementById(target.htmlFor);
      input.focus();
      input.select?.();
    })()`);
    await focusLabelled("Secret access key");
    await client.send("Input.insertText", { text: fakeSecret });

    await clickElement(client, `${dialog} [data-add-field=secret]`);
    await waitFor(() => client.eval<boolean>(`document.querySelectorAll('${dialog} [data-add-credential-field]').length === 4
      && document.activeElement === [...document.querySelectorAll('${dialog} [data-field-value]')].at(-1)`), "new Secret field focused");
    await client.send("Input.insertText", { text: fakeSession });
    await client.eval(`(() => { const input = [...document.querySelectorAll('${dialog} [data-field-label]')].at(-1); input.focus(); input.select(); })()`);
    await client.send("Input.insertText", { text: "Session token" });
    await client.eval(`[...document.querySelectorAll('${dialog} [data-field-env]')].at(-1).focus()`);
    await client.send("Input.insertText", { text: "AWS_SESSION_TOKEN" });
    expect(await client.eval<string>(`[...document.querySelectorAll('${dialog} [data-field-value]')].at(-1).type`)).toBe("password");

    await waitFor(() => client.eval<boolean>(`!document.querySelector('${dialog} [data-add-credential-save]').disabled`), "Save enabled");
    await clickElement(client, `${dialog} [data-add-credential-save]`);
    await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${dialog} [data-add-credential-step=saved]'))`), "saved step");

    expect(bodies.map((body) => [body.name, body.type, body.injectEnv, body.allowedCommands])).toEqual([
      ["AWS access key Access key ID", "access-key", "AWS_ACCESS_KEY_ID", ["aws"]],
      ["AWS access key Secret access key", "access-key", "AWS_SECRET_ACCESS_KEY", ["aws"]],
      ["AWS access key Session token", "api-token", "AWS_SESSION_TOKEN", ["aws"]]
    ]);
    const saved = await client.eval<string[]>(`[...document.querySelectorAll('${dialog} [data-saved-handle]')].map((node) => node.textContent.trim())`);
    expect(saved).toHaveLength(3);
    expect(bodies[0]!.details).toEqual({ item: "AWS access key", field: "Access key ID" });
    expect(bodies[1]!.details).toEqual({ item: "AWS access key", field: "Secret access key", linkedTo: saved[0] });
    expect(bodies[2]!.details).toEqual({ item: "AWS access key", field: "Session token", linkedTo: saved[0] });
    const savedText = await client.eval<string>("document.body.innerText");
    for (const value of [fakeKeyId, fakeSecret, fakeSession]) expect(savedText.includes(value)).toBe(false);
    expect(await client.eval<string>(`document.querySelector('${dialog} [data-add-credential-hint]').textContent`))
      .toBe('Use the s-gw handle "AWS access key" to run aws commands.');

    await clickElement(client, `${dialog} [data-add-credential-rule]`);
    await waitFor(() => client.eval<boolean>(`[...document.querySelectorAll('${dialog} input')].some((input) => input.value === "AWS access key approval")`), "prefilled policy form");
    await key(client, "Escape");
    await waitFor(() => client.eval<boolean>(`!document.querySelector('${dialog}')`), "policy form closed");

    await waitFor(async () => {
      const names = await credentialNames(client);
      return ["AWS access key Access key ID", "AWS access key Secret access key", "AWS access key Session token"].every((name) => names.includes(name));
    }, "new handles listed on the Credentials page");
    const state = await api<{ handles: Array<{ handle: string; details?: { linkedTo?: string } }> }>("api/state");
    expect(state.handles.filter((handle) => handle.details?.linkedTo === saved[0]).map((handle) => handle.handle).sort()).toEqual([saved[1], saved[2]].sort());
  }, 60_000);

  it("uses one policy status control and toggles its state", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    await api("api/approval/policies", {
      name: "Single status control",
      enabled: true,
      priority: 10,
      decision: "ask",
      agents: ["Codex"]
    });

    const launched = await launchChrome(new URL("policies", running.url).toString());
    cdp = launched.cdp;
    await waitFor(
      () => cdp!.eval<boolean>("document.querySelectorAll('[data-policy-status]').length === 1"),
      "policy status control"
    );

    const enabledState = await cdp.eval<{ checked: string | null; icons: number; switches: number; text: string }>(`(() => {
      const control = document.querySelector('[data-policy-status]');
      return {
        checked: control.getAttribute('aria-checked'),
        icons: control.querySelectorAll('svg').length,
        switches: document.querySelectorAll('[data-slot="switch"]').length,
        text: control.textContent.trim()
      };
    })()`);
    expect(enabledState).toEqual({ checked: "true", icons: 1, switches: 0, text: "Enabled" });

    await cdp.eval("document.querySelector('[data-policy-status]').dispatchEvent(new MouseEvent('click', { bubbles: true }))");
    await waitFor(async () => {
      const state = await api<{ approvalPolicyRules: Array<{ enabled: boolean }> }>("api/state");
      return state.approvalPolicyRules[0]?.enabled === false;
    }, "disabled policy state");
    await waitFor(
      () => cdp!.eval<boolean>(`(() => {
        const control = document.querySelector('[data-policy-status]');
        return control?.getAttribute('aria-checked') === 'false' && control.textContent.trim() === 'Disabled';
      })()`),
      "disabled policy control"
    );
  }, 45_000);

  it("serves the compact menubar React route", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "browser react passphrase";
    running = await startConsoleServer({ port: 0 });

    const created = await api<{ handle: string }>("api/secrets", {
      name: "react-menubar",
      type: "api-token",
      value: "react-menubar-secret-value-1234567890",
      injectEnv: "SGW_REACT_MENUBAR_TOKEN",
      allowedCommands: [process.execPath]
    });
    const request = await api<{ id: string; state: string }>("api/requests", {
      handle: created.handle,
      command: process.execPath,
      args: ["-e", "1"],
      injectEnv: "SGW_REACT_MENUBAR_TOKEN",
      reason: "Codex React menubar"
    });
    expect(request.state).toBe("pending");

    const launched = await launchChrome(new URL("menubar", running.url).toString());
    cdp = launched.cdp;
    await waitFor(() => cdp!.eval<boolean>("document.body.innerText.includes('Approval queue')"), "menubar route");

    const text = await cdp.eval<string>("document.body.innerText");
    expect(text).toContain("1 pending request in the live queue");
    expect(text).toContain("Handles");
    expect(text).toContain("Agents");

    await waitFor(
      () => cdp!.eval<boolean>(`Boolean(document.querySelector('[data-menubar-approve="${request.id}"]'))`),
      "menubar approve button"
    );
    await cdp.eval(`(function () {
      var btn = document.querySelector('[data-menubar-approve="${request.id}"]');
      for (var i = 0; i < 3; i++) {
        btn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      }
      return true;
    })()`);

    await waitFor(async () => {
      const state = await api<{ requests: Array<{ id: string; state: string }> }>("api/state");
      return state.requests.find((item) => item.id === request.id)?.state === "approved";
    }, "menubar request approved");
    expect(launched.approvePostCount()).toBe(1);
  }, 30_000);

  it("shows the plain-language summary and the Always allow scope before a decision", async () => {
    process.env.SGW_MASTER_PASSPHRASE = "synthetic approval summary browser passphrase";
    const shots = process.env.SGW_APPROVAL_SUMMARY_SHOTS;
    const script = path.join(tmpHome, "deployctl");
    writeFileSync(script, "#!/bin/sh\nexit 0\n");
    chmodSync(script, 0o755);
    const store = new SecretStore();
    const storedValue = ["synthetic", "browser", "summary", "value", "4hx8"].join("-");
    const secret = await store.addSecret({
      name: "Synthetic GitHub token", type: "api-token", value: storedValue,
      policy: { allowedCommands: [script, process.execPath, "s-gw:https-request"], allowedDestinations: ["api.github.com:443"] }
    });
    const unknown = await store.createRequest(secret.handle, {
      kind: "env_command", command: script, args: ["ship", "--token", "flag-hidden-value", storedValue], injectEnv: "DEPLOY_TOKEN", timeoutMs: 30_000
    }, "synthetic unknown", { agentName: "Codex", env: {} });
    const http = await store.createRequest(secret.handle, buildHttpRequestAction({
      url: "https://api.github.com/repos/sgateway/s-gw/pulls", method: "POST", headers: { "content-type": "application/json" }, body: "{}", auth: { kind: "bearer" }
    }), "synthetic http", { agentName: "Claude", env: {} });
    const node = await store.createRequest(secret.handle, {
      kind: "env_command", command: process.execPath, args: ["scripts/release.mjs", "--channel", "beta"], injectEnv: "GITHUB_TOKEN", timeoutMs: 30_000
    }, "synthetic node", { agentName: "Claude", env: {} });
    for (const created of [unknown, http, node]) expect(created.state).toBe("pending");

    running = await startConsoleServer({ port: 0, agentHomeDir: tmpHome, agentPathEnv: tmpHome });
    const launched = await launchChrome("about:blank", true);
    cdp = launched.cdp;
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
    const shoot = async (name: string) => {
      if (!shots) return;
      const { data } = await cdp!.send("Page.captureScreenshot", { format: "png" }) as { data: string };
      writeFileSync(path.join(shots, `${name}.png`), Buffer.from(data, "base64"));
    };
    await cdp.send("Page.navigate", { url: new URL("approvals", running.url).toString() });
    await waitFor(() => cdp!.eval<boolean>("document.querySelectorAll('[data-approval-summary-line]').length === 3"), "three summary lines");
    const lines = await cdp.eval<string[]>("[...document.querySelectorAll('[data-approval-summary-line]')].map((el) => el.textContent)");
    expect(lines).toEqual(expect.arrayContaining([
      "run deployctl (custom script; arguments not interpreted)",
      "send POST to api.github.com/repos/sgateway/s-gw/pulls",
      expect.stringMatching(/^run the node script release\.mjs/)
    ]));
    await shoot("approvals-queue");

    const openRow = async (text: string) => {
      await cdp!.eval(`(() => {
        const row = [...document.querySelectorAll('tbody tr')].find((tr) => tr.textContent.includes(${JSON.stringify(text)}));
        row.querySelector('[data-review-request]').setAttribute('data-summary-target', '');
        return true;
      })()`);
      await clickElement(cdp!, "[data-summary-target]");
      await waitFor(() => cdp!.eval<boolean>("Boolean(document.querySelector('[role=dialog] [data-approval-summary]'))"), `summary for ${text}`);
    };
    const closeSheet = async () => {
      await key(cdp!, "Escape");
      await waitFor(() => cdp!.eval<boolean>("!document.querySelector('[role=dialog]')"), "sheet closed");
      await cdp!.eval("document.querySelector('[data-summary-target]')?.removeAttribute('data-summary-target')");
    };

    await openRow("run deployctl");
    const unknownText = await cdp.eval<string>("document.querySelector('[role=dialog] [data-approval-summary]').innerText");
    expect(unknownText).toContain("Synthetic GitHub token (api-token) as DEPLOY_TOKEN");
    expect(unknownText).toContain("Arguments (2 sensitive values hidden)");
    expect(unknownText).not.toContain("deployctl ship");
    await cdp.eval("document.querySelector('[role=dialog] [data-approval-summary-arguments] summary').click()");
    await waitFor(() => cdp!.eval<boolean>("document.querySelector('[data-approval-summary-arguments]').open"), "arguments expanded");
    expect(await cdp.eval<string>("document.querySelector('[data-approval-summary-arguments]').innerText")).toContain("deployctl ship --token [value after sensitive flag] [matches stored secret]");
    expect(await cdp.eval<boolean>("Boolean(document.querySelector('[role=dialog] [data-approval-summary-unknown]'))")).toBe(true);
    expect(await cdp.eval<string>("document.querySelector('[role=dialog] [data-slot=sheet-description]').textContent")).toBe("Codex wants to run deployctl (custom script; arguments not interpreted)");
    expect(await cdp.eval<string>("document.querySelector('[data-always-allow-scope]').dataset.alwaysAllowScope")).toBe("broad");
    expect(await cdp.eval<string>("document.querySelector('[data-always-allow-scope]').innerText")).toContain("any arguments");
    await shoot("approval-unknown-script");
    await cdp.eval("document.querySelector('[data-decision-coverage-details]').open = true");
    const coverage = await cdp.eval<string>("document.querySelector('[data-decision-coverage]').innerText");
    expect(coverage).toContain("Runs this exact request one time");
    expect(coverage).toContain(script);
    expect(coverage).toContain("any arguments");
    const dialogText = await cdp.eval<string>("document.querySelector('[role=dialog]').innerText");
    expect(dialogText).not.toContain(storedValue);
    expect(dialogText).not.toContain("flag-hidden-value");
    await cdp.eval("document.querySelector('[data-decision-coverage]').scrollIntoView({ block: 'start' })");
    await shoot("approval-unknown-script-scope");
    await closeSheet();

    await openRow("send POST to api.github.com");
    expect(await cdp.eval<string>("document.querySelector('[role=dialog] [data-slot=sheet-description]').textContent")).toBe("Claude wants to send POST to api.github.com/repos/sgateway/s-gw/pulls");
    await shoot("approval-http-summary");
    expect(await cdp.eval<string>("document.querySelector('[data-always-allow-scope]').dataset.alwaysAllowScope")).toBe("exact");
    expect(await cdp.eval<string>("document.querySelector('[data-always-allow-scope]').innerText")).toContain("only this exact request");
    await cdp.eval("document.querySelector('[data-decision-coverage-details]').open = true");
    expect(await cdp.eval<string>("document.querySelector('[data-decision-coverage]').innerText")).toContain("only this exact method, URL, headers and body");
    await cdp.eval("document.querySelector('[data-decision-coverage]').scrollIntoView({ block: 'center' })");
    await shoot("approval-http-scope");
    await closeSheet();

    // The scope shown is the scope created.
    const result = await api<{ created: boolean; rule: { conditions: { commands: string[]; agents: string[] } } }>(`api/requests/${unknown.id}/approve-policy`, {});
    expect(result.created).toBe(true);
    expect(result.rule.conditions.commands).toEqual([script]);
    expect(launched.approvePostCount()).toBe(0);
  }, 45_000);
});

async function launchChrome(url: string, browserOptions: boolean | string[] = false): Promise<{ cdp: Cdp; approvePostCount: () => number }> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await launchChromeOnce(url, browserOptions);
    } catch (error) {
      lastError = error;
      // Leave room for both startup attempts within the 30-second tests.
      await stopChrome(2_000);
      if (attempt === 0) {
        await rm(profileDir, { recursive: true, force: true }).catch(() => {});
        profileDir = await mkdtemp(path.join(os.tmpdir(), "sgw-react-chrome-"));
      }
    }
  }

  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

async function launchChromeOnce(url: string, browserOptions: boolean | string[]): Promise<{ cdp: Cdp; approvePostCount: () => number }> {
  const offline = browserOptions === true;
  const browserArgs = Array.isArray(browserOptions) ? browserOptions : [];
  chrome = spawn(
    chromePath as string,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      ...(offline ? ["--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"] : []),
      "--remote-debugging-port=0",
      "--window-size=1500,950",
      `--user-data-dir=${profileDir}`,
      ...(process.platform === "darwin" ? ["--use-mock-keychain"] : []),
      ...browserArgs,
      "about:blank"
    ],
    { stdio: ["ignore", "ignore", "pipe"], detached: process.platform !== "win32" }
  );

  const wsUrl = await waitForChromeEndpoint(chrome);

  const httpBase = wsUrl.replace(/^ws:\/\/([^/]+)\/.*$/, "http://$1");
  let target: { type: string; webSocketDebuggerUrl?: string } | undefined;
  await waitFor(async () => {
    const list = (await fetch(`${httpBase}/json`, { signal: AbortSignal.timeout(8000) }).then((r) => r.json()).catch(() => [])) as Array<{
      type: string;
      webSocketDebuggerUrl?: string;
    }>;
    target = list.find((item) => item.type === "page" && item.webSocketDebuggerUrl);
    return Boolean(target);
  }, "chrome page target");

  const client = await Cdp.attach(target!.webSocketDebuggerUrl as string);
  try {
    await sendCdpSetup(client, "Page.enable");
    await sendCdpSetup(client, "Runtime.enable");
    await sendCdpSetup(client, "Network.enable");
    await sendCdpSetup(client, "Page.navigate", { url });
  } catch (error) {
    client.dispose();
    throw error;
  }

  let approvePosts = 0;
  client.on((msg) => {
    if (msg.method === "Network.requestWillBeSent") {
      const req = msg.params.request as { method: string; url: string };
      if (req.method === "POST" && /\/api\/requests\/[^/]+\/approve$/.test(req.url)) {
        approvePosts++;
      }
    }
  });

  return { cdp: client, approvePostCount: () => approvePosts };
}

async function waitForChromeEndpoint(child: ChildProcess, ms = 12_000): Promise<string> {
  let onData: ((chunk: Buffer) => void) | undefined;
  let onExit: (() => void) | undefined;
  const endpoint = new Promise<string>((resolve, reject) => {
    let buf = "";
    onData = (chunk: Buffer) => {
      buf += chunk.toString();
      const match = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) resolve(match[1]);
    };
    onExit = () => reject(new Error("chrome exited before announcing DevTools endpoint"));
    child.stderr?.on("data", onData);
    child.on("exit", onExit);
  });
  try {
    return await browserStep("Chrome startup", endpoint, ms);
  } finally {
    if (onData) child.stderr?.off("data", onData);
    if (onExit) child.off("exit", onExit);
  }
}

// The dialog opens on the template picker; the classic single-value form is one keypress away
// and stays selected for later opens of the same draft.
async function openSingleValueForm(client: Cdp, nameSelector: string): Promise<void> {
  const classic = "[data-slot=dialog-content] [data-add-credential-classic]";
  await waitFor(() => client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(nameSelector)})
    || document.activeElement === document.querySelector("[data-slot=dialog-content] [data-add-credential-paste]")`), "Add credential opens with focus");
  if (await client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(nameSelector)})`)) return;
  await client.eval(`document.querySelector(${JSON.stringify(classic)}).focus()`);
  await pressCredentialKey(client, "Enter", 13);
  await waitFor(() => client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(nameSelector)})`), "focus Name in the single-value form");
}

async function pressCredentialKey(client: Cdp, key: string, windowsVirtualKeyCode: number): Promise<void> {
  const event = { key, code: key === " " ? "Space" : key, windowsVirtualKeyCode };
  await client.send("Input.dispatchKeyEvent", key === "Enter"
    ? { ...event, type: "keyDown", text: "\r", unmodifiedText: "\r" }
    : { ...event, type: "rawKeyDown" });
  await client.send("Input.dispatchKeyEvent", { ...event, type: "keyUp" });
}

async function launchAddCredentialChrome(): Promise<Cdp> {
  cdp = (await launchChrome("about:blank", [
    "--disable-background-networking",
    "--disable-component-update",
    "--disk-cache-size=1048576",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost"
  ])).cdp;
  return cdp;
}

function credentialFixtureControls(client: Cdp, nativeShell: boolean) {
  const trigger = nativeShell ? ".sgw-native-action-add" : ".sgw-topbar [data-slot=dialog-trigger]";
  const dialog = "[data-slot=dialog-content]";
  const name = `${dialog} input[placeholder="Name"]`;
  const value = `${dialog} textarea[placeholder="Credential value"]`;
  const create = `${dialog} [data-add-credential-create]`;
  const focused = (selector: string) => client.eval<boolean>(
    `document.activeElement === document.querySelector(${JSON.stringify(selector)})`
  );
  return {
    dialog, name, value, create, focused,
    disabled: () => client.eval<boolean | undefined>(`document.querySelector('${create}')?.disabled`),
    read: (selector: string) => client.eval<string | undefined>(`document.querySelector(${JSON.stringify(selector)})?.value`),
    inlineAlert: () => client.eval<boolean>(`Boolean(document.querySelector('${dialog} [role=alert]'))`),
    async open() {
      await waitFor(() => client.eval<boolean>(`Boolean(document.querySelector('${trigger}'))`), "Add credential trigger");
      await client.eval(`document.querySelector('${trigger}').focus()`);
      await pressCredentialKey(client, "Enter", 13);
      await openSingleValueForm(client, name);
    },
    async enter(selector: string, text: string) {
      await client.eval(`(() => {
        const field = document.querySelector(${JSON.stringify(selector)});
        field.focus();
        field.select();
      })()`);
      await client.send("Input.insertText", { text });
    },
    async submit() {
      await client.eval(`document.querySelector('${create}').focus()`);
      await pressCredentialKey(client, "Enter", 13);
    },
    async escape() {
      await pressCredentialKey(client, "Escape", 27);
      await waitFor(() => focused(trigger), "focus returns after Escape");
    }
  };
}

async function mockAddCredentialConsole(client: Cdp, nativeShell: boolean, height: number, route = "/credentials", state = sampleState, blockPosts = false) {
  const origin = "http://credential-dialog.test";
  const build = path.join(repoRoot, "dist/console-ui");
  const assetTypes: Record<string, string> = {
    js: "text/javascript", css: "text/css", woff2: "font/woff2", png: "image/png", svg: "image/svg+xml"
  };
  const posts: Array<{ id: string; body?: string }> = [];
  const unexpected: string[] = [];
  let refreshes = 0;
  let refreshFails = false;
  const fulfill = (requestId: string, responseCode: number, contentType: string, body: Buffer) =>
    client.send("Fetch.fulfillRequest", {
      requestId,
      responseCode,
      responseHeaders: [{ name: "Content-Type", value: contentType }],
      body: body.toString("base64")
    });
  const reply = (requestId: string, status: number, body: unknown) =>
    fulfill(requestId, status, "application/json", Buffer.from(JSON.stringify(body)));

  await client.send("Emulation.setDeviceMetricsOverride", { width: 320, height, deviceScaleFactor: 1, mobile: false });
  await client.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await client.send("Page.addScriptToEvaluateOnNewDocument", { source: `
    window.SGW_CONSOLE_LIVE = true;
    // Keep the state GET count specific to the initial load and the submit's refresh.
    const setInterval = window.setInterval.bind(window);
    window.setInterval = (callback, delay, ...args) => {
      if (delay === 5000) { window.__sgwTestRefresh = callback; return 0; }
      return setInterval(callback, delay, ...args);
    };
  ` });
  await client.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  client.on((message) => {
    if (message.method !== "Fetch.requestPaused") return;
    const { requestId, request } = message.params as {
      requestId: string;
      request: { method: string; url: string; postData?: string };
    };
    const url = new URL(request.url);
    void (async () => {
      if (url.origin === origin && url.pathname === "/api/secrets" && request.method === "POST") {
        posts.push({ id: requestId, body: request.postData });
        if (blockPosts) {
          unexpected.push("POST /api/secrets");
          await client.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
        }
        return;
      }
      if (url.origin === origin && request.method === "GET") {
        if (url.pathname === "/api/state") {
          await reply(requestId, refreshFails ? 500 : 200, refreshFails ? { error: "Synthetic refresh failure" } : state);
          refreshes++;
          return;
        }
        if (url.pathname === "/favicon.ico") {
          await fulfill(requestId, 204, "image/x-icon", Buffer.alloc(0));
          return;
        }
        if (url.pathname === route) {
          await fulfill(requestId, 200, "text/html", readFileSync(path.join(build, "index.html")));
          return;
        }
        const asset = /^\/assets\/[\w.-]+\.(js|css|woff2|png|svg)$/.exec(url.pathname);
        if (asset) {
          await fulfill(requestId, 200, assetTypes[asset[1]!]!, readFileSync(path.join(build, url.pathname)));
          return;
        }
      }
      unexpected.push(`${request.method} ${url.origin}${url.pathname}`);
      await client.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
    })().catch((error: unknown) => unexpected.push(String(error)));
  });
  await client.send("Page.navigate", { url: `${origin}${route}${nativeShell ? "?native-shell=1" : ""}` });
  return { posts, unexpected, reply, failRefresh() { refreshFails = true; }, get refreshes() { return refreshes; } };
}

async function sendCdpSetup(
  client: Cdp,
  method: string,
  params: Record<string, unknown> = {}
): Promise<unknown> {
  return client.send(method, params);
}

async function stopChrome(ms = 3_000): Promise<void> {
  const runningChrome = chrome;
  chrome = undefined;
  if (process.platform !== "win32" && runningChrome?.pid) {
    try {
      const members = profileProcessInfo(profileDir);
      if (members.some((item) => item.group === runningChrome.pid)) {
        try { process.kill(-runningChrome.pid, "SIGKILL"); } catch {}
      }
      const end = Date.now() + ms;
      let remaining = profileProcesses(profileDir);
      while (remaining.length && Date.now() < end) {
        await new Promise((resolve) => setTimeout(resolve, 100));
        remaining = profileProcesses(profileDir);
      }
      if (remaining.length) {
        process.stderr.write(`Stopping ${remaining.length} remaining browser profile processes\n`);
        for (const pid of remaining) { try { process.kill(pid, "SIGKILL"); } catch {} }
      }
    } catch (error) {
      process.stderr.write(`Browser profile cleanup failed: ${String(error)}\n`);
    }
    return;
  }
  if (!runningChrome || runningChrome.exitCode !== null) return;

  let onExit: () => void;
  const exited = new Promise<void>((resolve) => { onExit = resolve; runningChrome.once("exit", onExit); });
  try {
    runningChrome.kill("SIGKILL");
    await browserStep("Chrome shutdown", exited, ms);
  } catch {
    // A stuck exit should not prevent the remaining cleanup or the retry.
  } finally {
    runningChrome.off("exit", onExit!);
  }
}

function profileProcesses(profile: string): number[] {
  return profileProcessInfo(profile).map((item) => item.pid);
}

function profileProcessInfo(profile: string): Array<{ pid: number; group: number }> {
  if (!profile) return [];
  const marker = `--user-data-dir=${profile}`;
  return execFileSync("ps", ["-axo", "pid=,pgid=,command="], { encoding: "utf8" }).split("\n").flatMap((line) => {
    const match = line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/);
    return match && match[3].split(/\s+/).includes(marker) ? [{ pid: Number(match[1]), group: Number(match[2]) }] : [];
  });
}

async function api<T = unknown>(pathName: string, body?: unknown): Promise<T> {
  const response = await browserFetch(`request ${pathName}`, new URL(pathName, running!.url).toString(), {
    method: body === undefined ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SGW-Console-Token": running!.token
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const payload = await browserStep(`read response ${pathName}`, response.json());
  if (!response.ok) {
    throw new Error((payload as { error?: string }).error || `HTTP ${response.status}`);
  }
  return payload as T;
}

function browserFetch(name: string, input: Parameters<typeof fetch>[0], init?: RequestInit): Promise<Response> {
  return browserStep(name, fetch(input, { ...init, signal: init?.signal ?? AbortSignal.timeout(8_000) }));
}

async function key(client: Cdp, name: "Tab" | "Escape" | "Enter", modifiers = 0): Promise<void> {
  const code = name === "Tab" ? 9 : name === "Escape" ? 27 : 13;
  const params = { key: name, code: name, windowsVirtualKeyCode: code, modifiers, ...(name === "Enter" ? { text: "\r" } : {}) };
  await client.send("Input.dispatchKeyEvent", { type: "keyDown", ...params });
  await client.send("Input.dispatchKeyEvent", { type: "keyUp", ...params });
}

async function tabToDialogControl(client: Cdp, selector: string, text?: string): Promise<void> {
  for (let i = 0; i < 12; i++) {
    await key(client, "Tab");
    const match = await client.eval<boolean>(`(() => {
      const active = document.activeElement;
      return active.matches(${JSON.stringify(selector)}) && (${JSON.stringify(text ?? null)} === null || active.textContent.trim() === ${JSON.stringify(text ?? null)});
    })()`);
    if (match) return;
    expect(await client.eval<boolean>("Boolean(document.activeElement.closest('[role=dialog]'))")).toBe(true);
  }
  throw new Error(`Could not reach dialog control by Tab: ${selector}`);
}

function reviewAt(index: number): string {
  return `tbody tr:nth-child(${index + 1}) [data-review-request]`;
}

async function tabAwayAndBack(client: Cdp, selector: string): Promise<void> {
  const direction = await client.eval<number>(`(() => {
    const buttons = [...document.querySelectorAll('[data-review-request]')];
    return buttons.indexOf(document.querySelector(${JSON.stringify(selector)})) === 0 ? 0 : 8;
  })()`);
  // pending rows put Approve and Deny between neighbouring Review buttons
  for (let step = 0; step < 3; step++) await key(client, "Tab", direction);
  expect(await client.eval<boolean>(`document.activeElement.matches('[data-review-request]') && document.activeElement !== document.querySelector(${JSON.stringify(selector)})`)).toBe(true);
  for (let step = 0; step < 3; step++) await key(client, "Tab", direction ? 0 : 8);
  expect(await client.eval<boolean>(`document.activeElement === document.querySelector(${JSON.stringify(selector)})`)).toBe(true);
}

async function clickElement(client: Cdp, selector: string): Promise<void> {
  const point = await client.eval<{ x: number; y: number }>(`(() => {
    const target = document.querySelector(${JSON.stringify(selector)});
    // a click outside a scrolled dialog lands on the overlay and closes it
    target.scrollIntoView({ block: "nearest" });
    const rect = target.getBoundingClientRect();
    return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
  })()`);
  await client.send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: point.x,
    y: point.y,
    button: "left",
    clickCount: 1
  });
  await client.send("Input.dispatchMouseEvent", {
    type: "mouseReleased",
    x: point.x,
    y: point.y,
    button: "left",
    clickCount: 1
  });
}

async function chooseSelectOption(client: Cdp, triggerSelector: string, label: string): Promise<void> {
  await clickElement(client, triggerSelector);

  await waitFor(
    () => client.eval<boolean>(`[...document.querySelectorAll('[role="option"]')]
      .some((option) => option.textContent.trim() === ${JSON.stringify(label)})`),
    `select option ${label}`
  );
  const optionPoint = await client.eval<{ x: number; y: number }>(`(() => {
    const option = [...document.querySelectorAll('[role="option"]')]
      .find((node) => node.textContent.trim() === ${JSON.stringify(label)});
    const rect = option.getBoundingClientRect();
    return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
  })()`);
  await client.send("Input.dispatchMouseEvent", {
    type: "mousePressed",
    x: optionPoint.x,
    y: optionPoint.y,
    button: "left",
    clickCount: 1
  });
  await client.send("Input.dispatchMouseEvent", {
    type: "mouseReleased",
    x: optionPoint.x,
    y: optionPoint.y,
    button: "left",
    clickCount: 1
  });
  await waitFor(
    () => client.eval<boolean>(`document.querySelector(${JSON.stringify(triggerSelector)}).innerText.trim() === ${JSON.stringify(label)}`),
    `selected ${label}`
  );
}

async function setEventSearch(client: Cdp, value: string): Promise<void> {
  await client.eval(`(() => {
    const input = document.querySelector('input[placeholder="Search every column"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
}

async function setCredentialSearch(client: Cdp, value: string): Promise<void> {
  await client.eval(`(() => {
    const input = document.querySelector('input[placeholder="Search credentials"]');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
}

async function credentialNames(client: Cdp): Promise<string[]> {
  return client.eval<string[]>("[...document.querySelectorAll('[data-credential-name]')].map((node) => node.textContent.trim())");
}

async function firstCredentialName(client: Cdp): Promise<string> {
  return client.eval<string>("document.querySelector('[data-credential-name]')?.textContent?.trim() || ''");
}

type TouchRecord = { touchends: number; clicks: number; missed: string[] };
type WaitFailure = { type: string; pollingErrors: number; pollingTypes: string[] };

function summarizeWaitFailure(error: unknown): WaitFailure {
  const message = error instanceof Error ? error.message : "";
  const count = message.match(/; errorCount=(\d+); errors=(\[[^\]]*\]); diagnostics=/);
  let types: string[] = [];
  if (count) {
    try {
      const parsed: unknown = JSON.parse(count[2]);
      if (Array.isArray(parsed)) types = parsed.filter((item): item is string =>
        typeof item === "string" && ["Error", "TypeError", "RangeError", "non-Error"].includes(item)).slice(-5);
    } catch { /* Keep the error type when the diagnostic is malformed. */ }
  }
  return { type: safeErrorType(error), pollingErrors: count ? Number(count[1]) : 0, pollingTypes: types };
}

async function runTouchTap(io: {
  steadyPoint: () => Promise<{ x: number; y: number }>;
  tapRecord: () => Promise<TouchRecord>;
  dispatch: (point: { x: number; y: number }) => Promise<void>;
  waitClick: () => Promise<void>;
  waitEffect: () => Promise<void>;
  report?: (failures: WaitFailure[]) => void;
}): Promise<void> {
  const failures: WaitFailure[] = [];
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const point = await io.steadyPoint();
      if ((await io.tapRecord()).clicks) break;
      await io.dispatch(point);
      try {
        await io.waitClick();
        break;
      } catch (error) {
        failures.push(summarizeWaitFailure(error));
      }
      const record = await io.tapRecord();
      if (record.missed.length) throw new Error(`touch clicked something else; missed=${record.missed.length}`);
    }
    const record = await io.tapRecord();
    if (record.clicks !== 1) throw new Error(`expected one touch click; clicks=${record.clicks}; missed=${record.missed.length}`);
    await io.waitEffect();
  } finally {
    if (failures.length) {
      try {
        (io.report ?? ((items) => process.stderr.write(`touch click wait failures: ${JSON.stringify(items)}\n`)))(failures);
      } catch { /* Reporting must not replace the actual test result. */ }
    }
  }
}

it("reports bounded polling errors on timeout and recovery without error messages", async () => {
  const secret = "synthetic-secret-marker";
  let attempts = 0;
  let message = "";
  try {
    await waitForTouch(() => { attempts++; throw new Error(secret); }, secret, 380,
      async () => ({ active: [{ id: 1, name: secret, slot: secret, connected: true }], history: [{ type: secret }] }));
  } catch (error) { message = String(error); }
  expect(message).toContain(`errorCount=${attempts}`);
  expect(message).toContain('"id":1');
  expect(message).toContain('"connected":true');
  expect(message).not.toContain(secret);
  const match = message.match(/errors=(\[.*?\]); diagnostics=/);
  expect(JSON.parse(match![1])).toHaveLength(Math.min(attempts, 5));

  expect(safeTouchLabel(secret)).toBe("condition");
  expect(safeTouchLabel("phone queue")).toBe("condition");
  expect(safeTouchLabel(`touch effect for ${secret}`)).toBe("touch effect");
  expect(safeTouchLabel("detached scroller does not block a tap")).toBe("detached scroller does not block a tap");
  let effectMessage = "";
  try { await waitForTouch(() => false, `touch effect for ${secret}`, 0); }
  catch (error) { effectMessage = String(error); }
  expect(effectMessage).toContain("timeout waiting for touch effect;");
  expect(effectMessage).not.toContain(secret);
  let reporterCalls = 0;
  let conditionCalls = 0;
  await waitForTouch(() => { if (++conditionCalls === 1) throw new Error(secret); return true; }, "phone queue", 1000,
    undefined, () => { reporterCalls++; throw new Error(secret); });
  expect(conditionCalls).toBe(2);
  expect(reporterCalls).toBe(1);
  expect(JSON.stringify(sanitizeScrollDiagnostics({ active: [{ id: 1, name: secret, slot: secret, connected: true }], history: [{ type: secret }] }))).not.toContain(secret);
  let calls = 0;
  const recovered: Array<{ count: number; errors: string[] }> = [];
  await waitForTouch(() => { if (++calls <= 2) throw new TypeError(secret); return true; }, "recovery", 1000,
    undefined, (info) => recovered.push(info));
  expect(recovered).toEqual([{ count: 2, errors: ["TypeError", "TypeError"] }]);
  expect(JSON.stringify(recovered)).not.toContain(secret);

});

it.each(["delayed click", "steady error", "record error", "report error", "report success", "dispatch error", "dispatch initial", "missed click"])('reports prior click waits on %s', async (scenario) => {
  const secret = "synthetic-secret-marker";
  const original = new Error(secret);
  const reports: WaitFailure[][] = [];
  let points = 0;
  let records = 0;
  let dispatches = 0;
  const io = {
    steadyPoint: async () => {
      if (++points === 2 && (scenario === "steady error" || scenario === "report error")) throw original;
      return { x: 1, y: 1 };
    },
    tapRecord: async () => {
      records++;
      if (records === 3 && scenario === "record error") throw original;
      return { touchends: 1, clicks: records >= 3 && scenario !== "dispatch error" ? 1 : 0, missed: records === 2 && scenario === "missed click" ? ["other"] : [] };
    },
    dispatch: async () => { dispatches++; if ((dispatches === 2 && scenario === "dispatch error") || (dispatches === 1 && scenario === "dispatch initial")) throw original; },
    waitClick: async () => { throw new Error(`timeout; errorCount=7; errors=["TypeError","Error"]; diagnostics=undefined ${secret}`); },
    waitEffect: async () => {},
    report: (items: WaitFailure[]) => { reports.push(items); if (scenario === "report error" || scenario === "report success") throw new Error("report failed"); }
  };
  if (scenario === "delayed click" || scenario === "report success") await runTouchTap(io);
  else if (scenario === "missed click") await expect(runTouchTap(io)).rejects.toThrow("clicked something else");
  else await expect(runTouchTap(io)).rejects.toBe(original);
  expect(dispatches).toBe(scenario === "dispatch error" ? 2 : 1);
  expect(reports).toEqual(scenario === "dispatch initial" ? [] : [[{ type: "Error", pollingErrors: 7, pollingTypes: ["TypeError", "Error"] }]]);
  expect(JSON.stringify(reports)).not.toContain(secret);
});

function safeErrorType(error: unknown): string {
  if (error instanceof TypeError) return "TypeError";
  if (error instanceof RangeError) return "RangeError";
  if (error instanceof Error) return "Error";
  return "non-Error";
}

function sanitizeScrollDiagnostics(value: unknown): unknown {
  if (!value || typeof value !== "object") return undefined;
  const data = value as Record<string, unknown>;
  const entries = (items: unknown, limit: number) => Array.isArray(items) ? items.slice(-limit).map((item: unknown) => {
    const event = item && typeof item === "object" ? item as Record<string, unknown> : {};
    return { id: typeof event.id === "number" && Number.isSafeInteger(event.id) ? event.id : null,
      type: event.type === "scroll" || event.type === "scrollend" ? event.type : null,
      name: event.name === "document" ? "document" : "element",
      slot: event.slot === "sheet-content" ? "sheet-content" : null,
      connected: event.connected === true };
  }) : [];
  return { active: entries(data.active, 80), history: entries(data.history, 80) };
}

function safeTouchLabel(label: string): string {
  if (label.startsWith("scrolling to end before tapping")) return "scrolling to end before tapping";
  if (label.startsWith("steady tap target")) return "steady tap target";
  if (label.startsWith("click from tapping")) return "click from tapping";
  if (label.startsWith("touch effect for")) return "touch effect";
  if (label === "detached scroller does not block a tap") return label;
  return "condition";
}

async function waitForTouch(
  cond: () => Promise<unknown> | unknown,
  label: string,
  ms = 12_000,
  diagnostics?: () => Promise<unknown>,
  reportRecovery: (info: { count: number; errors: string[] }) => void = (info) => {
    process.stderr.write(`polling recovered after errors: ${JSON.stringify(info)}\n`);
  }
): Promise<void> {
  return browserStep(`wait for ${safeTouchLabel(label)}`, waitForTouchLoop(cond, label, ms, diagnostics, reportRecovery), ms + 1000);
}

async function waitForTouchLoop(
  cond: () => Promise<unknown> | unknown,
  label: string,
  ms: number,
  diagnostics: (() => Promise<unknown>) | undefined,
  reportRecovery: (info: { count: number; errors: string[] }) => void
): Promise<void> {
  const start = performance.now();
  const errors: string[] = [];
  let errorCount = 0;
  for (;;) {
    let satisfied = false;
    try {
      satisfied = Boolean(await cond());
    } catch (error) {
      errorCount++;
      errors.push(safeErrorType(error));
      if (errors.length > 5) errors.shift();
    }
    if (satisfied) {
      if (errorCount) {
        try { reportRecovery({ count: errorCount, errors }); } catch { /* Diagnostics cannot change the outcome. */ }
      }
      return;
    }
    if (performance.now() - start > ms) {
      let details: unknown;
      try {
        details = sanitizeScrollDiagnostics(await diagnostics?.());
      } catch (error) {
        details = `diagnostics failed: ${safeErrorType(error)}`;
      }
      throw new Error(`timeout waiting for ${safeTouchLabel(label)}; errorCount=${errorCount}; errors=${JSON.stringify(errors)}; diagnostics=${JSON.stringify(details)}`);
    }
    await delay(60);
  }
}

async function waitFor(cond: () => Promise<unknown> | unknown, label: string, ms = 12_000): Promise<void> {
  return browserStep(`wait for ${label}`, waitForLoop(cond, label, ms), ms + 100);
}

async function waitForLoop(cond: () => Promise<unknown> | unknown, label: string, ms: number): Promise<void> {
  const start = performance.now();
  for (;;) {
    try {
      if (await cond()) return;
    } catch {
      // keep polling while Chrome and the local daemon settle
    }
    if (performance.now() - start > ms) throw new Error(`timeout waiting for ${label}`);
    await delay(60);
  }
}

function delay(ms: number): Promise<void> {
  return browserStep(`delay ${ms}ms`, new Promise((resolve) => setTimeout(resolve, ms)), ms + 1_000);
}

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown> & { request?: unknown };
  result?: unknown;
  error?: { message: string };
}

class Cdp {
  private nextId = 0;
  private readonly pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private readonly listeners: Array<(msg: CdpMessage) => void> = [];

  private constructor(private readonly ws: CdpSocket) {
    ws.onmessage = (event) => {
      const msg = JSON.parse(String(event.data)) as CdpMessage;
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id)!;
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(msg.error.message));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.listeners) fn(msg);
      }
    };
  }

  static async attach(wsUrl: string): Promise<Cdp> {
    const ws = await browserStep("open CDP socket", openSocket(wsUrl));
    try {
      await browserStep("CDP connection", new Promise<void>((resolve, reject) => {
        ws.onopen = () => resolve();
        ws.onerror = () => reject(new Error("failed to open CDP websocket"));
      }));
    } catch (error) {
      ws.close();
      throw error;
    }
    return new Cdp(ws);
  }

  async send(method: string, params: Record<string, unknown> = {}, ms = 8_000): Promise<unknown> {
    const id = ++this.nextId;
    const pending = new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
    try {
      return await browserStep(`CDP ${method}`, pending, ms);
    } finally {
      this.pending.delete(id);
    }
  }

  on(fn: (msg: CdpMessage) => void): void {
    this.listeners.push(fn);
  }

  async eval<T = unknown>(expression: string): Promise<T> {
    const result = (await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true
    })) as { result: { value: T }; exceptionDetails?: { text: string } };
    if (result.exceptionDetails) throw new Error(`eval failed: ${result.exceptionDetails.text}`);
    return result.result.value;
  }

  dispose(): void {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

interface CdpSocket {
  onopen: (() => void) | null;
  onerror: (() => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  send(data: string): void;
  close(): void;
}

async function openSocket(wsUrl: string): Promise<CdpSocket> {
  if (globalThis.WebSocket) {
    return new globalThis.WebSocket(wsUrl) as CdpSocket;
  }

  const { WebSocket: NodeWebSocket } = await import("ws");
  return new NodeWebSocket(wsUrl) as CdpSocket;
}
