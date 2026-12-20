import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync } from "node:fs";
import { chmod, copyFile, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  brokerSocketPath,
  browserEnrollmentDir,
  browserEnrollmentEnabled,
  browserEnrollmentMarker,
  hostConfigPath,
  hostKeyPath,
  NATIVE_HOST_NAME
} from "./browser-enrollment.js";
import { ensureEnrollmentDir, ensureHostKey } from "./browser-enrollment-channel.js";
import { getSgwHome } from "./paths.js";

export interface InstallHostOptions {
  home?: string;
  extensionDir?: string;
  extensionIds?: string[];
  manifestDirs?: string[];
  nodePath?: string;
  hostScript?: string;
}

export interface InstallHostResult {
  hostName: string;
  extensionDir: string;
  extensionIds: string[];
  wrapper: string;
  manifests: string[];
  hostKey: string;
}

// Ego Lite reads Chrome's per-user NativeMessagingHosts folder, so one location covers both.
export function defaultManifestDirs(): string[] {
  if (process.platform !== "darwin") {
    throw new Error("Browser enrollment native host install is macOS only in this experimental release.");
  }
  return [path.join(os.homedir(), "Library", "Application Support", "Google", "Chrome", "NativeMessagingHosts")];
}

export function defaultExtensionDir(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "native", "browser-enrollment-extension");
}

function defaultHostScript(): string {
  return path.join(path.dirname(fileURLToPath(import.meta.url)), "browser-enrollment-host.js");
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export async function enableBrowserEnrollment(home = getSgwHome()): Promise<string> {
  await ensureEnrollmentDir(home);
  const marker = browserEnrollmentMarker(home);
  await writeFile(marker, `${JSON.stringify({ enabledAt: new Date().toISOString() })}\n`, { mode: 0o600 });
  return marker;
}

export async function disableBrowserEnrollment(home = getSgwHome()): Promise<void> {
  await rm(browserEnrollmentMarker(home), { force: true });
}

export function installedExtensionDir(home = getSgwHome()): string {
  return path.join(browserEnrollmentDir(home), "extension");
}

// Chromium derives an unpacked extension's ID from the manifest "key". Each install
// gets its own key pair (the private half is thrown away), so the ID is unique to
// this machine and stays the same across reinstalls.
export function extensionIdFromPublicKey(publicKeyBase64: string): string {
  const digest = createHash("sha256").update(Buffer.from(publicKeyBase64, "base64")).digest("hex").slice(0, 32);
  let id = "";
  for (const char of digest) id += String.fromCharCode(97 + parseInt(char, 16));
  return id;
}

export async function stageExtension(home = getSgwHome(), sourceDir = defaultExtensionDir()): Promise<{ dir: string; extensionId: string }> {
  if (!existsSync(path.join(sourceDir, "manifest.json"))) {
    throw new Error(`Browser enrollment extension source not found at ${sourceDir}. This experimental feature runs from a source checkout for now.`);
  }
  const target = installedExtensionDir(home);
  let key: string | undefined;
  try {
    const existing = JSON.parse(await readFile(path.join(target, "manifest.json"), "utf8")) as { key?: unknown };
    if (typeof existing.key === "string" && existing.key) key = existing.key;
  } catch {
    key = undefined;
  }
  if (!key) {
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    key = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  }

  await mkdir(target, { recursive: true, mode: 0o700 });
  for (const entry of await readdir(sourceDir, { withFileTypes: true })) {
    if (!entry.isFile() || entry.name === "manifest.json") continue;
    await copyFile(path.join(sourceDir, entry.name), path.join(target, entry.name));
  }
  const manifest = JSON.parse(await readFile(path.join(sourceDir, "manifest.json"), "utf8")) as Record<string, unknown>;
  manifest.key = key;
  await writeFile(path.join(target, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
  return { dir: target, extensionId: extensionIdFromPublicKey(key) };
}

export async function installNativeHost(options: InstallHostOptions = {}): Promise<InstallHostResult> {
  const home = options.home || getSgwHome();
  const staged = await stageExtension(home, options.extensionDir || defaultExtensionDir());
  const extensionIds = [...new Set(options.extensionIds?.length ? options.extensionIds : [staged.extensionId])];
  for (const id of extensionIds) {
    if (!/^[a-p]{32}$/.test(id)) {
      throw new Error(`Not a Chromium extension ID: ${id}`);
    }
  }

  const hostScript = options.hostScript || defaultHostScript();
  if (!existsSync(hostScript)) {
    throw new Error(`Native host script not found at ${hostScript}. Build s-gw first (npm run build).`);
  }
  const nodePath = options.nodePath || process.execPath;

  const dir = await ensureEnrollmentDir(home);
  await ensureHostKey(home);
  await writeFile(hostConfigPath(home), `${JSON.stringify({ extensionIds }, null, 2)}\n`, { mode: 0o600 });
  await chmod(hostConfigPath(home), 0o600);

  // Chrome starts the host with a bare environment, so the wrapper pins the s-gw home.
  const hostDir = path.join(dir, "host");
  await mkdir(hostDir, { recursive: true, mode: 0o700 });
  const wrapper = path.join(hostDir, "s-gw-browser-host");
  const script = [
    "#!/bin/sh",
    `SGW_HOME=${shellQuote(home)}`,
    "export SGW_HOME",
    `exec ${shellQuote(nodePath)} ${shellQuote(hostScript)} "$@"`,
    ""
  ].join("\n");
  await writeFile(wrapper, script, { mode: 0o700 });
  await chmod(wrapper, 0o700);

  const manifest = {
    name: NATIVE_HOST_NAME,
    description: "s-gw protected browser credential enrollment (experimental)",
    path: wrapper,
    type: "stdio",
    allowed_origins: extensionIds.map((id) => `chrome-extension://${id}/`)
  };
  const manifests: string[] = [];
  for (const manifestDir of options.manifestDirs?.length ? options.manifestDirs : defaultManifestDirs()) {
    await mkdir(manifestDir, { recursive: true });
    const target = path.join(manifestDir, `${NATIVE_HOST_NAME}.json`);
    await writeFile(target, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });
    manifests.push(target);
  }

  return { hostName: NATIVE_HOST_NAME, extensionDir: staged.dir, extensionIds, wrapper, manifests, hostKey: hostKeyPath(home) };
}

export async function uninstallNativeHost(options: { home?: string; manifestDirs?: string[] } = {}): Promise<{ removed: string[] }> {
  const home = options.home || getSgwHome();
  const removed: string[] = [];
  for (const manifestDir of options.manifestDirs?.length ? options.manifestDirs : defaultManifestDirs()) {
    const target = path.join(manifestDir, `${NATIVE_HOST_NAME}.json`);
    if (!existsSync(target)) continue;
    // Only remove a manifest that points at our wrapper.
    const parsed = JSON.parse(await readFile(target, "utf8")) as { path?: string };
    if (parsed.path !== path.join(browserEnrollmentDir(home), "host", "s-gw-browser-host")) continue;
    await rm(target, { force: true });
    removed.push(target);
  }
  await rm(path.join(browserEnrollmentDir(home), "host"), { recursive: true, force: true });
  await rm(hostConfigPath(home), { force: true });
  return { removed };
}

export async function browserEnrollmentDoctor(options: { home?: string; manifestDirs?: string[] } = {}) {
  const home = options.home || getSgwHome();
  const manifestDirs = options.manifestDirs?.length ? options.manifestDirs : (process.platform === "darwin" ? defaultManifestDirs() : []);
  const manifests = manifestDirs.map((dir) => {
    const target = path.join(dir, `${NATIVE_HOST_NAME}.json`);
    return { path: target, installed: existsSync(target) };
  });
  const enabled = browserEnrollmentEnabled(home);
  const hostKey = existsSync(hostKeyPath(home));
  const hostConfig = existsSync(hostConfigPath(home));
  const brokerSocket = existsSync(brokerSocketPath(home));
  const blockers: string[] = [];
  if (!enabled) blockers.push("Feature is off: run `s-gw browser-enrollment enable`.");
  if (!hostConfig || !manifests.some((item) => item.installed)) blockers.push("Native host is not installed: run `s-gw browser-enrollment install-host`.");
  if (!hostKey) blockers.push("Host key is missing: run `s-gw browser-enrollment install-host`.");
  if (!brokerSocket) blockers.push("Broker is not running: run `s-gw browser-enrollment serve`.");
  return {
    experimental: true,
    ready: blockers.length === 0,
    blockers,
    enabled,
    hostName: NATIVE_HOST_NAME,
    extensionDir: installedExtensionDir(home),
    allowedExtensionIds: await readAllowedIds(home),
    manifests,
    hostKey,
    brokerSocket
  };
}

async function readAllowedIds(home: string): Promise<string[]> {
  try {
    const parsed = JSON.parse(await readFile(hostConfigPath(home), "utf8")) as { extensionIds?: unknown };
    return Array.isArray(parsed.extensionIds) ? parsed.extensionIds.filter((id): id is string => typeof id === "string") : [];
  } catch {
    return [];
  }
}
