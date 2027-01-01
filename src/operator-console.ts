import { execFileSync } from "node:child_process";
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Native clients and `s-gw start` assume this port when nothing else is configured.
export const defaultServicePort = 8718;

const consolePlistName = "com.s-gw.sgw.console.plist";
const menuBarPlistName = "com.s-gw.sgw.menubar.plist";
const pairingSettingsFile = "console-settings.json";

export type PlistReader = (file: string) => unknown;

export interface OperatorStartCheck {
  platform: NodeJS.Platform;
  stdinIsTTY: boolean;
  stderrIsTTY: boolean;
  host: string;
  port: number;
  sgwHome: string;
  userHome?: string;
  readPlist?: PlistReader;
  probePort?: (host: string, port: number) => Promise<void>;
  // How refusals name the s-gw running this check; tests pass a fixed one.
  selectedCli?: string;
}

// Everything here only reads. It runs before the store is opened, so a refusal leaves
// the s-gw home, the services and any pairing setting exactly as they were. The port
// probe is only an early, friendlier refusal: the real listener binds later and can
// still lose a race, which the server handles before it opens the store.
export async function checkOperatorConsoleStart(check: OperatorStartCheck): Promise<void> {
  if (check.platform !== "darwin") {
    throw new Error("--operator-auth is available on macOS only for now. Run `s-gw console` without it.");
  }
  if (!check.stdinIsTTY || !check.stderrIsTTY) {
    throw new Error("--operator-auth needs an interactive terminal to show its sign-in code.");
  }
  if (check.host !== "127.0.0.1") {
    throw new Error("--operator-auth only listens on 127.0.0.1. Drop --host.");
  }

  const reserved = reservedServicePorts(check.userHome || os.homedir(), check.readPlist, check.selectedCli);
  if (reserved.has(check.port)) {
    // Suggest a port that is not reserved too; it may still be busy, which the probe reports.
    let example = 8719;
    while (reserved.has(example)) example += 1;
    throw new Error(
      `--operator-auth will not use port ${check.port}: the s-gw app, menu bar and service expect the regular console there. ` +
        `Pick another port, for example \`s-gw console --operator-auth --port ${example}\`.`
    );
  }

  assertNoPairing(check.sgwHome);

  const probe = check.probePort || probeFreePort;
  try {
    await probe(check.host, check.port);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EADDRINUSE") {
      throw new Error(`Port ${check.port} on ${check.host} is already in use. Pick another --port; --operator-auth does not stop anything that is running.`);
    }
    throw error;
  }
}

type Presence = "absent" | "present";

// What a start-check refusal can honestly promise. These checks read files and may run
// plutil, but they write nothing, start or stop nothing and run before the store or a
// listener exists. It says nothing about errors after startup.
const noChange = "These start checks changed no service or setting.";

// "absent" only when nothing at all is at the path. A symlink that points nowhere is
// not absence: something was set up there and we can no longer see what it said.
function presenceOf(file: string, what: string, explain: (reason: string) => string = (reason) => `${reason} ${noChange}`): Presence {
  let link;
  try {
    link = lstatSync(file);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return "absent";
    throw new Error(explain(`--operator-auth could not check ${file} (${code || "unknown error"}), so it cannot tell ${what}.`));
  }
  if (!link.isSymbolicLink()) return "present";
  try {
    statSync(file);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new Error(explain(`--operator-auth found ${file} but cannot follow it (${code || "unknown error"}), so it cannot tell ${what}.`));
  }
  return "present";
}

export function defaultPlistReader(file: string): unknown {
  // plutil reads XML, binary and escaped plists the same way launchd does.
  const json = execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", "--", file], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 10_000
  });
  return JSON.parse(json);
}

export function reservedServicePorts(
  userHome: string,
  readPlist: PlistReader = defaultPlistReader,
  selectedCli: string = describeSelectedCli()
): Set<number> {
  const ports = new Set<number>([defaultServicePort]);
  const agents = path.join(userHome, "Library", "LaunchAgents");

  const consoleFile = path.join(agents, consolePlistName);
  const servicePort = "which port the s-gw service uses";
  if (presenceOf(consoleFile, servicePort, (reason) => fileRefusal(reason, "service")) === "present") {
    for (const port of consoleServicePorts(consoleFile, loadPlist(consoleFile, readPlist, servicePort, "service"), selectedCli)) ports.add(port);
  }

  const menuBarFile = path.join(agents, menuBarPlistName);
  const menuBarConsole = "which console the menu bar uses";
  if (presenceOf(menuBarFile, menuBarConsole, (reason) => fileRefusal(reason, "menubar")) === "present") {
    const port = menuBarConsolePort(menuBarFile, loadPlist(menuBarFile, readPlist, menuBarConsole, "menubar"));
    if (port !== undefined) ports.add(port);
  }
  return ports;
}

function loadPlist(file: string, readPlist: PlistReader, what: string, topic: Topic): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = readPlist(file);
  } catch (error) {
    // Only an error code, never plutil's message: it can quote the file.
    const code = (error as NodeJS.ErrnoException).code;
    throw new Error(fileRefusal(`--operator-auth could not read ${file} (${typeof code === "string" ? code : "unreadable"}), so it cannot tell ${what}.`, topic));
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(fileRefusal(`--operator-auth could not understand ${file}, so it cannot tell ${what}.`, topic));
  }
  return parsed as Record<string, unknown>;
}

// Names the s-gw doing the check by version and kind of install only, never by path.
export function describeSelectedCli(moduleFile = fileURLToPath(import.meta.url)): string {
  const root = path.dirname(path.dirname(moduleFile));
  let version = "unknown version";
  try {
    const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as { version?: unknown };
    if (typeof pkg.version === "string" && /^[0-9A-Za-z.+-]{1,40}$/u.test(pkg.version)) version = pkg.version;
  } catch {
    // keep "unknown version"
  }
  const where = root.split(path.sep).join("/");
  const kind = where.endsWith("/s-gw-runtime/package")
    ? "the CLI bundled in an s-gw.app"
    : where.includes("/node_modules/")
      ? "an npm-installed CLI"
      : "a CLI outside an npm install or the app (such as a source checkout)";
  return `s-gw ${version}, ${kind}`;
}

type Topic = "service" | "menubar";

const docFor: Record<Topic, string> = {
  service: "docs/deployment.md, \"Operator console: service compatibility\"",
  menubar: "docs/deployment.md, \"Operator console: menu-bar address\""
};
const notRegular = "`s-gw console` without --operator-auth does not run this check.";

// The service command was read but could not be judged.
function refusal(reason: string, selectedCli: string, form?: ServiceForm): string {
  const known = bundledLauncherTexts.length;
  const lines = [
    reason,
    `The s-gw running this check is ${selectedCli} (the kind is inferred from where it is installed), and it knows ${known} app launcher text${known === 1 ? "" : "s"}.`
  ];
  if (form) lines.push(`Service command form: ${formLabels[form]}.`);
  lines.push(`${noChange} --operator-auth does not rewrite, restart, replace or downgrade any service.`);
  lines.push(notRegular);
  if (form === "sgw-bin") {
    lines.push("A newer s-gw or a replaced app helps only if the s-gw that runs --operator-auth recognises the exact launcher text that results; neither is guaranteed.");
  }
  lines.push(`Service forms and repair options: ${docFor.service}.`);
  return lines.join("\n");
}

// The menu bar's console address could not be judged. Nothing about the service form
// or launchers applies here.
function menuBarRefusal(reason: string, hint?: string): string {
  return [
    reason,
    "The menu bar's console address is the SGW_CONSOLE_URL value in that file; --operator-auth only reads it and does not change the menu bar.",
    ...(hint ? [hint] : []),
    noChange,
    notRegular,
    `Menu-bar address options: ${docFor.menubar}.`
  ].join("\n");
}

// The plist itself could not be looked at, read or parsed, so no command form is known.
function fileRefusal(reason: string, topic: Topic): string {
  return [
    reason,
    "--operator-auth does not repair, replace or remove this file. Check that it exists, can be read by you and is a valid plist (`plutil -lint` reports format problems).",
    noChange,
    notRegular,
    `${topic === "service" ? "Service forms and repair options" : "Menu-bar address options"}: ${docFor[topic]}.`
  ].join("\n");
}

// Only these command forms are read, and only when their CLI path passes the contract
// above. Recognised forms can therefore pass; unrecognised ones are always refused.
//   [node, .../cli.js, "console", ...flags]                 what `s-gw install` writes
//   ["/usr/bin/env", node, .../cli.js, "console", ...flags]  the same through env
//   [.../s-gw or .../sgw, "console", ...flags]              npm bin or the app's launcher
// In those, the console's own --port is the port, and no --port means the CLI default.
// Refusals name the plist (a fixed standard path) and the command form, never the
// service's arguments: they can hold anything a person put there.
export function consoleServicePorts(file: string, plist: Record<string, unknown>, selectedCli: string = describeSelectedCli()): number[] {
  const args = plist.ProgramArguments;
  if (!Array.isArray(args) || !args.length || !args.every((item) => typeof item === "string")) {
    throw new Error(refusal(`--operator-auth could not find the service command in ${file}, so it cannot tell which port the s-gw service uses.`, selectedCli));
  }

  const match = consoleFlags(args as string[]);
  if (!match) {
    throw new Error(refusal(`--operator-auth does not recognise the command in ${file} as the s-gw console, so it cannot tell which port the s-gw service uses.`, selectedCli, "other"));
  }
  if ("unverifiedCli" in match) {
    const why = match.unknownLauncherText
      ? "it runs an s-gw.app launcher whose text is not one this s-gw knows (edited, or from another build)"
      : "this s-gw cannot confirm that the service's CLI is an installed s-gw CLI";
    throw new Error(refusal(`--operator-auth stopped because ${why}, so it cannot tell which port the s-gw service in ${file} uses.`, selectedCli, match.form));
  }
  const flags = match.flags;

  const found: string[] = [];
  for (let i = 0; i < flags.length; i += 1) {
    if (flags[i] === "--port") found.push(flags[i + 1] ?? "");
    else if (flags[i].startsWith("--port=")) found.push(flags[i].slice("--port=".length));
  }
  if (!found.length) return [defaultServicePort];
  if (found.length > 1) {
    throw new Error(refusal(`--operator-auth found more than one --port in ${file}, so it cannot tell which port the s-gw service uses.`, selectedCli, match.form));
  }
  const port = strictPort(found[0]);
  if (port === undefined) {
    throw new Error(refusal(`--operator-auth found an unreadable --port value in ${file}, so it cannot tell which port the s-gw service uses.`, selectedCli, match.form));
  }
  return [port];
}

// Supported-install contract for reading the service port. Every check here is a
// one-time look at files on disk when --operator-auth starts. It shows that the
// service points at something laid out like an s-gw install; it does not authenticate
// the code, and a process running as you can replace or fake any of it, before or after.
//
// node: an absolute path that resolves to an existing regular file named node, nodejs
//   or node<digits>. In the env form a bare `node` is also accepted as written; it is not
//   looked up on PATH. Its identity is never checked; it does not choose the port.
// CLI: a path that resolves to the same file as the `s-gw` or `sgw` bin of a
//   package.json named @s-gw/s-gw (or s-gw, its v0.1.0 name), found next to either the given path's or the
//   resolved path's parent folder. npm installs, its bin symlinks and a built
//   checkout look like this.
// Bundled launcher: the self-contained app's s-gw-runtime/bin/s-gw (or sgw), a plain
//   script whose text matches a known app build exactly, next to a runtime.json whose
//   kind (the only field read) is s-gw-self-contained-runtime, and a package
//   that passes the CLI check above. A symlink to it is followed.

function isNode(file: string, allowBare = false): boolean {
  if (!/^node(js)?\d*$/u.test(path.basename(file))) return false;
  if (allowBare && file === "node") return true;
  if (!path.isAbsolute(file)) return false;
  try {
    return statSync(realpathSync(file)).isFile();
  } catch {
    return false;
  }
}

// "@s-gw/s-gw" since 3272da4 (2026-07-04); the v0.1.0 release was published as "s-gw".
const sgwPackageNames = ["@s-gw/s-gw", "s-gw"];
const sgwBinNames = ["s-gw", "sgw"];

function realFile(file: string): string | undefined {
  try {
    const real = realpathSync(file);
    return statSync(real).isFile() ? real : undefined;
  } catch {
    return undefined;
  }
}

function packageClaims(root: string, real: string): boolean {
  let pkg: unknown;
  try {
    pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
  } catch {
    return false;
  }
  if (!pkg || typeof pkg !== "object") return false;
  const { name, bin } = pkg as { name?: unknown; bin?: unknown };
  if (typeof name !== "string" || !sgwPackageNames.includes(name) || !bin || typeof bin !== "object") return false;
  for (const key of sgwBinNames) {
    const target = (bin as Record<string, unknown>)[key];
    if (typeof target !== "string") continue;
    // Compare where the bin really lands, not how its path is spelled.
    if (realFile(path.resolve(root, target)) === real) return true;
  }
  return false;
}

export function isInstalledSgwCli(file: string): boolean {
  if (!file || !path.isAbsolute(file)) return false;
  const real = realFile(file);
  if (!real) return false;
  const roots = new Set([path.dirname(path.dirname(file)), path.dirname(path.dirname(real))]);
  for (const root of roots) {
    if (packageClaims(root, real)) return true;
  }
  return isBundledLauncher(real);
}

// Byte-for-byte what scripts/build-installers.mjs writeLauncher() writes for cli.js. The
// text has not changed since the first self-contained build (057f5bc, 2026-07-16).
// When a change to writeLauncher() changes that text:
//   1. add a new const (launcherV2, ...) with the new text for entrypoint cli.js and push it
//      after the existing ones;
//   2. keep every older text, so apps already installed with them still pass;
//   3. leave the historical v1 assertion in tests/operator-console-r3.test.ts alone; the
//      builder check there passes once the new text is listed.
// Keeping old texts is a convention checked by tests, not something the code enforces:
// the array is mutable, and a CLI only knows the texts of its own release, so an older
// CLI refuses a newer app's launcher in --operator-auth.
export const bundledLauncherTexts: string[] = [];
const launcherV1 = `#!/bin/sh
set -eu

script=$0
while [ -h "$script" ]; do
  script_dir=$(CDPATH= cd -P "$(dirname "$script")" && pwd)
  link=$(readlink "$script")
  case $link in
    /*) script=$link ;;
    *) script=$script_dir/$link ;;
  esac
done

script_dir=$(CDPATH= cd -P "$(dirname "$script")" && pwd)
runtime_dir=$(CDPATH= cd -P "$script_dir/.." && pwd)
exec "$runtime_dir/node/bin/node" "$runtime_dir/package/dist/cli.js" "$@"
`;
bundledLauncherTexts.push(launcherV1);

// An s-gw.app runtime launcher by location and marker, whatever its text says. Used to
// explain a refusal, never to accept one.
function inAppRuntime(real: string): boolean {
  if (!sgwBinNames.includes(path.basename(real)) || path.basename(path.dirname(real)) !== "bin") return false;
  try {
    const marker = JSON.parse(readFileSync(path.join(path.dirname(path.dirname(real)), "runtime.json"), "utf8")) as { kind?: unknown };
    return marker?.kind === "s-gw-self-contained-runtime";
  } catch {
    return false;
  }
}

function hasUnknownLauncherText(real: string): boolean {
  if (!inAppRuntime(real)) return false;
  try {
    return !bundledLauncherTexts.includes(readFileSync(real, "utf8"));
  } catch {
    return false;
  }
}

function isBundledLauncher(real: string): boolean {
  if (!inAppRuntime(real)) return false;
  const runtime = path.dirname(path.dirname(real));
  try {
    if (!bundledLauncherTexts.includes(readFileSync(real, "utf8"))) return false;
  } catch {
    return false;
  }
  const cli = path.join(runtime, "package", "dist", "cli.js");
  const cliReal = realFile(cli);
  return Boolean(cliReal && packageClaims(path.join(runtime, "package"), cliReal) && isNode(path.join(runtime, "node", "bin", "node")));
}

type ServiceForm = "node-cli" | "env-node-cli" | "sgw-bin" | "other";

const formLabels: Record<ServiceForm, string> = {
  "node-cli": "node + cli.js (the form `s-gw setup` and `s-gw service install` write)",
  "env-node-cli": "/usr/bin/env node + cli.js",
  "sgw-bin": "an s-gw or sgw command (an npm bin link or an s-gw.app launcher)",
  other: "not one of the recognised forms"
};

type CommandMatch =
  | { form: ServiceForm; flags: string[] }
  | { form: ServiceForm; unverifiedCli: true; unknownLauncherText: boolean }
  | undefined;

function consoleFlags(args: string[]): CommandMatch {
  const base = (index: number) => path.basename(args[index] || "");
  const checked = (form: ServiceForm, cli: string, flags: string[]): CommandMatch => {
    if (isInstalledSgwCli(cli)) return { form, flags };
    const real = path.isAbsolute(cli) ? realFile(cli) : undefined;
    return { form, unverifiedCli: true, unknownLauncherText: form === "sgw-bin" && real !== undefined && hasUnknownLauncherText(real) };
  };

  if (isNode(args[0]) && base(1) === "cli.js" && args[2] === "console") return checked("node-cli", args[1], args.slice(3));
  if (args[0] === "/usr/bin/env" && isNode(args[1] || "", true) && base(2) === "cli.js" && args[3] === "console") return checked("env-node-cli", args[2], args.slice(4));
  if (sgwBinNames.includes(base(0)) && args[1] === "console") return checked("sgw-bin", args[0], args.slice(2));
  return undefined;
}

// Schemes named back in a refusal. Anything else is described, not quoted: the value is
// a person's environment setting and its first part could be anything.
const namedSchemes = ["ws:", "wss:", "file:", "unix:", "ftp:", "data:", "javascript:", "vbscript:"];
const privateCheck = "Look at SGW_CONSOLE_URL in that file yourself; you do not need to share its value. For this check it must be an http: or https: address.";

export function menuBarConsolePort(file: string, plist: Record<string, unknown>): number | undefined {
  const env = plist.EnvironmentVariables;
  if (env === undefined) return undefined;
  if (!env || typeof env !== "object" || Array.isArray(env)) {
    throw new Error(menuBarRefusal(`--operator-auth could not understand the environment in ${file}, so it cannot tell which console the menu bar uses.`));
  }
  const value = (env as Record<string, unknown>).SGW_CONSOLE_URL;
  if (value === undefined) return undefined;
  let url: URL;
  try {
    url = new URL(String(value));
  } catch {
    throw new Error(menuBarRefusal(`--operator-auth could not read SGW_CONSOLE_URL in ${file}, so it cannot tell which console the menu bar uses.`, privateCheck));
  }
  // The menu bar only speaks plain HTTP to the console; https is read the usual way, anything else is unknown.
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    const scheme = namedSchemes.includes(url.protocol) ? `the ${url.protocol}` : "this scheme of";
    throw new Error(menuBarRefusal(`--operator-auth does not recognise ${scheme} SGW_CONSOLE_URL in ${file}, so it cannot tell which console the menu bar uses.`, privateCheck));
  }
  if (url.port) return Number(url.port);
  return url.protocol === "https:" ? 443 : 80;
}

function strictPort(value: string): number | undefined {
  if (!/^\d{1,5}$/u.test(value)) return undefined;
  const port = Number(value);
  return port > 0 && port <= 65_535 ? port : undefined;
}

// Only "nothing there" counts as off. If pairing might be on, or we cannot tell, stop.
// This sees only this s-gw home's own pairing files; it cannot vouch for anything else.
export function assertNoPairing(sgwHome: string): void {
  const file = path.join(sgwHome, pairingSettingsFile);
  if (presenceOf(file, "whether console pairing is on") === "present") {
    let raw: string;
    try {
      raw = readFileSync(file, "utf8");
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      throw new Error(`--operator-auth could not read ${file} (${code || "unknown error"}), so it cannot tell whether console pairing is on. ${noChange}`);
    }

    let pairing: unknown;
    try {
      const parsed = JSON.parse(raw);
      pairing = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed.pairing : undefined;
    } catch {
      pairing = undefined;
    }
    if (pairing === true) {
      throw new Error(`Console pairing is on (${file}). --operator-auth does not start while pairing is on, and it checks only at startup; use the paired console instead. Pairing was left as it is. ${noChange}`);
    }
    if (pairing !== false) {
      throw new Error(`--operator-auth cannot tell whether console pairing is on: ${file} has no plain true or false "pairing" value. ${noChange} --operator-auth does not edit it.`);
    }
  }

  const runDir = path.join(sgwHome, "run");
  if (presenceOf(runDir, "whether a paired console is running") === "absent") return;
  const info = lstatSync(runDir);
  if (!info.isDirectory()) {
    throw new Error(`${runDir} is not a plain directory, so --operator-auth cannot tell whether a paired console is running. ${noChange}`);
  }
  let entries: string[];
  try {
    entries = readdirSync(runDir);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new Error(`--operator-auth could not read ${runDir} (${code || "unknown error"}), so it cannot tell whether a paired console is running. ${noChange}`);
  }
  const sockets = entries.filter((name) => /^console-\d+\.sock$/u.test(name));
  if (sockets.length) {
    throw new Error(`A paired console socket exists in ${runDir} (${sockets.join(", ")}). --operator-auth does not start while a paired console socket is present, and it checks only at startup. If no paired console is running, the socket may be left over from one that stopped; --operator-auth does not remove it. ${noChange}`);
  }
}

async function probeFreePort(host: string, port: number): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(port, host, () => {
      probe.close(() => resolve());
    });
  });
}
