// Synthetic checks for the operator console successor. This file never deletes files or
// changes permissions: every fixture stays under $TMPDIR/sgw-operator-r3-* for review.
// It never runs plutil or Swift; plist contents come from a mocked reader.
import { existsSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { createServer, type AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import {
  bundledLauncherTexts,
  checkOperatorConsoleStart,
  consoleServicePorts,
  describeSelectedCli,
  menuBarConsolePort,
  type OperatorStartCheck
} from "../src/operator-console.js";
import type { SecretStore } from "../src/store.js";

let root = "";
let sgwHome = "";
let userHome = "";
let oldEnv: NodeJS.ProcessEnv;
let cliPath = "";
let binPath = "";
let appCliPath = "";
let nodePath = "";
let appRuntime = "";
const servers: RunningConsoleServer[] = [];

beforeEach(async () => {
  oldEnv = { ...process.env };
  root = await mkdtemp(path.join(os.tmpdir(), "sgw-operator-r3-"));
  sgwHome = path.join(root, "state");
  userHome = path.join(root, "user");
  mkdirSync(userHome, { recursive: true });
  process.env.SGW_HOME = sgwHome;
  process.env.SGW_RECOVERY_HOME = path.join(root, "recovery");
  process.env.SGW_MASTER_PASSPHRASE = "operator r3 synthetic passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
  // Synthetic installs laid out like npm and like the self-contained app.
  cliPath = sgwPackage(path.join(root, "npm", "lib", "node_modules", "@s-gw", "s-gw"));
  mkdirSync(path.join(root, "npm", "bin"), { recursive: true });
  binPath = path.join(root, "npm", "bin", "s-gw");
  symlinkSync(cliPath, binPath);
  appRuntime = path.join(root, "s-gw.app", "Contents", "Resources", "s-gw-runtime");
  appCliPath = sgwPackage(path.join(appRuntime, "package"));
  mkdirSync(path.join(appRuntime, "node", "bin"), { recursive: true });
  writeFileSync(path.join(appRuntime, "node", "bin", "node"), "");
  writeFileSync(path.join(appRuntime, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime", version: "0.0.0" }));
  mkdirSync(path.join(appRuntime, "bin"), { recursive: true });
  writeFileSync(path.join(appRuntime, "bin", "s-gw"), bundledLauncher);
  mkdirSync(path.join(root, "nodebin"), { recursive: true });
  nodePath = path.join(root, "nodebin", "node");
  writeFileSync(nodePath, "");
});

// The v1 launcher text: what scripts/build-installers.mjs writeLauncher() has produced for
// cli.js since 057f5bc. Kept fixed as history; the current builder may move on.
const bundledLauncher = `#!/bin/sh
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

function sgwPackage(dir: string, pkg: Record<string, unknown> = { name: "@s-gw/s-gw", bin: { "s-gw": "./dist/cli.js", sgw: "./dist/cli.js" } }): string {
  mkdirSync(path.join(dir, "dist"), { recursive: true });
  writeFileSync(path.join(dir, "package.json"), JSON.stringify(pkg));
  writeFileSync(path.join(dir, "dist", "cli.js"), "// synthetic s-gw cli\n");
  return path.join(dir, "dist", "cli.js");
}

afterEach(async () => {
  vi.useRealTimers();
  // Stop listeners only; the fixture folders are kept.
  while (servers.length) await servers.pop()!.close();
  process.env = oldEnv;
});

const agentsDir = () => path.join(userHome, "Library", "LaunchAgents");

function placePlist(name: string): string {
  mkdirSync(agentsDir(), { recursive: true });
  const file = path.join(agentsDir(), name);
  writeFileSync(file, "<plist/>");
  return file;
}

function check(overrides: Partial<OperatorStartCheck> = {}): OperatorStartCheck {
  return {
    platform: "darwin",
    stdinIsTTY: true,
    stderrIsTTY: true,
    host: "127.0.0.1",
    port: 18751,
    sgwHome,
    userHome,
    readPlist: () => { throw new Error("no plist expected"); },
    probePort: async () => {},
    ...overrides
  };
}

function homeEntries(): string[] {
  return existsSync(sgwHome) ? readdirSync(sgwHome).sort() : [];
}

const consolePlist = (args: unknown) => ({ ProgramArguments: args });

// Windows checkouts may turn LF into CRLF; the source checks below expect LF text.
const repoText = (file: string) => readFileSync(file, "utf8").replace(/\r\n/gu, "\n");

// Searches only the writeLauncher() body, so another write earlier in the builder cannot
// stand in for the launcher. Anything it cannot find is an error, never a pass.
function launcherTemplate(buildSource: string): string {
  const start = buildSource.indexOf("\nfunction writeLauncher(target, entrypoint) {\n");
  if (start < 0) throw new Error("writeLauncher() not found in the builder");
  const end = buildSource.indexOf("\n}\n", start + 1);
  if (end < 0) throw new Error("writeLauncher() has no closing brace in the builder");
  const match = /writeFileSync\(target, `([\s\S]*?)`\);/u.exec(buildSource.slice(start, end));
  if (!match) throw new Error("writeLauncher() does not write a template literal");
  return match[1];
}

function builderLauncherText(buildSource: string): string {
  return launcherTemplate(buildSource).replace("${entrypoint}", "cli.js");
}

// A launcher text no real build writes, derived from whatever the current builder writes, so
// these checks keep working after a real new text is added to the list.
const futureMarker = "# synthetic future launcher, test only\n";
const markFuture = (text: string) => text.replace(/^(#![^\n]*\n)/u, `$1${futureMarker}`);
function currentBuilder(): string {
  return repoText(path.join(process.cwd(), "scripts", "build-installers.mjs"));
}
function futureLauncherText(): string {
  const text = markFuture(builderLauncherText(currentBuilder()));
  expect(text).toContain(futureMarker);
  return text;
}

// The guard: the builder's current launcher text must be in the accepted list.
function expectBuilderTextKnown(buildSource: string, texts: string[]): void {
  expect(texts).toContain(builderLauncherText(buildSource));
}

describe("service definitions under the standard label", () => {
  it("reads the forms s-gw can be shown to run", () => {
    // What `s-gw install` writes, the self-contained runtime's node, env, and the npm bin.
    expect(consoleServicePorts("x", consolePlist([nodePath, cliPath, "console", "--host", "127.0.0.1", "--port", "9123", "--no-open"]))).toEqual([9123]);
    expect(consoleServicePorts("x", consolePlist([path.join(appRuntime, "node", "bin", "node"), appCliPath, "console", "--port=9124"]))).toEqual([9124]);
    expect(consoleServicePorts("x", consolePlist(["/usr/bin/env", "node", cliPath, "console", "--port=9333"]))).toEqual([9333]);
    expect(consoleServicePorts("x", consolePlist([binPath, "console", "--port", "9125"]))).toEqual([9125]);
  });

  it("uses the CLI default only for a recognised console command with no --port", () => {
    expect(consoleServicePorts("x", consolePlist([nodePath, cliPath, "console", "--no-open"]))).toEqual([8718]);
    expect(consoleServicePorts("x", consolePlist([binPath, "console"]))).toEqual([8718]);
  });

  it("does not guess for wrappers that show console or a port but could listen elsewhere", () => {
    const hidden = [
      ["/bin/sh", "-c", "echo console; exec /opt/start-sgw.sh"],
      ["/bin/sh", "-c", `node ${cliPath} console --port 9140`],
      ["/bin/zsh", "-lc", "/opt/run --port 9300 console"],
      ["/opt/launcher", cliPath, "console"],
      ["/opt/launcher", "--port", "9301", nodePath, cliPath, "console"],
      [nodePath, "/opt/wrapper.js", "console", "--port", "9302"],
      [nodePath, cliPath, "status", "--port", "9303"],
      ["/usr/local/bin/bun", cliPath, "console"]
    ];
    for (const args of hidden) {
      expect(() => consoleServicePorts("x", consolePlist(args)), JSON.stringify(args)).toThrow(/does not recognise the command .*cannot tell which port/);
    }
  });

  it("reads a recognised form only when its CLI path is an installed s-gw package", () => {
    const port = (cli: string) => consoleServicePorts("x", consolePlist([nodePath, cli, "console", "--port", "9400"]));
    const unconfirmed = /cannot confirm that .* is an installed s-gw CLI/;

    // Followed through a symlinked folder, as npm and Homebrew prefixes often are.
    symlinkSync(path.join(root, "npm"), path.join(root, "npm-link"));
    expect(port(path.join(root, "npm-link", "lib", "node_modules", "@s-gw", "s-gw", "dist", "cli.js"))).toEqual([9400]);

    // A lone cli.js, another package, a bin pointing elsewhere, a wrong folder name.
    mkdirSync(path.join(root, "loose"), { recursive: true });
    writeFileSync(path.join(root, "loose", "cli.js"), "");
    expect(() => port(path.join(root, "loose", "cli.js"))).toThrow(unconfirmed);
    expect(() => port(sgwPackage(path.join(root, "other"), { name: "other-tool", bin: { "s-gw": "./dist/cli.js" } }))).toThrow(unconfirmed);
    expect(() => port(sgwPackage(path.join(root, "renamed"), { name: "@s-gw/s-gw", bin: { "s-gw": "./dist/wrapper.js" } }))).toThrow(unconfirmed);
    expect(() => port(sgwPackage(path.join(root, "nobin"), { name: "@s-gw/s-gw" }))).toThrow(unconfirmed);
    mkdirSync(path.join(root, "build"), { recursive: true });
    writeFileSync(path.join(root, "build", "package.json"), JSON.stringify({ name: "@s-gw/s-gw", bin: { "s-gw": "./build/cli.js" } }));
    mkdirSync(path.join(root, "build", "build"), { recursive: true });
    writeFileSync(path.join(root, "build", "build", "cli.js"), "");
    // The package's own s-gw bin names this file, so it passes: the contract follows the bin, not a folder name.
    expect(port(path.join(root, "build", "build", "cli.js"))).toEqual([9400]);

    // v0.1.0 was published as "s-gw" with the same bins; names that only start like it still fail.
    expect(port(sgwPackage(path.join(root, "v010"), { name: "s-gw", bin: { "s-gw": "./dist/cli.js", sgw: "./dist/cli.js" } }))).toEqual([9400]);
    expect(() => port(sgwPackage(path.join(root, "lookalike"), { name: "s-gw-other", bin: { "s-gw": "./dist/cli.js" } }))).toThrow(unconfirmed);
    expect(() => port(sgwPackage(path.join(root, "scoped"), { name: "@s-gw/other", bin: { "s-gw": "./dist/cli.js" } }))).toThrow(unconfirmed);

    // Relative, missing, dangling and folder paths.
    expect(() => port("dist/cli.js")).toThrow(unconfirmed);
    expect(() => port(path.join(root, "missing", "dist", "cli.js"))).toThrow(unconfirmed);
    mkdirSync(path.join(root, "dangling", "dist"), { recursive: true });
    symlinkSync(path.join(root, "gone", "cli.js"), path.join(root, "dangling", "dist", "cli.js"));
    expect(() => port(path.join(root, "dangling", "dist", "cli.js"))).toThrow(unconfirmed);
    mkdirSync(path.join(root, "dirpkg", "dist", "cli.js"), { recursive: true });
    writeFileSync(path.join(root, "dirpkg", "package.json"), JSON.stringify({ name: "@s-gw/s-gw", bin: { "s-gw": "./dist/cli.js" } }));
    expect(() => port(path.join(root, "dirpkg", "dist", "cli.js"))).toThrow(unconfirmed);
  });

  it("checks the s-gw bin and env forms the same way", () => {
    const unconfirmed = /cannot confirm that .* is an installed s-gw CLI/;
    // A shell script named s-gw, and an s-gw symlink to an unrelated cli.js.
    mkdirSync(path.join(root, "custom"), { recursive: true });
    writeFileSync(path.join(root, "custom", "s-gw"), "#!/bin/sh\nexec node /opt/real/cli.js console --port 9500\n");
    expect(() => consoleServicePorts("x", consolePlist([path.join(root, "custom", "s-gw"), "console"]))).toThrow(unconfirmed);
    writeFileSync(path.join(root, "custom", "cli.js"), "");
    symlinkSync(path.join(root, "custom", "cli.js"), path.join(root, "custom", "sgw"));
    expect(() => consoleServicePorts("x", consolePlist([path.join(root, "custom", "sgw"), "console", "--port", "9501"]))).toThrow(unconfirmed);

    expect(() => consoleServicePorts("x", consolePlist(["/usr/bin/env", "node", path.join(root, "custom", "cli.js"), "console"]))).toThrow(unconfirmed);
    // Only /usr/bin/env is read as env.
    expect(() => consoleServicePorts("x", consolePlist([path.join(root, "custom", "env"), "node", cliPath, "console"]))).toThrow(/does not recognise the command/);
  });

  it("checks node by name and that it exists, not by identity", () => {
    const run = (node: string) => consoleServicePorts("x", consolePlist([node, cliPath, "console", "--port", "9410"]));
    expect(run(nodePath)).toEqual([9410]);
    symlinkSync(nodePath, path.join(root, "nodebin", "node22"));
    expect(run(path.join(root, "nodebin", "node22"))).toEqual([9410]);
    // Any existing file called node passes: this is a shape check, not authentication.
    writeFileSync(path.join(root, "nodebin", "nodejs"), "#!/bin/sh\nexec /opt/elsewhere \"$@\"\n");
    expect(run(path.join(root, "nodebin", "nodejs"))).toEqual([9410]);

    const notNode = /does not recognise the command/;
    expect(() => run("node")).toThrow(notNode);
    expect(() => run(path.join(root, "nodebin", "missing", "node"))).toThrow(notNode);
    mkdirSync(path.join(root, "nodedir", "node"), { recursive: true });
    expect(() => run(path.join(root, "nodedir", "node"))).toThrow(notNode);
    expect(() => run(path.join(root, "nodebin", "bun"))).toThrow(notNode);
    expect(() => consoleServicePorts("x", consolePlist([nodePath, "--inspect", cliPath, "console"]))).toThrow(notNode);
    expect(() => consoleServicePorts("x", consolePlist(["/usr/bin/env", "-i", "node", cliPath, "console"]))).toThrow(notNode);
  });

  it("takes a bare node after /usr/bin/env as written, without a PATH lookup", () => {
    const viaEnv = (node: string) => consoleServicePorts("x", consolePlist(["/usr/bin/env", node, cliPath, "console", "--port", "9415"]));
    // Passes whatever PATH holds, even one with no node on it: launchd's PATH decides at run time, not this check.
    process.env.PATH = path.join(root, "empty-path");
    expect(viaEnv("node")).toEqual([9415]);
    expect(viaEnv(nodePath)).toEqual([9415]);
    expect(() => viaEnv(path.join(root, "nodebin", "missing", "node"))).toThrow(/does not recognise the command/);
    expect(() => viaEnv("nodejs")).toThrow(/does not recognise the command/);
  });

  it("reads a hand-written plist in a recognised form like an installed one", () => {
    // Extra keys a person might add do not matter; only ProgramArguments is read.
    const plist = { Label: "com.s-gw.sgw.console", ProgramArguments: [nodePath, cliPath, "console", "--host", "127.0.0.1", "--port=9440"], EnvironmentVariables: { SGW_HOME: "/elsewhere" }, KeepAlive: true };
    expect(consoleServicePorts("x", plist)).toEqual([9440]);
  });

  it("compares where package bins really land, so aliases and linked builds pass", () => {
    const run = (cli: string) => consoleServicePorts("x", consolePlist([nodePath, cli, "console", "--port", "9420"]));

    // bin points through a symlink to dist/cli.js.
    const aliased = sgwPackage(path.join(root, "aliased"), { name: "@s-gw/s-gw", bin: { "s-gw": "./bin/run.js" } });
    mkdirSync(path.join(root, "aliased", "bin"), { recursive: true });
    symlinkSync(aliased, path.join(root, "aliased", "bin", "run.js"));
    expect(run(aliased)).toEqual([9420]);

    // Only the sgw alias is declared.
    expect(run(sgwPackage(path.join(root, "sgwonly"), { name: "@s-gw/s-gw", bin: { sgw: "./dist/cli.js" } }))).toEqual([9420]);

    // dist/cli.js is itself a link into a build folder.
    mkdirSync(path.join(root, "linked", "dist"), { recursive: true });
    mkdirSync(path.join(root, "linked", "build"), { recursive: true });
    writeFileSync(path.join(root, "linked", "build", "cli.js"), "");
    symlinkSync(path.join(root, "linked", "build", "cli.js"), path.join(root, "linked", "dist", "cli.js"));
    writeFileSync(path.join(root, "linked", "package.json"), JSON.stringify({ name: "@s-gw/s-gw", bin: { "s-gw": "./dist/cli.js" } }));
    expect(run(path.join(root, "linked", "dist", "cli.js"))).toEqual([9420]);

    // A bin that lands on a different file still fails.
    const split = sgwPackage(path.join(root, "split"), { name: "@s-gw/s-gw", bin: { "s-gw": "./bin/other.js" } });
    writeFileSync(path.join(root, "split", "bin-other.js"), "");
    mkdirSync(path.join(root, "split", "bin"), { recursive: true });
    writeFileSync(path.join(root, "split", "bin", "other.js"), "");
    expect(() => run(split)).toThrow(/cannot confirm/);
  });

  it("accepts the self-contained app's bundled launcher and links to it, and nothing that only looks like it", () => {
    const launcher = path.join(appRuntime, "bin", "s-gw");
    expect(consoleServicePorts("x", consolePlist([launcher, "console", "--port", "9600"]))).toEqual([9600]);
    expect(consoleServicePorts("x", consolePlist([launcher, "console"]))).toEqual([8718]);
    mkdirSync(path.join(root, "usrlocal", "bin"), { recursive: true });
    symlinkSync(launcher, path.join(root, "usrlocal", "bin", "s-gw"));
    expect(consoleServicePorts("x", consolePlist([path.join(root, "usrlocal", "bin", "s-gw"), "console", "--port", "9601"]))).toEqual([9601]);

    const copyRuntime = (name: string, opts: { marker?: boolean; script?: string; pkgName?: string }) => {
      const rt = path.join(root, name, "s-gw-runtime");
      sgwPackage(path.join(rt, "package"), { name: opts.pkgName ?? "@s-gw/s-gw", bin: { "s-gw": "./dist/cli.js" } });
      mkdirSync(path.join(rt, "node", "bin"), { recursive: true });
      writeFileSync(path.join(rt, "node", "bin", "node"), "");
      if (opts.marker !== false) writeFileSync(path.join(rt, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
      mkdirSync(path.join(rt, "bin"), { recursive: true });
      writeFileSync(path.join(rt, "bin", "s-gw"), opts.script ?? bundledLauncher);
      return path.join(rt, "bin", "s-gw");
    };
    const unconfirmed = /cannot confirm/;
    const unknownText = /launcher whose text is not one this s-gw knows/;
    expect(() => consoleServicePorts("x", consolePlist([copyRuntime("nomarker", { marker: false }), "console"]))).toThrow(unconfirmed);
    expect(() => consoleServicePorts("x", consolePlist([copyRuntime("edited", { script: bundledLauncher.replace("--port", "").replace('"$@"', '--port 9700 "$@"') }), "console"]))).toThrow(unknownText);
    expect(() => consoleServicePorts("x", consolePlist([copyRuntime("otherpkg", { pkgName: "other" }), "console"]))).toThrow(unconfirmed);
    expect(() => consoleServicePorts("x", consolePlist([copyRuntime("prefixed", { script: `#!/bin/sh\nexport X=1\n${bundledLauncher.slice("#!/bin/sh\n".length)}` }), "console"]))).toThrow(unknownText);
  });

  it("reads only kind from runtime.json", () => {
    const launcher = path.join(appRuntime, "bin", "s-gw");
    const run = () => consoleServicePorts("x", consolePlist([launcher, "console", "--port", "9610"]));
    writeFileSync(path.join(appRuntime, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime", version: "9.9.9", node: "made-up" }));
    expect(run()).toEqual([9610]);
    writeFileSync(path.join(appRuntime, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
    expect(run()).toEqual([9610]);
    writeFileSync(path.join(appRuntime, "runtime.json"), JSON.stringify({ kind: "other-runtime", version: "0.0.0" }));
    expect(run).toThrow(/cannot confirm/);
    writeFileSync(path.join(appRuntime, "runtime.json"), "not json");
    expect(run).toThrow(/cannot confirm/);
  });

  it("refuses a launcher text it does not know until that text is added to the list", () => {
    const launcher = path.join(appRuntime, "bin", "s-gw");
    const run = () => consoleServicePorts("x", consolePlist([launcher, "console", "--port", "9620"]));
    // A plausible future build that changes only a comment: a legitimate app this release cannot recognise.
    const future = futureLauncherText();
    const known = [...bundledLauncherTexts];
    writeFileSync(launcher, future);
    expect(run).toThrow(/launcher whose text is not one this s-gw knows/);
    bundledLauncherTexts.push(future);
    try {
      expect(run()).toEqual([9620]);
    } finally {
      bundledLauncherTexts.pop();
    }
    expect(run).toThrow(/launcher whose text is not one this s-gw knows/);
    expect(bundledLauncherTexts).toEqual(known);
  });

  it("knows the launcher text the current app build writes", () => {
    const build = repoText(path.join(process.cwd(), "scripts", "build-installers.mjs"));
    expectBuilderTextKnown(build, bundledLauncherTexts);
  });

  it("still knows the historical v1 launcher text", () => {
    expect(bundledLauncherTexts[0]).toBe(bundledLauncher);
  });

  it("builder check: a new builder text fails until listed, and listing it keeps v1 working", () => {
    // Synthetic builder sources, kept under the fixture folder for review.
    const real = currentBuilder();
    const v2Text = futureLauncherText();
    const rawTemplate = launcherTemplate(real);
    const v2Source = real.replace(rawTemplate, markFuture(rawTemplate));
    expect(v2Source).not.toBe(real);
    mkdirSync(path.join(root, "builders"), { recursive: true });
    writeFileSync(path.join(root, "builders", "build-installers-v2.mjs"), v2Source);
    const fromDisk = readFileSync(path.join(root, "builders", "build-installers-v2.mjs"), "utf8");
    expect(builderLauncherText(fromDisk)).toBe(v2Text);

    // Today's list does not know v2, so the guard fails.
    expect(() => expectBuilderTextKnown(fromDisk, [...bundledLauncherTexts])).toThrow();
    // Following the procedure (append, keep v1) makes the guard pass and leaves v1 listed.
    const updated = [...bundledLauncherTexts, v2Text];
    expectBuilderTextKnown(fromDisk, updated);
    expect(updated[0]).toBe(bundledLauncher);
    // Replacing v1 instead of appending still passes the builder check, which is why the
    // v1 assertion above is a separate test.
    expectBuilderTextKnown(fromDisk, [v2Text]);
    expect([v2Text][0]).not.toBe(bundledLauncher);

    // A builder whose launcher cannot be found never passes vacuously.
    writeFileSync(path.join(root, "builders", "build-installers-none.mjs"), "// no launcher here\n");
    expect(() => builderLauncherText(readFileSync(path.join(root, "builders", "build-installers-none.mjs"), "utf8"))).toThrow(/writeLauncher\(\) not found/);
    expect(() => expectBuilderTextKnown("// no launcher here\n", bundledLauncherTexts)).toThrow(/writeLauncher\(\) not found/);
  });

  it("builder check reads writeLauncher() itself, not an earlier write that looks the same", () => {
    // Built from the real builder's layout but only the fixed v1 text, so this test does not
    // depend on which text the current builder writes.
    const real = currentBuilder();
    const rawCurrent = launcherTemplate(real);
    const rawV1 = bundledLauncher.replace("/dist/cli.js", "/dist/${entrypoint}");
    expect(rawV1).not.toBe(bundledLauncher);
    const withLauncher = (raw: string) => real.replace(rawCurrent, raw);
    const marker = "\nfunction writeLauncher(target, entrypoint) {\n";
    const withEarlier = (source: string, fn: string) => {
      const i = source.indexOf(marker);
      expect(i).toBeGreaterThan(0);
      return `${source.slice(0, i + 1)}${fn}${source.slice(i + 1)}`;
    };
    // An unrelated function earlier in the file writes the known v1 text with the same call shape.
    const decoy = `function writeOldStub(target, entrypoint) {\n  writeFileSync(target, \`${rawV1}\`);\n}\n`;
    mkdirSync(path.join(root, "builders"), { recursive: true });
    const saveAndRead = (name: string, source: string) => {
      writeFileSync(path.join(root, "builders", name), source);
      return readFileSync(path.join(root, "builders", name), "utf8");
    };

    // writeLauncher() moves to an unknown text while the decoy still writes v1: must fail.
    const future = saveAndRead("build-installers-decoy-future.mjs", withEarlier(withLauncher(markFuture(rawV1)), decoy));
    expect(future.indexOf("function writeOldStub")).toBeLessThan(future.indexOf("function writeLauncher"));
    // The r8 extractor took the first match in the whole file, so it saw the decoy and passed.
    const unscoped = /writeFileSync\(target, `([\s\S]*?)`\);/u.exec(future)?.[1]?.replace("${entrypoint}", "cli.js");
    expect(unscoped).toBe(bundledLauncher);
    expect(builderLauncherText(future)).toBe(markFuture(bundledLauncher));
    expect(() => expectBuilderTextKnown(future, [bundledLauncher])).toThrow();

    // An earlier unrelated write does not hide a known writeLauncher() text.
    const junkDecoy = `function writeNotes(target) {\n  writeFileSync(target, \`notes for \${target}\n\`);\n}\n`;
    const known = saveAndRead("build-installers-decoy-known.mjs", withEarlier(withLauncher(rawV1), junkDecoy));
    expect(builderLauncherText(known)).toBe(bundledLauncher);
    expectBuilderTextKnown(known, [bundledLauncher]);

    // writeLauncher() writing something other than a template literal is an error even with a decoy before it.
    const notLiteral = saveAndRead("build-installers-decoy-nonliteral.mjs", withEarlier(real.replace(`writeFileSync(target, \`${rawCurrent}\`);`, "writeFileSync(target, renderLauncher(entrypoint));"), decoy));
    expect(notLiteral).toContain("writeFileSync(target, renderLauncher(entrypoint));");
    expect(() => builderLauncherText(notLiteral)).toThrow(/does not write a template literal/);
  });

  it("with v2 listed, an installed v1 app and a v2 app both pass; an older list refuses v2", () => {
    const v2Text = futureLauncherText();
    const known = [...bundledLauncherTexts];
    const v1App = path.join(appRuntime, "bin", "s-gw");
    const v2Rt = path.join(root, "v2app", "s-gw-runtime");
    sgwPackage(path.join(v2Rt, "package"));
    mkdirSync(path.join(v2Rt, "node", "bin"), { recursive: true });
    writeFileSync(path.join(v2Rt, "node", "bin", "node"), "");
    writeFileSync(path.join(v2Rt, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
    mkdirSync(path.join(v2Rt, "bin"), { recursive: true });
    writeFileSync(path.join(v2Rt, "bin", "s-gw"), v2Text);
    const run = (launcher: string) => consoleServicePorts("x", consolePlist([launcher, "console", "--port", "9630"]));

    // An older CLI (today's list) refuses the newer app's launcher in this mode.
    expect(() => run(path.join(v2Rt, "bin", "s-gw"))).toThrow(/launcher whose text is not one this s-gw knows/);
    // The exported list is mutable; this push stands in for a newer release's source.
    bundledLauncherTexts.push(v2Text);
    try {
      expect(run(path.join(v2Rt, "bin", "s-gw"))).toEqual([9630]);
      expect(run(v1App)).toEqual([9630]);
    } finally {
      bundledLauncherTexts.pop();
    }
    expect(bundledLauncherTexts).toEqual(known);
  });

  it("is a one-time look: a package changed after the check is judged again next time", () => {
    const run = () => consoleServicePorts("x", consolePlist([nodePath, cliPath, "console", "--port", "9430"]));
    expect(run()).toEqual([9430]);
    // Nothing stops the files changing after startup; the next start sees the change.
    writeFileSync(path.join(path.dirname(path.dirname(cliPath)), "package.json"), JSON.stringify({ name: "renamed" }));
    expect(() => run()).toThrow(/cannot confirm/);
  });

  it("stops on empty, malformed, repeated or unreadable ports instead of falling back to 8718", () => {
    const cli = [nodePath, cliPath, "console"];
    const unknown = [
      [],
      [...cli, "--port"],
      [...cli, "--port", "$SGW_PORT"],
      [...cli, "--port", "70000"],
      [...cli, "--port=0"],
      [...cli, "--port", "9150", "--port=9151"],
      "node cli.js console --port 9150",
      [1, 2]
    ];
    for (const args of unknown) {
      expect(() => consoleServicePorts("x", consolePlist(args)), JSON.stringify(args)).toThrow(/cannot tell which port the s-gw service uses/);
    }
    expect(() => consoleServicePorts("x", { Program: "/node" })).toThrow(/cannot tell which port/);
  });

  it("accepts only http and https menu-bar console URLs", () => {
    const env = (value: string) => ({ EnvironmentVariables: { SGW_CONSOLE_URL: value } });
    expect(menuBarConsolePort("x", env("http://127.0.0.1:9160/"))).toBe(9160);
    expect(menuBarConsolePort("x", env("http://127.0.0.1/"))).toBe(80);
    expect(menuBarConsolePort("x", env("https://127.0.0.1/"))).toBe(443);
    expect(menuBarConsolePort("x", {})).toBeUndefined();
    expect(menuBarConsolePort("x", { EnvironmentVariables: {} })).toBeUndefined();
    for (const value of ["ws://127.0.0.1:9161/", "file:///tmp/console", "ftp://127.0.0.1:9162/", "s-gw://console", "not a url"]) {
      expect(() => menuBarConsolePort("x", env(value)), value).toThrow(/cannot tell which console the menu bar uses/);
    }
  });
});

// A plist that could not be looked at, read or parsed: no command form, no CLI or launcher talk.
function fileGuidance(message: string, topic: "service" | "menubar"): void {
  expect(message).toContain("--operator-auth does not repair, replace or remove this file.");
  expect(message).toContain("`plutil -lint`");
  expect(message).toContain("These start checks changed no service or setting.");
  expect(message).not.toContain("Nothing was changed");
  expect(message).toContain("`s-gw console` without --operator-auth does not run this check.");
  expect(message).not.toContain("Service command form");
  expect(message).not.toContain("launcher text");
  expect(message).toContain(topic === "service"
    ? 'Service forms and repair options: docs/deployment.md, "Operator console: service compatibility".'
    : 'Menu-bar address options: docs/deployment.md, "Operator console: menu-bar address".');
}

// The menu bar's address: its own guidance, never the service repair pointer.
function menuGuidance(message: string): void {
  expect(message).toContain("The menu bar's console address is the SGW_CONSOLE_URL value in that file; --operator-auth only reads it and does not change the menu bar.");
  expect(message).toContain("These start checks changed no service or setting.");
  expect(message).toContain('Menu-bar address options: docs/deployment.md, "Operator console: menu-bar address".');
  expect(message).not.toContain("service compatibility");
  expect(message).not.toContain("launcher");
  expect(message).not.toContain("The s-gw running this check");
}

describe("refusal guidance for the service check", () => {
  const selected = "s-gw 0.1.9, an npm-installed CLI";
  const refusalOf = (fn: () => unknown): string => {
    try {
      fn();
    } catch (error) {
      return (error as Error).message;
    }
    throw new Error("expected a refusal");
  };
  const ports = (args: string[]) => consoleServicePorts("/standard/com.s-gw.sgw.console.plist", consolePlist(args), selected);
  const common = (message: string) => {
    expect(message).toContain(`The s-gw running this check is ${selected} (the kind is inferred from where it is installed), and it knows ${bundledLauncherTexts.length} app launcher text`);
    expect(message).toContain("These start checks changed no service or setting. --operator-auth does not rewrite, restart, replace or downgrade any service.");
    expect(message).not.toContain("Nothing was changed");
    expect(message).toContain("`s-gw console` without --operator-auth does not run this check.");
    expect(message).toContain('Service forms and repair options: docs/deployment.md, "Operator console: service compatibility".');
    // No promise that anything will work.
    expect(message).not.toMatch(/will (fix|work|succeed)|guaranteed to/u);
  };

  it("accepts every recognised form without a refusal", () => {
    expect(ports([nodePath, cliPath, "console", "--port", "9700"])).toEqual([9700]);
    expect(ports(["/usr/bin/env", "node", cliPath, "console"])).toEqual([8718]);
    expect(ports([binPath, "console", "--port=9701"])).toEqual([9701]);
    expect(ports([path.join(appRuntime, "bin", "s-gw"), "console", "--port", "9702"])).toEqual([9702]);
  });

  it("names the form and the selected CLI for an unknown form, and never echoes the service's arguments", () => {
    const secretish = "SGW_TOKEN=tok_live_5f9a2c";
    const message = refusalOf(() => ports(["/bin/sh", "-c", `${secretish} node /opt/private-dir/cli.js console --port 9999`]));
    common(message);
    expect(message).toContain("does not recognise the command");
    expect(message).toContain("Service command form: not one of the recognised forms.");
    expect(message).not.toContain("tok_live_5f9a2c");
    expect(message).not.toContain("private-dir");
    expect(message).not.toContain("9999");
    // Launcher advice only belongs to the launcher form.
    expect(message).not.toContain("A newer s-gw or a replaced app");
  });

  it("does not echo an unconfirmed CLI path", () => {
    mkdirSync(path.join(root, "acct-4471-private", "dist"), { recursive: true });
    writeFileSync(path.join(root, "acct-4471-private", "dist", "cli.js"), "");
    const message = refusalOf(() => ports([nodePath, path.join(root, "acct-4471-private", "dist", "cli.js"), "console"]));
    common(message);
    expect(message).toContain("cannot confirm that the service's CLI is an installed s-gw CLI");
    expect(message).toContain("Service command form: node + cli.js (the form `s-gw setup` and `s-gw service install` write).");
    expect(message).not.toContain("acct-4471-private");
    expect(message).not.toContain(root);
  });

  it("explains an app launcher with unknown text, without promising that an update fixes it", () => {
    const rt = path.join(root, "edited-app", "s-gw-runtime");
    sgwPackage(path.join(rt, "package"));
    mkdirSync(path.join(rt, "node", "bin"), { recursive: true });
    writeFileSync(path.join(rt, "node", "bin", "node"), "");
    writeFileSync(path.join(rt, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
    mkdirSync(path.join(rt, "bin"), { recursive: true });
    const launcher = path.join(rt, "bin", "s-gw");
    writeFileSync(launcher, bundledLauncher.replace('"$@"', '--port 9800 "$@"'));
    const message = refusalOf(() => ports([launcher, "console"]));
    common(message);
    expect(message).toContain("it runs an s-gw.app launcher whose text is not one this s-gw knows (edited, or from another build)");
    expect(message).toContain("Service command form: an s-gw or sgw command (an npm bin link or an s-gw.app launcher).");
    expect(message).toContain("A newer s-gw or a replaced app helps only if the s-gw that runs --operator-auth recognises the exact launcher text that results; neither is guaranteed.");
    expect(message).not.toContain("edited-app");

    // Content is all that is compared: the same file restored to a known text passes again.
    writeFileSync(launcher, bundledLauncher);
    expect(ports([launcher, "console"])).toEqual([8718]);
  });

  it("keeps the generic reason when the launcher is not an app launcher with unknown text", () => {
    // Known text, but the runtime's package is not s-gw: not a text problem.
    const rt = path.join(root, "badpkg-app", "s-gw-runtime");
    sgwPackage(path.join(rt, "package"), { name: "other", bin: { "s-gw": "./dist/cli.js" } });
    mkdirSync(path.join(rt, "node", "bin"), { recursive: true });
    writeFileSync(path.join(rt, "node", "bin", "node"), "");
    writeFileSync(path.join(rt, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
    mkdirSync(path.join(rt, "bin"), { recursive: true });
    writeFileSync(path.join(rt, "bin", "s-gw"), bundledLauncher);
    const badPkg = refusalOf(() => ports([path.join(rt, "bin", "s-gw"), "console"]));
    expect(badPkg).toContain("cannot confirm that the service's CLI");
    expect(badPkg).not.toContain("not one this s-gw knows");

    // A launcher link that points nowhere cannot be read at all.
    mkdirSync(path.join(root, "dangling-bin"), { recursive: true });
    symlinkSync(path.join(root, "nowhere", "s-gw"), path.join(root, "dangling-bin", "s-gw"));
    const dangling = refusalOf(() => ports([path.join(root, "dangling-bin", "s-gw"), "console"]));
    common(dangling);
    expect(dangling).toContain("cannot confirm that the service's CLI");
    expect(dangling).not.toContain("dangling-bin");
  });

  it("states what the selected CLI knows across versions", () => {
    const rt = path.join(root, "newer-app", "s-gw-runtime");
    sgwPackage(path.join(rt, "package"));
    mkdirSync(path.join(rt, "node", "bin"), { recursive: true });
    writeFileSync(path.join(rt, "node", "bin", "node"), "");
    writeFileSync(path.join(rt, "runtime.json"), JSON.stringify({ kind: "s-gw-self-contained-runtime" }));
    mkdirSync(path.join(rt, "bin"), { recursive: true });
    const newer = futureLauncherText();
    writeFileSync(path.join(rt, "bin", "s-gw"), newer);
    const known = [...bundledLauncherTexts];

    const older = refusalOf(() => ports([path.join(rt, "bin", "s-gw"), "console"]));
    expect(older).toContain(`it knows ${known.length} app launcher text${known.length === 1 ? "" : "s"}`);
    expect(older).toContain("not one this s-gw knows");
    // A release that lists the newer text accepts it and still accepts the older app.
    bundledLauncherTexts.push(newer);
    try {
      expect(ports([path.join(rt, "bin", "s-gw"), "console"])).toEqual([8718]);
      expect(ports([path.join(appRuntime, "bin", "s-gw"), "console"])).toEqual([8718]);
    } finally {
      bundledLauncherTexts.pop();
    }
    expect(bundledLauncherTexts).toEqual(known);
  });

  it("reports an unreadable plist by error code only, before pairing or the port are looked at", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    let probed = false;
    const probePort = async () => { probed = true; };
    const denied = () => { throw Object.assign(new Error("plutil: /Users/someone/Library/LaunchAgents/x.plist secret-ish detail"), { code: "EACCES" }); };
    const message = await checkOperatorConsoleStart(check({ readPlist: denied, probePort, selectedCli: selected })).then(() => "", (error: Error) => error.message);
    fileGuidance(message, "service");
    expect(message).toContain("(EACCES)");
    expect(message).not.toContain("secret-ish");
    expect(message).not.toContain("/Users/someone");

    const noCode = () => { throw new Error("plutil: bad thing at /private/place"); };
    const message2 = await checkOperatorConsoleStart(check({ readPlist: noCode, probePort, selectedCli: selected })).then(() => "", (error: Error) => error.message);
    expect(message2).toContain("(unreadable)");
    expect(message2).not.toContain("/private/place");

    const notObject = await checkOperatorConsoleStart(check({ readPlist: () => ["a"], probePort, selectedCli: selected })).then(() => "", (error: Error) => error.message);
    expect(notObject).toContain("could not understand");
    fileGuidance(notObject, "service");

    // A pairing setting that would also stop startup is never reached, and nothing is written.
    mkdirSync(sgwHome, { recursive: true });
    writeFileSync(path.join(sgwHome, "console-settings.json"), JSON.stringify({ pairing: true }));
    const unknown = await checkOperatorConsoleStart(check({ readPlist: () => consolePlist(["/bin/sh", "-c", "x"]), probePort, selectedCli: selected })).then(() => "", (error: Error) => error.message);
    expect(unknown).toContain("does not recognise the command");
    expect(unknown).not.toContain("Console pairing is on");
    expect(probed).toBe(false);
    expect(homeEntries()).toEqual(["console-settings.json"]);
    expect(JSON.parse(readFileSync(path.join(sgwHome, "console-settings.json"), "utf8"))).toEqual({ pairing: true });

    // With a recognised service the pairing check still runs and still stops.
    const paired = await checkOperatorConsoleStart(check({ readPlist: () => consolePlist([nodePath, cliPath, "console"]), probePort, selectedCli: selected })).then(() => "", (error: Error) => error.message);
    expect(paired).toContain("Console pairing is on");
    expect(probed).toBe(false);
  });

  it("points at a docs section that exists and does not promise a fix", () => {
    const docs = repoText(path.join(process.cwd(), "docs", "deployment.md"));
    const start = docs.indexOf("\n#### Operator console: service compatibility\n");
    expect(start).toBeGreaterThan(0);
    const section = docs.slice(start, docs.indexOf("\n#", start + 10));
    expect(section).toContain("helps only if");
    expect(section).toContain("Neither is guaranteed");
    expect(section).toContain("never rewrites, restarts, replaces or downgrades");
    expect(section).not.toMatch(/will (fix|work|succeed)/u);
    // No unsupported frequency claim, and recognition is stated against the running s-gw.
    expect(section).not.toMatch(/most common/u);
    expect(section).not.toMatch(/not recognised by any release/u);
    expect(section).toContain("or an `s-gw`/`sgw` command) when it can be determined");
    expect(section).toContain("exact text is one that the s-gw running the check knows");
    expect(section).toContain("This is not a statement about errors after startup.");
    // Absent is fine; present-but-bad files each stop with their own reason.
    expect(section).toContain("No plist at that path is fine");
    // Unknown text is refused whatever its age, and the launcher's shape matters as well.
    expect(section).toContain("refused whatever its age, whether it is edited, older or newer");
    expect(section).toContain("`runtime.json` whose `kind` is `s-gw-self-contained-runtime`");
    expect(section).not.toContain("a launcher from a build newer than that s-gw is not recognised");
    // s-gw details belong to command refusals only, and the version can be unknown.
    expect(section).toContain("No command form or s-gw details are shown, because no command was read");
    expect(section).toContain("which can be \"unknown version\"");
    const menu = docs.indexOf("\n#### Operator console: menu-bar address\n");
    expect(menu).toBeGreaterThan(start);
    const menuSection = docs.slice(menu, docs.indexOf("\nFor a background setup", menu));
    expect(menuSection).toContain("the menu bar is not touched");
    expect(menuSection).toContain("No menu-bar plist, or one with no `SGW_CONSOLE_URL`, is fine.");
    expect(menuSection).toContain("You do not need to share the value with anyone.");
    expect(menuSection).toContain("This wording applies only to `--operator-auth`; no other s-gw message changes.");
    expect(menuSection).not.toMatch(/stops when that file cannot be found/u);
  });

  it("describes the selected CLI by version and install kind, never by path", () => {
    const fake = (dir: string, version: unknown) => {
      mkdirSync(path.join(dir, "dist"), { recursive: true });
      writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "@s-gw/s-gw", version }));
      return path.join(dir, "dist", "operator-console.js");
    };
    const app = describeSelectedCli(fake(path.join(root, "who", "s-gw.app", "Contents", "Resources", "s-gw-runtime", "package"), "0.2.1"));
    expect(app).toBe("s-gw 0.2.1, the CLI bundled in an s-gw.app");
    const npm = describeSelectedCli(fake(path.join(root, "who", "lib", "node_modules", "@s-gw", "s-gw"), "0.2.0"));
    expect(npm).toBe("s-gw 0.2.0, an npm-installed CLI");
    const checkout = describeSelectedCli(fake(path.join(root, "who", "checkout"), "0.3.0-dev"));
    expect(checkout).toBe("s-gw 0.3.0-dev, a CLI outside an npm install or the app (such as a source checkout)");
    expect(describeSelectedCli(fake(path.join(root, "who", "odd"), "1.0 /etc/passwd"))).toBe("s-gw unknown version, a CLI outside an npm install or the app (such as a source checkout)");
    expect(describeSelectedCli(path.join(root, "who", "none", "dist", "operator-console.js"))).toContain("unknown version");
    for (const text of [app, npm, checkout]) expect(text).not.toContain(root);
    // The real module describes itself without a path too.
    expect(describeSelectedCli()).toMatch(/^s-gw \S+, /u);
    expect(describeSelectedCli()).not.toContain(process.cwd());
  });
});

describe("diagnostics across every refusal path", () => {
  const selected = "s-gw 0.1.9, an npm-installed CLI";
  const marker = "tok_live_SECRET42";
  const failOf = (check: Promise<void>) => check.then(() => { throw new Error("expected a refusal"); }, (error: Error) => error.message);
  const precise = (message: string) => {
    expect(message).toContain("These start checks changed no service or setting.");
    expect(message).not.toContain("Nothing was changed");
  };
  const guided = (message: string) => {
    precise(message);
    expect(message).toContain(`The s-gw running this check is ${selected}`);
    expect(message).toContain('docs/deployment.md, "Operator console: service compatibility"');
  };

  it("lets absent plists through and keeps the redaction inside --operator-auth only", async () => {
    // Nothing under LaunchAgents: only 8718 is reserved, and the check passes for another port.
    await expect(checkOperatorConsoleStart(check({ readPlist: () => { throw new Error("not read"); } }))).resolves.toBeUndefined();
    // The CLI imports only the start check, and calls it only under --operator-auth.
    const cliSource = repoText(path.join(process.cwd(), "src", "cli.ts"));
    const imports = cliSource.split("\n").filter((line) => line.includes("operator-console"));
    expect(imports).toEqual(['import { checkOperatorConsoleStart } from "./operator-console.js";']);
    expect(cliSource).toMatch(/if \(protectedOperator\) \{\s*await checkOperatorConsoleStart\(/u);
    expect(cliSource.match(/checkOperatorConsoleStart\(/gu)?.length).toBe(1);
  });

  it("never uses the broad wording anywhere in the checks", () => {
    const src = repoText(path.join(process.cwd(), "src", "operator-console.ts"));
    expect(src).not.toContain("Nothing was changed");
  });

  it("explains a service plist that is a dangling link, keeping its fixed path", async () => {
    mkdirSync(agentsDir(), { recursive: true });
    symlinkSync(path.join(root, "gone", "console.plist"), path.join(agentsDir(), "com.s-gw.sgw.console.plist"));
    const message = await failOf(checkOperatorConsoleStart(check({ readPlist: () => ({}), selectedCli: selected })));
    expect(message).toContain(`found ${path.join(agentsDir(), "com.s-gw.sgw.console.plist")} but cannot follow it (ENOENT)`);
    fileGuidance(message, "service");
    expect(homeEntries()).toEqual([]);
  });

  // Windows reports ENOENT here and lets the start go on; the LaunchAgents check only matters on macOS.
  it.skipIf(process.platform === "win32")("explains a LaunchAgents path that cannot be checked", async () => {
    // Library/LaunchAgents is a plain file here, so lstat of the plist fails with ENOTDIR.
    const odd = path.join(root, "oddhome");
    mkdirSync(path.join(odd, "Library"), { recursive: true });
    writeFileSync(path.join(odd, "Library", "LaunchAgents"), "not a folder");
    const message = await failOf(checkOperatorConsoleStart(check({ userHome: odd, readPlist: () => ({}), selectedCli: selected })));
    expect(message).toContain("could not check");
    expect(message).toContain("(ENOTDIR)");
    fileGuidance(message, "service");
  });

  it("explains menu-bar problems without quoting the URL or an unknown scheme", async () => {
    placePlist("com.s-gw.sgw.menubar.plist");
    const run = (env: unknown) => failOf(checkOperatorConsoleStart(check({ readPlist: () => ({ EnvironmentVariables: env }), selectedCli: selected })));

    const notObject = await run(["SGW_CONSOLE_URL"]);
    expect(notObject).toContain("could not understand the environment");
    menuGuidance(notObject);

    const unparsable = await run({ SGW_CONSOLE_URL: `not a url ${marker}` });
    expect(unparsable).toContain("could not read SGW_CONSOLE_URL");
    expect(unparsable).not.toContain(marker);
    menuGuidance(unparsable);

    const secretScheme = await run({ SGW_CONSOLE_URL: `${marker.toLowerCase().replace(/_/gu, "")}:abc` });
    expect(secretScheme).toContain("does not recognise this scheme of SGW_CONSOLE_URL");
    expect(secretScheme.toLowerCase()).not.toContain("toklivesecret42");
    menuGuidance(secretScheme);

    const hint = "Look at SGW_CONSOLE_URL in that file yourself; you do not need to share its value. For this check it must be an http: or https: address.";
    expect(secretScheme).toContain(hint);
    expect(unparsable).toContain(hint);
    expect(notObject).not.toContain(hint);

    const ws = await run({ SGW_CONSOLE_URL: "ws://127.0.0.1:9000" });
    expect(ws).toContain(hint);
    expect(ws).toContain("does not recognise the ws: SGW_CONSOLE_URL");
    expect(ws).not.toContain("9000");
    menuGuidance(ws);

    const withUser = await run({ SGW_CONSOLE_URL: `ftp://user:${marker}@127.0.0.1:21/` });
    expect(withUser).not.toContain(marker);
  });

  it("refuses script-like menu-bar URLs and names their scheme", async () => {
    placePlist("com.s-gw.sgw.menubar.plist");
    const run = (value: string) => failOf(checkOperatorConsoleStart(check({ readPlist: () => ({ EnvironmentVariables: { SGW_CONSOLE_URL: value } }), selectedCli: selected })));
    for (const [value, scheme] of [["javascript:alert(1)", "javascript:"], ["data:text/html,hi", "data:"], ["vbscript:msgbox(1)", "vbscript:"], ["VBScript:msgbox(1)", "vbscript:"]]) {
      const message = await run(value);
      expect(message).toContain(`does not recognise the ${scheme} SGW_CONSOLE_URL`);
      expect(message).not.toContain("msgbox");
      menuGuidance(message);
    }
  });

  it("keeps the regular menu-bar URL working", () => {
    expect(menuBarConsolePort("x", { EnvironmentVariables: { SGW_CONSOLE_URL: "http://127.0.0.1:9150" } })).toBe(9150);
    expect(menuBarConsolePort("x", { EnvironmentVariables: { SGW_CONSOLE_URL: "https://127.0.0.1" } })).toBe(443);
    expect(menuBarConsolePort("x", { EnvironmentVariables: {} })).toBeUndefined();
  });

  it("gives a menu-bar plist that cannot be read or followed the menu-bar pointer, not the service one", async () => {
    placePlist("com.s-gw.sgw.menubar.plist");
    const denied = () => { throw Object.assign(new Error("plutil: detail"), { code: "EACCES" }); };
    const unreadable = await failOf(checkOperatorConsoleStart(check({ readPlist: denied, selectedCli: selected })));
    expect(unreadable).toContain("so it cannot tell which console the menu bar uses.");
    fileGuidance(unreadable, "menubar");
    expect(unreadable).not.toContain("service compatibility");

    const notObject = await failOf(checkOperatorConsoleStart(check({ readPlist: () => "x", selectedCli: selected })));
    expect(notObject).toContain("could not understand");
    fileGuidance(notObject, "menubar");

    const odd = path.join(root, "menuhome", "Library", "LaunchAgents");
    mkdirSync(odd, { recursive: true });
    symlinkSync(path.join(root, "menu-gone.plist"), path.join(odd, "com.s-gw.sgw.menubar.plist"));
    const dangling = await failOf(checkOperatorConsoleStart(check({ userHome: path.join(root, "menuhome"), readPlist: () => ({}), selectedCli: selected })));
    expect(dangling).toContain("but cannot follow it (ENOENT), so it cannot tell which console the menu bar uses.");
    fileGuidance(dangling, "menubar");
  });

  it("shows a command form only when one could be determined", () => {
    const formless = [consolePlist([]), consolePlist([1, 2]), {}];
    for (const plist of formless) {
      let message = "";
      try {
        consoleServicePorts("svc.plist", plist as Record<string, unknown>, selected);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toContain("could not find the service command");
      expect(message).not.toContain("Service command form");
      guided(message);
    }
  });

  it("never echoes service arguments in any service refusal", () => {
    const cases: string[][] = [
      ["/bin/sh", "-c", `node /opt/cli.js console --token ${marker}`],
      [nodePath, path.join(root, marker, "dist", "cli.js"), "console"],
      [nodePath, cliPath, "console", "--port", "9001", "--port", marker],
      [nodePath, cliPath, "console", "--port", marker],
      [nodePath, cliPath, "console", `--port=${marker}`],
      [path.join(root, marker, "s-gw"), "console"]
    ];
    for (const args of cases) {
      let message = "";
      try {
        consoleServicePorts(path.join(agentsDir(), "com.s-gw.sgw.console.plist"), consolePlist(args), selected);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).not.toBe("");
      expect(message).not.toContain(marker);
      guided(message);
    }
  });

  it("states pairing refusals precisely and leaves every pairing file as it was", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    const readPlist = () => consolePlist([nodePath, cliPath, "console"]);
    const run = () => failOf(checkOperatorConsoleStart(check({ readPlist, selectedCli: selected })));
    mkdirSync(sgwHome, { recursive: true });
    const settings = path.join(sgwHome, "console-settings.json");

    writeFileSync(settings, JSON.stringify({ pairing: true }));
    const on = await run();
    expect(on).toContain("Console pairing is on");
    expect(on).toContain("Pairing was left as it is.");
    precise(on);

    writeFileSync(settings, JSON.stringify({ pairing: "maybe" }));
    const unknown = await run();
    expect(unknown).toContain('no plain true or false "pairing" value');
    expect(unknown).toContain("--operator-auth does not edit it.");
    precise(unknown);
    expect(readFileSync(settings, "utf8")).toBe(JSON.stringify({ pairing: "maybe" }));

    writeFileSync(settings, JSON.stringify({ pairing: false }));
    writeFileSync(path.join(sgwHome, "run"), "a file, not a folder");
    const runFile = await run();
    expect(runFile).toContain("is not a plain directory");
    precise(runFile);
    expect(readFileSync(path.join(sgwHome, "run"), "utf8")).toBe("a file, not a folder");

    const home2 = path.join(root, "state-sockets");
    mkdirSync(path.join(home2, "run"), { recursive: true });
    writeFileSync(path.join(home2, "run", "console-9301.sock"), "");
    writeFileSync(path.join(home2, "run", "unrelated.txt"), "");
    const sockets = await failOf(checkOperatorConsoleStart(check({ sgwHome: home2, readPlist, selectedCli: selected })));
    expect(sockets).toContain("console-9301.sock");
    expect(sockets).not.toContain("unrelated.txt");
    expect(sockets).toContain("the socket may be left over from one that stopped; --operator-auth does not remove it.");
    precise(sockets);
    expect(readdirSync(path.join(home2, "run")).sort()).toEqual(["console-9301.sock", "unrelated.txt"]);

    const home3 = path.join(root, "state-dirsetting");
    mkdirSync(path.join(home3, "console-settings.json"), { recursive: true });
    const dirSetting = await failOf(checkOperatorConsoleStart(check({ sgwHome: home3, readPlist, selectedCli: selected })));
    expect(dirSetting).toContain("(EISDIR)");
    precise(dirSetting);
  });

  it("suggests a port that is not reserved too, and keeps the busy-port message", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    const reservedTwice = () => consolePlist([nodePath, cliPath, "console", "--port", "8719"]);
    const message = await failOf(checkOperatorConsoleStart(check({ port: 8719, readPlist: reservedTwice })));
    expect(message).toContain("will not use port 8719");
    expect(message).toContain("--port 8720");

    const plain = () => consolePlist([nodePath, cliPath, "console"]);
    const def = await failOf(checkOperatorConsoleStart(check({ port: 8718, readPlist: plain })));
    expect(def).toContain("--port 8719");

    const busy = async () => { throw Object.assign(new Error("listen EADDRINUSE"), { code: "EADDRINUSE" }); };
    const inUse = await failOf(checkOperatorConsoleStart(check({ port: 9400, readPlist: plain, probePort: busy })));
    expect(inUse).toBe("Port 9400 on 127.0.0.1 is already in use. Pick another --port; --operator-auth does not stop anything that is running.");

    // Other probe errors are passed through as they are.
    const denied = async () => { throw Object.assign(new Error("listen EACCES: permission denied 127.0.0.1:9401"), { code: "EACCES" }); };
    expect(await failOf(checkOperatorConsoleStart(check({ port: 9401, readPlist: plain, probePort: denied })))).toBe("listen EACCES: permission denied 127.0.0.1:9401");
  });

  it("prints the fixed plist path with the home folder, as before", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    const message = await failOf(checkOperatorConsoleStart(check({ readPlist: () => consolePlist(["/bin/false"]), selectedCli: selected })));
    // The standard path under the user's home is kept so the user can find the file.
    expect(message).toContain(path.join(userHome, "Library", "LaunchAgents", "com.s-gw.sgw.console.plist"));
  });
});

describe("start checks with mocked service definitions", () => {
  it("refuses the service port and the default, and stops when the service command is not recognised", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    let args: string[] = ["/usr/bin/env", "node", cliPath, "console", "--port", "9140"];
    const readPlist = () => consolePlist(args);
    await expect(checkOperatorConsoleStart(check({ port: 9140, readPlist }))).rejects.toThrow(/will not use port 9140/);
    await expect(checkOperatorConsoleStart(check({ port: 8718, readPlist }))).rejects.toThrow(/will not use port 8718/);
    await expect(checkOperatorConsoleStart(check({ port: 9141, readPlist }))).resolves.toBeUndefined();

    args = ["/bin/sh", "-c", "echo console; exec /opt/start-sgw.sh"];
    await expect(checkOperatorConsoleStart(check({ port: 9141, readPlist }))).rejects.toThrow(/does not recognise the command/);
    expect(homeEntries()).toEqual([]);
  });

  it("refuses the menu bar's port and stops on an unknown URL scheme", async () => {
    placePlist("com.s-gw.sgw.menubar.plist");
    let url = "http://127.0.0.1:9160/";
    const readPlist = () => ({ EnvironmentVariables: { SGW_CONSOLE_URL: url } });
    await expect(checkOperatorConsoleStart(check({ port: 9160, readPlist }))).rejects.toThrow(/will not use port 9160/);
    url = "ws://127.0.0.1:9160/";
    await expect(checkOperatorConsoleStart(check({ port: 9170, readPlist }))).rejects.toThrow(/does not recognise the ws:/);
  });

  it("checks in order and stops before reading anything on the wrong platform", async () => {
    placePlist("com.s-gw.sgw.console.plist");
    const readPlist = vi.fn(() => consolePlist([nodePath, cliPath, "console", "--port", "9123"]));
    const probePort = vi.fn(async () => {});
    await expect(checkOperatorConsoleStart(check({ platform: "linux", readPlist, probePort }))).rejects.toThrow(/macOS only/);
    await expect(checkOperatorConsoleStart(check({ stdinIsTTY: false, readPlist, probePort }))).rejects.toThrow(/interactive terminal/);
    expect(readPlist).not.toHaveBeenCalled();
    expect(probePort).not.toHaveBeenCalled();

    mkdirSync(sgwHome, { recursive: true });
    writeFileSync(path.join(sgwHome, "console-settings.json"), JSON.stringify({ pairing: true }));
    await expect(checkOperatorConsoleStart(check({ readPlist, probePort }))).rejects.toThrow(/Console pairing is on/);
    expect(readPlist).toHaveBeenCalledTimes(1);
    expect(probePort).not.toHaveBeenCalled();
    expect(homeEntries()).toEqual(["console-settings.json"]);
  });
});

describe("pairing state", () => {
  it("continues only for nothing at the path or an explicit false", async () => {
    await expect(checkOperatorConsoleStart(check())).resolves.toBeUndefined();
    mkdirSync(sgwHome, { recursive: true });
    writeFileSync(path.join(sgwHome, "console-settings.json"), JSON.stringify({ pairing: false }));
    await expect(checkOperatorConsoleStart(check())).resolves.toBeUndefined();
  });

  it("stops when the setting was lost behind a symlink, is on, or is unknown, and leaves it alone", async () => {
    mkdirSync(sgwHome, { recursive: true });
    const setting = path.join(sgwHome, "console-settings.json");
    symlinkSync(path.join(root, "lost-settings.json"), setting);
    await expect(checkOperatorConsoleStart(check())).rejects.toThrow(/cannot follow it .*cannot tell whether console pairing is on/);
    expect(homeEntries()).toEqual(["console-settings.json"]);

    const target = path.join(root, "lost-settings.json");
    for (const [content, pattern] of [
      [JSON.stringify({ pairing: true }), /Console pairing is on/],
      ["{}", /cannot tell whether console pairing is on/],
      ["not json", /cannot tell whether console pairing is on/]
    ] as const) {
      writeFileSync(target, content);
      await expect(checkOperatorConsoleStart(check())).rejects.toThrow(pattern);
    }
    expect(homeEntries()).toEqual(["console-settings.json"]);
  });

  it("stops while a pairing socket name is present", async () => {
    mkdirSync(path.join(sgwHome, "run"), { recursive: true });
    writeFileSync(path.join(sgwHome, "run", "console-9001.sock"), "");
    await expect(checkOperatorConsoleStart(check())).rejects.toThrow(/paired console socket/);
  });
});

function fakeStore(init: () => Promise<void>): SecretStore {
  return { init, storePath: path.join(sgwHome, "store.json"), home: sgwHome } as unknown as SecretStore;
}

async function freePortBusy(): Promise<{ port: number; close: () => Promise<void> }> {
  const holder = createServer();
  await new Promise<void>((resolve) => holder.listen(0, "127.0.0.1", () => resolve()));
  return {
    port: (holder.address() as AddressInfo).port,
    close: () => new Promise<void>((resolve) => holder.close(() => resolve()))
  };
}

async function canBind(port: number): Promise<boolean> {
  const probe = createServer();
  return new Promise((resolve) => {
    probe.once("error", () => resolve(false));
    probe.listen(port, "127.0.0.1", () => probe.close(() => resolve(true)));
  });
}

describe("direct server: platform and pre-bind order", () => {
  it.each(["linux", "win32"] as const)("refuses operator mode on %s before touching the store or a port", async (platform) => {
    const init = vi.fn(async () => {});
    const shown = vi.fn();
    await expect(startConsoleServer({ port: 0, store: fakeStore(init), operatorAuth: { displayCode: shown, platform } })).rejects.toThrow(/macOS only/);
    expect(init).not.toHaveBeenCalled();
    expect(shown).not.toHaveBeenCalled();
  });

  it("does not open the store when the port is lost at bind time", async () => {
    const busy = await freePortBusy();
    try {
      const init = vi.fn(async () => {});
      const shown = vi.fn();
      await expect(startConsoleServer({ port: busy.port, store: fakeStore(init), operatorAuth: { displayCode: shown, platform: "darwin" } }))
        .rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(init).not.toHaveBeenCalled();
      expect(shown).not.toHaveBeenCalled();
    } finally {
      await busy.close();
    }
  });

  it("closes the listener and shows no code when opening the store fails after binding", async () => {
    const busy = await freePortBusy();
    const port = busy.port;
    await busy.close();
    const shown = vi.fn();
    const init = vi.fn(async () => { throw new Error("synthetic init failure"); });
    await expect(startConsoleServer({ port, store: fakeStore(init), operatorAuth: { displayCode: shown, platform: "darwin" } }))
      .rejects.toThrow(/synthetic init failure/);
    expect(init).toHaveBeenCalledTimes(1);
    expect(shown).not.toHaveBeenCalled();
    expect(await canBind(port)).toBe(true);
  });

  it("keeps the regular console's order: store first, then the listener", async () => {
    const busy = await freePortBusy();
    try {
      const init = vi.fn(async () => {});
      await expect(startConsoleServer({ port: busy.port, store: fakeStore(init) })).rejects.toMatchObject({ code: "EADDRINUSE" });
      expect(init).toHaveBeenCalledTimes(1);
    } finally {
      await busy.close();
    }
  });
});

interface Raw { status: number; headers: Record<string, string | string[] | undefined>; text: string }

function raw(url: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<Raw> {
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

async function operator(port = 0): Promise<{ server: RunningConsoleServer; code: string }> {
  let code = "";
  const server = await startConsoleServer({ port, operatorAuth: { displayCode: (value) => { code = value; }, platform: "darwin" } });
  servers.push(server);
  return { server, code };
}

const originOf = (server: RunningConsoleServer) => server.url.replace(/\/$/u, "");

function enroll(server: RunningConsoleServer, code: string, origin = originOf(server)): Promise<Raw> {
  return raw(`${server.url}auth/enroll`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: origin },
    body: JSON.stringify({ code })
  });
}

async function signIn(server: RunningConsoleServer, code: string): Promise<{ cookie: string; proof: string }> {
  const response = await enroll(server, code);
  expect(response.status).toBe(200);
  return { cookie: String(response.headers["set-cookie"]).split(";")[0], proof: JSON.parse(response.text).proof };
}

function call(server: RunningConsoleServer, pathName: string, headers: Record<string, string>, method = "GET", body?: string): Promise<Raw> {
  return raw(`${server.url}${pathName}`, { method, headers, body });
}

describe("operator sessions over HTTP", () => {
  it("leaves the regular console as before: token in the page, open health, no cookie", async () => {
    const server = await startConsoleServer({ port: 0 });
    servers.push(server);
    const page = await raw(server.url);
    expect(page.text).toContain(`window.SGW_CONSOLE_TOKEN=${JSON.stringify(server.token)};window.SGW_CONSOLE_LIVE=true;</script>`);
    expect(page.text).not.toContain("SGW_CONSOLE_OPERATOR_AUTH");
    expect(page.headers["set-cookie"]).toBeUndefined();
    expect((await raw(`${server.url}api/health`)).status).toBe(200);
  });

  it("signs in with the right code after many wrong ones", async () => {
    const { server, code } = await operator();
    const wrong = code.slice(0, -1) + (code.endsWith("A") ? "B" : "A");
    const statuses: number[] = [];
    for (let i = 0; i < 12; i += 1) statuses.push((await enroll(server, wrong)).status);
    expect(statuses).toEqual([...Array(10).fill(401), 429, 429]);
    await signIn(server, code);
  });

  it("keeps health closed without a session and checks Origin", async () => {
    const { server, code } = await operator();
    const signed = await signIn(server, code);
    const own = { Cookie: signed.cookie, "X-SGW-Console-Token": signed.proof };
    expect((await raw(`${server.url}api/health`)).status).toBe(401);
    expect((await call(server, "api/health", own)).status).toBe(200);
    expect((await call(server, "api/state", { ...own, Origin: "http://evil.example" })).status).toBe(403);
    expect((await call(server, "api/state", own)).status).toBe(200);
    const write = JSON.stringify({ text: "x", persist: false });
    expect((await call(server, "api/scan", { ...own, "Content-Type": "application/json" }, "POST", write)).status).toBe(403);
    expect((await call(server, "api/scan", { ...own, "Content-Type": "application/json", Origin: originOf(server) }, "POST", write)).status).toBe(200);
    expect((await enroll(server, code, "http://127.0.0.1:1")).status).toBe(403);
  });

  it("keeps two consoles' sessions apart when the browser sends both cookies", async () => {
    const a = await operator();
    const b = await operator();
    const signedA = await signIn(a.server, a.code);
    const signedB = await signIn(b.server, b.code);
    expect(signedA.cookie.split("=")[0]).not.toBe(signedB.cookie.split("=")[0]);
    const both = `${signedA.cookie}; ${signedB.cookie}`;
    expect((await call(a.server, "api/state", { Cookie: both, "X-SGW-Console-Token": signedA.proof })).status).toBe(200);
    expect((await call(b.server, "api/state", { Cookie: both, "X-SGW-Console-Token": signedB.proof })).status).toBe(200);
    expect((await call(a.server, "api/state", { Cookie: both, "X-SGW-Console-Token": signedB.proof })).status).toBe(403);
    // Signing in again on A does not end B's session.
    expect((await call(b.server, "api/state", { Cookie: signedB.cookie, "X-SGW-Console-Token": signedB.proof })).status).toBe(200);
  });

  it("sends a reloaded tab to the restart page and ends sessions on restart", async () => {
    const first = await operator();
    const signed = await signIn(first.server, first.code);
    const reloaded = await raw(first.server.url, { headers: { Cookie: signed.cookie } });
    expect(reloaded.text).toContain('id="restart"');
    expect(reloaded.text).not.toContain("SGW_CONSOLE_TOKEN");

    const port = Number(new URL(first.server.url).port);
    await servers.pop()!.close();
    const second = await operator(port);
    expect((await call(second.server, "api/state", { Cookie: signed.cookie, "X-SGW-Console-Token": signed.proof })).status).toBe(401);
    expect((await enroll(second.server, first.code)).status).toBe(401);
    await signIn(second.server, second.code);
  });
});
