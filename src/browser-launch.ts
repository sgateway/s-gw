import { execFile, spawn } from "node:child_process";
import { redactLaunchUrl, type MintedCode } from "./console-pairing.js";
import { trustedWindowsSystemExecutableSync, windowsSystemEnvironment } from "./windows-system.js";

export type ConsoleLaunch =
  | { kind: "plain"; url: string }
  | { kind: "paired"; minted: MintedCode; url: string };

export interface LaunchDeps {
  platform?: NodeJS.Platform;
  run?: (command: string, args: string[], label: string) => Promise<void>;
  defaultBrowserApp?: () => Promise<string | undefined>;
}

// On macOS a paired launch opens the private redirect file in the default web browser,
// so only a file path, never the code, appears in a process argument list.
export async function openConsoleLaunch(launch: ConsoleLaunch, deps: LaunchDeps = {}): Promise<void> {
  const platform = deps.platform ?? process.platform;
  const run = deps.run ?? runLauncher;
  if (launch.kind === "plain") {
    await openBrowser(launch.url, run);
    return;
  }
  if (platform === "darwin" && launch.minted.launchFile) {
    const browser = await (deps.defaultBrowserApp ?? defaultBrowserAppOnMac)();
    await run("/usr/bin/open", browser ? ["-a", browser, launch.minted.launchFile] : [launch.minted.launchFile], "the console launch page");
    return;
  }
  await openBrowser(launch.url, run);
}

function defaultBrowserAppOnMac(): Promise<string | undefined> {
  const script = "ObjC.import('AppKit');" +
    "var u=$.NSWorkspace.sharedWorkspace.URLForApplicationToOpenURL($.NSURL.URLWithString('http://127.0.0.1/'));" +
    "u.isNil()?'':u.path.js";
  return new Promise((resolve) => {
    execFile("/usr/bin/osascript", ["-l", "JavaScript", "-e", script], { timeout: 3_000 }, (error, stdout) => {
      const found = String(stdout || "").trim();
      resolve(!error && found.endsWith(".app") ? found : undefined);
    });
  });
}

export async function openBrowser(url: string, run = runLauncher): Promise<void> {
  const command = process.platform === "darwin"
    ? "/usr/bin/open"
    : process.platform === "win32"
      ? trustedWindowsSystemExecutableSync("rundll32.exe")
      : "/usr/bin/xdg-open";
  const args = process.platform === "win32"
    ? [`${trustedWindowsSystemExecutableSync("url.dll")},FileProtocolHandler`, url]
    : [url];
  await run(command, args, redactLaunchUrl(url));
}

// `label` goes into error messages, so callers pass something without one-time codes.
export async function runLauncher(command: string, args: string[], label: string): Promise<void> {
  const child = spawn(command, args, {
    detached: true,
    env: process.platform === "win32" ? windowsSystemEnvironment() : process.env,
    stdio: "ignore",
    shell: false
  });
  await new Promise<void>((resolve, reject) => {
    let spawned = false;
    const timer = setTimeout(() => {
      if (!spawned) {
        reject(new Error(`Timed out opening the browser for ${label}`));
        return;
      }
      resolve();
    }, 3_000);
    child.once("spawn", () => {
      spawned = true;
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (code === 0) resolve();
      else reject(new Error(`Browser launcher exited with status ${code ?? "unknown"} for ${label}`));
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(new Error(`Could not open the browser for ${label}: ${error.message}`));
    });
  });
  child.unref();
}

