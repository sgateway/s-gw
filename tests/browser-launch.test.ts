import { describe, expect, it } from "vitest";
import { openBrowser, openConsoleLaunch, runLauncher } from "../src/browser-launch.js";
import { launchUrlFor, redactLaunchUrl } from "../src/console-pairing.js";

const code = "Q".repeat(32);
const launchUrl = launchUrlFor("http://127.0.0.1:8718/", code, "/approvals");
const unix = process.platform !== "win32";

describe("browser launch never leaks a pairing code", () => {
  it.runIf(unix)("keeps the code out of a failed launcher's error", async () => {
    const failing = await runLauncher("/usr/bin/false", [], redactLaunchUrl(launchUrl)).catch((error: Error) => error);
    expect(failing).toBeInstanceOf(Error);
    expect(String((failing as Error).message)).toMatch(/exited with status 1/u);
    expect(String((failing as Error).message)).not.toContain(code);

    const missing = await runLauncher("/nonexistent/sgw-launcher", [], redactLaunchUrl(launchUrl)).catch((error: Error) => error);
    expect(missing).toBeInstanceOf(Error);
    expect(String((missing as Error).message)).not.toContain(code);
  });

  it("labels openBrowser failures without the fragment", async () => {
    const labels: string[] = [];
    await openBrowser(launchUrl, async (_command, _args, label) => {
      labels.push(label);
    });
    expect(labels).toHaveLength(1);
    expect(labels[0]).not.toContain(code);
    expect(labels[0]).toContain("http://127.0.0.1:8718/pair");
  });

  it("opens a paired launch on macOS through the launch file, with no code in any argument", async () => {
    const calls: Array<{ command: string; args: string[] }> = [];
    await openConsoleLaunch(
      { kind: "paired", url: launchUrl, minted: { code, expiresAt: 0, launchFile: "/private/run/launch-abc.html" } },
      {
        platform: "darwin",
        defaultBrowserApp: async () => "/Applications/Some Browser.app",
        run: async (command, args) => {
          calls.push({ command, args });
        }
      }
    );
    expect(calls).toEqual([
      { command: "/usr/bin/open", args: ["-a", "/Applications/Some Browser.app", "/private/run/launch-abc.html"] }
    ]);
    expect(JSON.stringify(calls)).not.toContain(code);
  });

  it("keeps plain launches on the plain URL", async () => {
    const calls: string[][] = [];
    await openConsoleLaunch({ kind: "plain", url: "http://127.0.0.1:8718/" }, {
      run: async (_command, args) => {
        calls.push(args);
      }
    });
    expect(calls.at(-1)?.at(-1)).toBe("http://127.0.0.1:8718/");
  });
});
