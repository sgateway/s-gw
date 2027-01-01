import { randomBytes } from "node:crypto";
import { mkdirSync, realpathSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, beforeEach } from "vitest";

// Each of these beats the throwaway home a test passes to the agent installer.
const agentProfileVars = ["CODEX_HOME", "GEMINI_CLI_HOME", "COPILOT_HOME", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR"];
const originalEnvironment: NodeJS.ProcessEnv = {
  ...Object.fromEntries(agentProfileVars.map((name) => [name, process.env[name]])),
  TEMP: process.env.TEMP,
  TMP: process.env.TMP,
  SGW_TEST_HOME_ROOT: process.env.SGW_TEST_HOME_ROOT,
  SGW_HOME: process.env.SGW_HOME,
  SGW_RECOVERY_HOME: process.env.SGW_RECOVERY_HOME,
  SGW_LOGIN_SESSION_ID: process.env.SGW_LOGIN_SESSION_ID
};
const windowsTestRoot = makeWindowsTestRoot();
const testHomeRoot = windowsTestRoot || path.resolve(os.tmpdir());
refuseTempInsideCodexProfile(testHomeRoot);
if (windowsTestRoot) {
  process.env.TEMP = windowsTestRoot;
  process.env.TMP = windowsTestRoot;
}
const suiteHome = path.join(testHomeRoot, `sgw-vitest-${testPathSuffix()}`);
const suiteRecoveryHome = `${suiteHome}-recovery`;

function useDisposableHomes(): void {
  process.env.SGW_TEST_MODE = "1";
  process.env.SGW_TEST_HOME_ROOT = testHomeRoot;
  process.env.SGW_HOME = suiteHome;
  process.env.SGW_RECOVERY_HOME = suiteRecoveryHome;
  process.env.SGW_LOGIN_SESSION_ID = "vitest-login-session";
  for (const name of agentProfileVars) delete process.env[name];
}

useDisposableHomes();
beforeAll(() => {
  if (windowsTestRoot) {
    mkdirSync(path.dirname(windowsTestRoot), { recursive: true });
    mkdirSync(windowsTestRoot, { mode: 0o700 });
  }
  mkdirSync(suiteHome, { mode: 0o700 });
});
beforeEach(useDisposableHomes);

afterAll(() => {
  rmSync(suiteHome, { recursive: true, force: true });
  rmSync(suiteRecoveryHome, { recursive: true, force: true });
  if (windowsTestRoot) {
    rmSync(windowsTestRoot, { recursive: true, force: true });
  }
  for (const [name, value] of Object.entries(originalEnvironment)) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
});

function makeWindowsTestRoot(): string | undefined {
  if (process.platform !== "win32") return undefined;

  const localAppData = process.env.LOCALAPPDATA?.trim()
    || path.join(os.homedir(), "AppData", "Local");
  const tempParent = path.join(localAppData, "Temp");
  return path.join(tempParent, `sgw-vitest-root-${testPathSuffix()}`);
}

function refuseTempInsideCodexProfile(tempRoot: string): void {
  const profiles = [path.join(os.homedir(), ".codex")];
  const inherited = process.env.CODEX_HOME?.trim();
  if (inherited) profiles.push(inherited);

  const realTemp = realLocation(tempRoot);
  for (const profile of profiles) {
    const relative = path.relative(realLocation(profile), realTemp);
    const outside = relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
    if (!outside) throw new Error(`Refusing to run tests: temporary directory ${tempRoot} is inside the Codex profile ${profile}.`);
  }
}

function realLocation(target: string): string {
  const full = path.resolve(target);
  try {
    return realpathSync.native(full);
  } catch (error) {
    const parent = path.dirname(full);
    if ((error as NodeJS.ErrnoException).code !== "ENOENT" || parent === full) {
      throw new Error(`Refusing to run tests: cannot verify where ${full} points.`, { cause: error });
    }
    return path.join(realLocation(parent), path.basename(full));
  }
}

function testPathSuffix(): string {
  return randomBytes(5).toString("base64url").slice(0, 6);
}
