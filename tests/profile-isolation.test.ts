import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, expect, it } from "vitest";

let root: string;
let profile: string;

afterEach(() => {
  try {
    expect(readdirSync(profile).sort()).toEqual(["config.toml", "tmp"]);
    expect(readFileSync(path.join(profile, "config.toml"), "utf8")).toBe("# mine");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function runWithTemp(kind: "outside" | "inside" | "link") {
  root = mkdtempSync(path.join(os.tmpdir(), "sgw-profile-isolation-"));
  profile = path.join(root, "codex");
  const profileTemp = path.join(profile, "tmp");
  mkdirSync(profileTemp, { recursive: true });
  writeFileSync(path.join(profile, "config.toml"), "# mine");
  let temp = kind === "outside" ? root : profileTemp;
  if (kind === "link") {
    temp = path.join(root, "linked-temp");
    symlinkSync(profileTemp, temp, "junction");
  }
  const report = path.join(root, "report.json");
  const result = spawnSync(process.execPath, [
    path.join(process.cwd(), "node_modules", "vitest", "vitest.mjs"),
    "run", "tests/agent-install.test.ts", "--testNamePattern", "updates an owned packaged skill",
    "--reporter=json", `--outputFile=${report}`
  ], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: { ...process.env, CODEX_HOME: profile, TMPDIR: temp, TMP: temp, TEMP: temp, LOCALAPPDATA: temp },
    timeout: 45_000,
    windowsHide: true
  });
  expect(result.error).toBeUndefined();
  return { result, report };
}

it("keeps an inherited profile untouched", () => {
  const { result, report } = runWithTemp("outside");
  expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
  expect(JSON.parse(readFileSync(report, "utf8")).numPassedTests).toBe(1);
}, 60_000);

it.each(["inside", "link"] as const)("refuses temporary directories %s the profile", (kind) => {
  const { result, report } = runWithTemp(kind);
  expect(result.status).not.toBe(0);
  let output = `${result.stdout}\n${result.stderr}`;
  try { output += readFileSync(report, "utf8"); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  expect(output).toContain("is inside the Codex profile");
}, 60_000);
