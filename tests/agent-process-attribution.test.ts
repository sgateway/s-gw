import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let root: string;
const moduleUrl = new URL("../src/agent-context.ts", import.meta.url).href;
const inspect = `import(${JSON.stringify(moduleUrl)}).then(m => console.log(JSON.stringify(m.requestAgentIdentity(process.argv[1], {env:{}}))))`;
const spawnChild = `const c=require('node:child_process').spawnSync(${JSON.stringify(process.execPath)},['--import','tsx','--input-type=module','-e',${JSON.stringify(inspect)},'fixture'],{encoding:'utf8',cwd:${JSON.stringify(process.cwd())},env:{PATH:process.env.PATH,HOME:process.env.HOME}});process.stdout.write(c.stdout);if(c.status)process.exit(c.status)`;
let env: { PATH: string; HOME: string };

describe.skipIf(process.platform === "win32")("parent executable attribution", () => {
  beforeAll(() => {
    root = mkdtempSync(path.join(os.tmpdir(), "sgw-process-fixture-"));
    env = { PATH: process.env.PATH || "/usr/bin:/bin", HOME: root };
  });
  afterAll(() => { if (root) rmSync(root, { recursive: true, force: true }); });
  for (const name of ["codex", "claude", "cursor"]) {
    it(`recognizes a ${name} executable`, () => {
      const executable = path.join(root, name);
      symlinkSync(process.execPath, executable);
      const result = spawnSync(executable, ["-e", spawnChild], { cwd: process.cwd(), env, encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ name: name[0].toUpperCase() + name.slice(1), source: "process" });
    });
    it(`recognizes a ${name} Node script`, () => {
      const script = path.join(root, `${name}.cjs`);
      writeFileSync(script, spawnChild);
      const result = spawnSync(process.execPath, [script], { cwd: process.cwd(), env, encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ name: name[0].toUpperCase() + name.slice(1), source: "process" });
    });
  }
  for (const shell of ["/bin/bash", "/bin/zsh"]) {
    const shellName = path.basename(shell);
    const shellTest = shellName === "zsh" ? it.skipIf(!existsSync(shell)) : it;
    const shellLabel = shellName === "zsh" ? "zsh (requires /bin/zsh)" : shellName;
    shellTest(`treats a name in the reason as a guess through ${shellLabel}`, () => {
      const command = `${JSON.stringify(process.execPath)} --import tsx --input-type=module -e ${JSON.stringify(inspect)} "Cursor fixture"; true`;
      const result = spawnSync(shell, ["-c", command], { cwd: process.cwd(), env, encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ name: "Cursor", source: "reason" });
    });
    shellTest(`ignores a name in the working folder through ${shellLabel}`, () => {
      const folder = path.join(root, `codex-folder-${shellName}`);
      mkdirSync(folder);
      symlinkSync(path.join(process.cwd(), "node_modules"), path.join(folder, "node_modules"));
      const command = `${JSON.stringify(process.execPath)} --import tsx --input-type=module -e ${JSON.stringify(inspect)} fixture; true`;
      const result = spawnSync(shell, ["-c", command], { cwd: folder, env, encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ name: "Agent", source: "unknown" });
    });
    shellTest(`ignores a name in another shell argument through ${shellLabel}`, () => {
      const command = `${JSON.stringify(process.execPath)} --import tsx --input-type=module -e ${JSON.stringify(inspect)} fixture; true # Claude`;
      const result = spawnSync(shell, ["-c", command], { cwd: process.cwd(), env, encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({ name: "Agent", source: "unknown" });
    });
  }
});
