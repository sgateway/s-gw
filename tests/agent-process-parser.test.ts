import { beforeEach, describe, expect, it, vi } from "vitest";

const processRow = vi.hoisted(() => ({ value: "", executable: "", parent: "" }));
vi.mock("node:child_process", () => ({ execFileSync: (_file: string, args: string[]) => {
  const second = Boolean(processRow.parent && args[1] === "2");
  const row = second ? processRow.parent : processRow.value;
  if (args.includes("comm=")) return second ? row.split(" ")[0] : (processRow.executable || row.split(" ")[0]);
  return `${processRow.parent && !second ? 2 : 1} ${row}`;
} }));
import { requestAgentIdentity } from "../src/agent-context.js";

beforeEach(() => { processRow.value = ""; processRow.executable = ""; processRow.parent = ""; });

describe("parent process attribution", () => {
  for (const agent of ["codex", "claude", "cursor"]) {
    const name = agent[0].toUpperCase() + agent.slice(1);
    it(`recognizes the ${agent} executable`, () => {
      processRow.value = `/usr/local/bin/${agent} --unrelated`;
      expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name, source: "process" });
    });
    for (const runtime of ["node", "bun", "python3"]) {
      it(`recognizes the ${agent} script under ${runtime}`, () => {
        processRow.value = `/usr/bin/${runtime} /opt/bin/${agent}.js --unrelated`;
        expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name, source: "process" });
      });
    }
  }
  it.each([
    ["/usr/bin/node /opt/node_modules/@github/copilot/index.js", "GitHub Copilot"],
    ["/usr/bin/node /opt/node_modules/openclaw/dist/index.js gateway", "OpenClaw"],
    ["/usr/bin/node --no-warnings=fixture /opt/gemini", "Gemini"],
    ["/usr/bin/python -m hermes_cli.main", "Hermes"],
    ["/usr/bin/node /opt/node_modules/@anthropic-ai/claude-code/cli.js", "Claude"],
    ["/usr/bin/agy", "Antigravity"],
    ["/usr/bin/python /opt/hermes", "Hermes"]
  ])("recognizes %s", (row, name) => {
    processRow.value = row;
    expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name, source: "process" });
  });
  it.each([
    "/bin/bash -c 'echo Claude'",
    "/bin/zsh -c 'cd /tmp/codex'",
    "/usr/bin/node --flag /tmp/cursor.js",
    "/usr/bin/node /tmp/codex-folder/other.js cursor",
    "/tmp/codex-folder/unrelated --claude"
  ])("ignores names outside the executable or script: %s", (row) => {
    processRow.value = row;
    expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name: "Agent", source: "unknown" });
  });
  it.skipIf(process.platform !== "darwin")("recognizes a native path with spaces from comm", () => {
    processRow.value = "/Applications/Claude App/Claude --fixture";
    processRow.executable = "/Applications/Claude App/Claude";
    expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name: "Claude", source: "process" });
  });
  it("continues past an MCP server to the next parent", () => {
    processRow.value = "/usr/bin/node /opt/claude-mcp-server.js";
    processRow.parent = "/usr/bin/claude";
    expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name: "Claude", source: "process" });
  });
  it("keeps a reason-derived name as a guess", () => {
    processRow.value = "/bin/bash -c 'Cursor fixture'";
    expect(requestAgentIdentity("Cursor fixture", { env: {} })).toEqual({ name: "Cursor", source: "reason" });
  });
});
