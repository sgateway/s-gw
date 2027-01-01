import { beforeEach, describe, expect, it, vi } from "vitest";

const processRow = vi.hoisted(() => ({ value: "" }));
vi.mock("node:child_process", () => ({ execFileSync: () => `1 ${processRow.value}` }));
import { requestAgentIdentity } from "../src/agent-context.js";

beforeEach(() => { processRow.value = ""; });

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
    "/bin/bash -c 'echo Claude'",
    "/bin/zsh -c 'cd /tmp/codex'",
    "/usr/bin/node --flag /tmp/cursor.js",
    "/usr/bin/node /tmp/codex-folder/other.js cursor",
    "/tmp/codex-folder/unrelated --claude"
  ])("ignores names outside the executable or script: %s", (row) => {
    processRow.value = row;
    expect(requestAgentIdentity("fixture", { env: {} })).toEqual({ name: "Agent", source: "unknown" });
  });
  it("keeps a reason-derived name as a guess", () => {
    processRow.value = "/bin/bash -c 'Cursor fixture'";
    expect(requestAgentIdentity("Cursor fixture", { env: {} })).toEqual({ name: "Cursor", source: "reason" });
  });
});
