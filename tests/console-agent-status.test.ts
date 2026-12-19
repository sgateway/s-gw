import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { agentMissingParts, agentSetupTitle, agentStateCounts } from "../src/console-ui/src/lib/agent-status.js";
import type { AgentIntegrationStatus } from "../src/console-ui/src/lib/types.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");

type State = AgentIntegrationStatus["state"];
const agentsIn = (...states: State[]) => states.map((state) => ({ integration: { state } }));

describe("agent status counts", () => {
  it("counts Installed and Partial separately, like the cards", () => {
    // Barry's machine: five Partial cards, one Manual, the rest Not detected
    const counts = agentStateCounts(agentsIn(
      "partial", "partial", "partial", "partial", "partial", "manual",
      "not-detected", "not-detected", "not-detected", "not-detected",
      "not-detected", "not-detected", "not-detected", "not-detected"
    ));
    expect(counts).toEqual({ installed: 0, partial: 5, setUp: 5 });
    expect(agentSetupTitle(counts)).toBe("0 installed, 5 partial");
  });

  it("does not count conflict, available, manual or undetected agents", () => {
    expect(agentStateCounts(agentsIn("conflict", "available", "manual", "not-detected"))).toEqual({ installed: 0, partial: 0, setUp: 0 });
    expect(agentStateCounts(agentsIn("installed", "partial", "conflict"))).toEqual({ installed: 1, partial: 1, setUp: 2 });
  });

  it("names what keeps an agent at Partial", () => {
    expect(agentMissingParts({
      mcp: { state: "existing", owned: false },
      skill: { state: "missing", owned: true, message: "A newer packaged s-gw skill is ready to install." }
    })).toEqual(["A newer packaged s-gw skill is ready to install."]);
    expect(agentMissingParts({
      mcp: { state: "missing", owned: false },
      skill: { state: "installed", owned: true }
    })).toEqual(["s-gw MCP server is not registered."]);
    expect(agentMissingParts({
      mcp: { state: "installed", owned: true },
      skill: { state: "missing", owned: false }
    })).toEqual(["s-gw skill is not installed."]);
    expect(agentMissingParts({
      mcp: { state: "installed", owned: true },
      skill: { state: "unsupported", owned: false }
    })).toEqual([]);
  });
});

describe("Agents page source contract", () => {
  it("drives the summary chips and sidebar badge from the card states", async () => {
    const app = await readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8");

    // the old chip counted any MCP entry as "connected" while cards said Partial
    expect(app).not.toMatch(/\{connected\} connected/);
    expect(app).not.toContain('agent.integration.mcp.state === "installed" || agent.integration.mcp.state === "existing"');
    expect(app).toContain("{counts.installed} installed");
    expect(app).toContain("{counts.partial} partial");
    expect(app).toContain('if (id === "agents") return agentStateCounts(state.agents).setUp;');
    expect(app).toContain("data-agent-missing={agent.id}");
    expect(app).toContain("agentMissingParts(agent.integration)");
  });

  it("computes the server activeAgents metric from integration state", async () => {
    const server = await readFile(path.join(repoRoot, "src/console-server.ts"), "utf8");
    expect(server).toContain('item.state === "installed" || item.state === "partial"');
    expect(server).not.toContain('item.mcp.state === "installed" || item.mcp.state === "existing"');
  });
});
