import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  agentBlurb,
  agentCardView,
  agentMissingParts,
  agentStateCounts,
  agentSummaryText,
  agentVendor,
  sortAgentsForCards
} from "../src/console-ui/src/lib/agent-status.js";
import type { AgentIntegrationStatus } from "../src/console-ui/src/lib/types.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");

type State = AgentIntegrationStatus["state"];
const agentsIn = (...states: State[]) => states.map((state) => ({ integration: { state } }));

// Barry's machine on Dec 19: five Partial cards, one Manual, the rest Not detected
const barrysMac = agentsIn(
  "partial", "partial", "partial", "partial", "partial", "manual",
  "not-detected", "not-detected", "not-detected", "not-detected",
  "not-detected", "not-detected", "not-detected", "not-detected"
);

describe("agent status counts", () => {
  it("counts Installed and Partial separately, like the cards", () => {
    const counts = agentStateCounts(barrysMac);
    expect(counts).toEqual({ installed: 0, partial: 5, setUp: 5 });
    expect(agentSummaryText(barrysMac)).toBe("5 connected, 5 need an update");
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
  it("drives the summary line and sidebar badge from the card states", async () => {
    const app = await readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8");

    // the old chip counted any MCP entry as "connected" while cards said Partial
    expect(app).not.toMatch(/\{connected\} connected/);
    expect(app).not.toContain('agent.integration.mcp.state === "installed" || agent.integration.mcp.state === "existing"');
    expect(app).toContain('if (id === "agents") return agentStateCounts(state.agents).setUp;');
    expect(app).toContain("return agentSummaryText(state.agents);");
    expect(app).toContain("<p className=\"text-sm font-medium\" data-agent-summary>{agentSummaryText(state.agents)}</p>");
    // the jargon chips are gone from the header
    expect(app).not.toContain("hook-aware");
    expect(app).not.toContain("profiles</Badge>");
  });

  it("computes the server activeAgents metric from integration state", async () => {
    const server = await readFile(path.join(repoRoot, "src/console-server.ts"), "utf8");
    expect(server).toContain('item.state === "installed" || item.state === "partial"');
    expect(server).not.toContain('item.mcp.state === "installed" || item.mcp.state === "existing"');
  });
});

describe("agent card chip and action", () => {
  it("maps each integration state to one plain chip and one action", () => {
    const table = (["installed", "partial", "available", "manual", "not-detected", "conflict"] as State[])
      .map((state) => {
        const view = agentCardView(state);
        return [state, view.status, view.chip, view.action, view.group];
      });
    expect(table).toEqual([
      ["installed", "connected", "Connected", "Manage", 0],
      ["partial", "update", "Update available", "Update", 0],
      ["available", "not-connected", "Not connected", "Connect", 1],
      ["manual", "manual", "Manual setup", "Set up", 1],
      // not found on this Mac: no chip, but still openable
      ["not-detected", "not-found", null, "Set up", 2],
      ["conflict", "attention", "Needs attention", "Review", 0]
    ]);
  });

  it("treats a missing or unknown state as not found", () => {
    expect(agentCardView(undefined).status).toBe("not-found");
    expect(agentCardView("weird" as State).status).toBe("not-found");
  });

  it("orders connected and update first, then not connected, then not found", () => {
    const agents = (["not-detected", "manual", "available", "partial", "installed", "not-detected", "partial"] as State[])
      .map((state, index) => ({ name: `a${index}`, integration: { state } }));
    expect(sortAgentsForCards(agents).map((agent) => `${agent.name}:${agent.integration.state}`)).toEqual([
      "a4:installed", "a3:partial", "a6:partial", "a2:available", "a1:manual", "a0:not-detected", "a5:not-detected"
    ]);
  });

  it("keeps the summary, the card chips and the sidebar badge on one count", () => {
    const mixes: State[][] = [
      [],
      ["not-detected", "manual"],
      ["installed"],
      ["installed", "installed", "partial", "available", "manual", "not-detected"],
      ["partial", "partial", "partial", "conflict", "not-detected"]
    ];
    for (const states of mixes) {
      const agents = agentsIn(...states);
      const chips = states.map((state) => agentCardView(state).chip);
      const connectedCards = chips.filter((chip) => chip === "Connected" || chip === "Update available").length;
      const updateCards = chips.filter((chip) => chip === "Update available").length;
      // the sidebar badge is agentStateCounts().setUp (see the source contract below)
      expect(agentStateCounts(agents).setUp).toBe(connectedCards);
      const summary = agentSummaryText(agents);
      if (connectedCards === 0) expect(summary).toMatch(/^No agents connected yet/);
      else expect(summary).toMatch(new RegExp(`^${connectedCards} connected`));
      if (updateCards > 0) expect(summary).toContain(`${updateCards} ${updateCards === 1 ? "needs" : "need"} an update`);
      else expect(summary).not.toContain("update");
    }
    expect(agentSummaryText(agentsIn("installed", "partial", "conflict"))).toBe("2 connected, 1 needs an update, 1 needs attention");
  });

  it("names the vendor only where it is known", () => {
    expect(agentVendor("claudecode")).toBe("Anthropic");
    expect(agentVendor("codex")).toBe("OpenAI");
    expect(agentVendor("cursor")).toBe("Anysphere");
    expect(agentVendor("copilot")).toBe("GitHub");
    expect(agentVendor("openclaw")).toBeNull();
    expect(agentVendor("not-a-real-agent")).toBeNull();
  });

  it("describes what connecting gives without paths or format jargon", () => {
    const both = agentBlurb({ name: "Claude Code", mcp: { supported: true }, skills: { supported: true } });
    expect(both).toContain("Claude Code");
    expect(both).toContain("MCP");
    expect(both).toContain("s-gw skill");
    expect(agentBlurb({ name: "X", mcp: { supported: true }, skills: { supported: false } })).not.toContain("skill");
    expect(agentBlurb({ name: "OmniGent", mcp: { supported: false }, skills: { supported: false } })).toContain("guard mode");
    expect(both).not.toMatch(/[/~]\.|JSON|TOML|YAML/);
  });
});

describe("Agents card and sheet source contract", () => {
  async function appSource() {
    return readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8");
  }
  function slice(source: string, start: string, end: string) {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from);
    expect(from).toBeGreaterThan(-1);
    expect(to).toBeGreaterThan(from);
    return source.slice(from, to);
  }

  it("keeps paths, format tags and the Missing line off the card", async () => {
    const card = slice(await appSource(), "function AgentCard(", "function AgentStatusChip(");
    expect(card).not.toContain("configPaths");
    expect(card).not.toContain("integration.mcp.path");
    expect(card).not.toContain("format.toUpperCase()");
    expect(card).not.toContain("Missing:");
    expect(card).not.toContain("Connection details");
    expect(card).toContain("onOpen(agent)");
    expect(card).toContain("{view.action}");
  });

  it("still offers every existing action and detail in the connection sheet", async () => {
    const sheet = slice(await appSource(), "function AgentConfigurationSheet(", "function AgentCapability(");
    for (const needle of [
      "data-agent-install={agent.id}",
      "updateConnection(\"install\")",
      "data-agent-uninstall={agent.id}",
      "updateConnection(\"uninstall\")",
      "data-copy-agent-snippet",
      "agent.mcp.snippet",
      "agent.mcp.configPaths",
      "agent.mcp.format.toUpperCase()",
      "agent.mcp.notes",
      "agent.snippetCommand",
      "agent.guardCommand",
      "agent.hooks.events",
      "agent.hooks.configPaths",
      "agent.skills.supported",
      "CodeGuard integration",
      "agent.codeGuard.installPaths",
      "agent.codeGuard.commands",
      "agent.limitations",
      "agent.integration.reason",
      "agent.integration.mcp.path",
      "agent.integration.skill.path",
      "data-agent-missing={agent.id}",
      "agentMissingParts(agent.integration)"
    ]) {
      expect(sheet, needle).toContain(needle);
    }
  });
});
