import type { AgentIntegrationResource, AgentIntegrationStatus } from "./types";

type IntegrationState = AgentIntegrationStatus["state"];

export interface AgentStateCounts {
  installed: number;
  partial: number;
  // installed + partial: agents with at least part of the s-gw setup in place
  setUp: number;
}

export function agentStateCounts(agents: Array<{ integration: { state: IntegrationState } }>): AgentStateCounts {
  let installed = 0;
  let partial = 0;
  for (const agent of agents) {
    const state = agent.integration?.state;
    if (state === "installed") installed++;
    else if (state === "partial") partial++;
  }
  return { installed, partial, setUp: installed + partial };
}


function resourceReady(resource: AgentIntegrationResource | undefined): boolean {
  if (!resource) return false;
  return resource.state === "installed" || resource.state === "existing" || resource.state === "unsupported";
}

// Same readiness rule as the server (agent-install.ts), so the card text names
// exactly the piece that kept the agent at Partial.
export function agentMissingParts(integration: Pick<AgentIntegrationStatus, "mcp" | "skill">): string[] {
  const missing: string[] = [];
  if (!resourceReady(integration.mcp)) {
    missing.push(integration.mcp?.message || "s-gw MCP server is not registered.");
  }
  if (!resourceReady(integration.skill)) {
    missing.push(integration.skill?.message || "s-gw skill is not installed.");
  }
  return missing;
}

// What the Agents page card shows. One chip, one action, one group per state.
export type AgentCardStatus = "connected" | "update" | "attention" | "not-connected" | "manual" | "not-found";

export interface AgentCardView {
  status: AgentCardStatus;
  // null means no chip (agent not found on this Mac)
  chip: string | null;
  action: string;
  // 0 = connected group, 1 = on this Mac but not connected, 2 = not found
  group: 0 | 1 | 2;
  rank: number;
}

const cardViews: Record<IntegrationState, AgentCardView> = {
  installed: { status: "connected", chip: "Connected", action: "Manage", group: 0, rank: 0 },
  partial: { status: "update", chip: "Update available", action: "Update", group: 0, rank: 1 },
  conflict: { status: "attention", chip: "Needs attention", action: "Review", group: 0, rank: 2 },
  available: { status: "not-connected", chip: "Not connected", action: "Connect", group: 1, rank: 3 },
  manual: { status: "manual", chip: "Manual setup", action: "Set up", group: 1, rank: 4 },
  "not-detected": { status: "not-found", chip: null, action: "Set up", group: 2, rank: 5 }
};

export function agentCardView(state: IntegrationState | undefined): AgentCardView {
  if (!state || !cardViews[state]) return cardViews["not-detected"];
  return cardViews[state];
}

// Stable sort: connected first, then update, attention, not connected, manual, not found.
export function sortAgentsForCards<T extends { name: string; integration: { state: IntegrationState } }>(agents: T[]): T[] {
  return agents
    .map((agent, index) => ({ agent, index, rank: agentCardView(agent.integration?.state).rank }))
    .sort((a, b) => a.rank - b.rank || a.index - b.index)
    .map((item) => item.agent);
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

// Header line and sidebar badge tooltip. "connected" is installed + partial,
// the same number the sidebar badge shows.
export function agentSummaryText(agents: Array<{ integration: { state: IntegrationState } }>): string {
  const counts = agentStateCounts(agents);
  let attention = 0;
  for (const agent of agents) {
    if (agent.integration?.state === "conflict") attention++;
  }
  const parts: string[] = [];
  parts.push(counts.setUp === 0 ? "No agents connected yet" : `${counts.setUp} connected`);
  if (counts.partial > 0) parts.push(`${counts.partial} ${counts.partial === 1 ? "needs" : "need"} an update`);
  if (attention > 0) parts.push(`${plural(attention, "needs", "need")} attention`);
  return parts.join(", ");
}

// Only vendors we are sure of. Unknown ones get no "By" line.
const agentVendors: Record<string, string> = {
  claudecode: "Anthropic",
  codex: "OpenAI",
  geminicli: "Google",
  antigravity: "Google",
  copilot: "GitHub",
  vscode: "Microsoft",
  cursor: "Anysphere",
  windsurf: "Cognition",
  hermes: "Nous Research",
  openhands: "All Hands AI"
};

export function agentVendor(agentId: string): string | null {
  return agentVendors[agentId] ?? null;
}

// One sentence on what connecting the agent to s-gw gives. Connect writes the
// MCP registration and the s-gw skill, so only claim those.
export function agentBlurb(agent: { name: string; mcp: { supported: boolean }; skills: { supported: boolean } }): string {
  if (agent.mcp.supported && agent.skills.supported) {
    return `Use s-gw credential handles from ${agent.name} through MCP, with the s-gw skill so raw secrets stay out of the model's context.`;
  }
  if (agent.mcp.supported) {
    return `Use s-gw credential handles from ${agent.name} through MCP, so raw secrets stay out of the model's context.`;
  }
  return `Launch ${agent.name} in s-gw guard mode, which swaps credential-looking environment values for local handles.`;
}
