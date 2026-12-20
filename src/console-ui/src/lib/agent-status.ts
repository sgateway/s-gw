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

export function agentSetupTitle(counts: AgentStateCounts): string {
  return `${counts.installed} installed, ${counts.partial} partial`;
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
