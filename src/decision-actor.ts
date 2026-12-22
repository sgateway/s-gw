import { AsyncLocalStorage } from "node:async_hooks";
import { detectProcessTreeAgentName, detectRuntimeAgentName, parentProcessCommands } from "./agent-context.js";
import type { DecisionActor, DecisionChannel } from "./types.js";

const requestActors = new AsyncLocalStorage<DecisionActor>();
let processChannel: "cli" | "library" = "library";
let processActor: DecisionActor | undefined;

// The CLI calls this once; the console wraps each HTTP request instead. Details are
// read lazily so commands that decide nothing never walk the process tree.
export function useProcessDecisionChannel(channel: "cli" | "library"): void {
  processChannel = channel;
  processActor = undefined;
}

export function runWithDecisionActor<T>(actor: DecisionActor, fn: () => T): T {
  return requestActors.run(actor, fn);
}

// Who is deciding right now. Automatic approvals pass their own channel but keep the
// process details, so a grant used from an agent's MCP server still shows that agent.
export function currentDecisionActor(channel?: DecisionChannel): DecisionActor {
  processActor ??= processChannel === "cli" ? cliActor() : localProcessActor("library");
  const base = requestActors.getStore() || processActor;
  if (!channel || channel === base.channel) {
    return { ...base };
  }
  if (base.channel === "console-api") {
    return { channel, client: base.client, remoteAddress: base.remoteAddress };
  }
  return { ...base, channel, client: undefined };
}

export function consoleRequestActor(remoteAddress: string | undefined, userAgent: string | undefined, fetchSite: string | undefined): DecisionActor {
  const actor: DecisionActor = { channel: "console-api", client: fetchSite ? "browser" : "http-client" };
  if (remoteAddress) actor.remoteAddress = remoteAddress;
  const agentHeader = String(userAgent || "").trim();
  if (agentHeader) actor.userAgent = agentHeader.slice(0, 160);
  return actor;
}

export function nativeClientFromCommands(commands: string[]): string | undefined {
  // Only the nearest few ancestors count; a native app far up the tree did not run this CLI.
  for (const command of commands.slice(0, 3)) {
    if (/s-gw-menu-bar-helper(\s|$)/u.test(command)) return "menu-bar";
    if (/\.app\/Contents\/MacOS\/s-gw(\s|$)/u.test(command)) return "macos-app";
    if (/s-gw-desktop(\.exe)?(\s|$)/u.test(command)) return "desktop-app";
    if (/s-gw-helper\.ps1/u.test(command)) return "windows-tray";
  }
  return undefined;
}

function cliActor(): DecisionActor {
  const commands = parentProcessCommands();
  const client = nativeClientFromCommands(commands);
  const actor = localProcessActor(client ? "native-app" : "cli");
  if (client) actor.client = client;
  return actor;
}

function localProcessActor(channel: DecisionChannel): DecisionActor {
  const actor: DecisionActor = { channel, pid: process.pid };
  if (typeof process.getuid === "function") actor.uid = process.getuid();
  const agent = detectRuntimeAgentName() || detectProcessTreeAgentName();
  if (agent) actor.agent = agent;
  return actor;
}
