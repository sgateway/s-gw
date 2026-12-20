import { agentNameFromReason } from "./agent-context.js";
import type { AuditEvent, HandleSummary, RequestRecord } from "./types.js";

export interface UsageTally {
  name: string;
  count: number;
}

export interface CredentialUsageRecord {
  handle: string;
  useCount: number;
  lastUsedAt: string | null;
  firstUsedAt: string | null;
  requestCount: number;
  lastRequestedAt: string | null;
  agents: UsageTally[];
  commands: UsageTally[];
  // When the retained history starts covering this credential. Before that we know nothing.
  recordedSince: string | null;
  // True when the history reaches back to the credential's creation, so "never used" is a real claim.
  historyCoversLifetime: boolean;
}

export interface CredentialUsageReport {
  generatedAt: string;
  historyStartsAt: string | null;
  recordedUses: number;
  credentials: CredentialUsageRecord[];
}

type UseRecord = {
  handles: string[];
  at: string | null;
  agent?: string;
  command?: string;
};

type Tally = {
  useCount: number;
  lastUsedAt: string | null;
  firstUsedAt: string | null;
  requestCount: number;
  lastRequestedAt: string | null;
  agents: Map<string, number>;
  commands: Map<string, number>;
};

export function buildCredentialUsage(
  handles: HandleSummary[],
  requests: RequestRecord[],
  audit: AuditEvent[],
  now = new Date()
): CredentialUsageReport {
  const tallies = new Map<string, Tally>();
  for (const handle of handles) {
    tallies.set(handle.handle, emptyTally());
  }

  const uses = collectUses(requests, audit);
  for (const use of uses) {
    for (const handle of use.handles) {
      const tally = tallies.get(handle);
      if (!tally) continue;
      tally.useCount += 1;
      if (use.at) {
        if (!tally.lastUsedAt || use.at > tally.lastUsedAt) tally.lastUsedAt = use.at;
        if (!tally.firstUsedAt || use.at < tally.firstUsedAt) tally.firstUsedAt = use.at;
      }
      if (use.agent) bump(tally.agents, use.agent);
      if (use.command) bump(tally.commands, use.command);
    }
  }

  // Any request, even a denied one, tells us an agent still reaches for the credential.
  for (const request of requests) {
    for (const handle of requestHandles(request)) {
      const tally = tallies.get(handle);
      if (!tally) continue;
      tally.requestCount += 1;
      const at = validTimestamp(request.createdAt);
      if (at && (!tally.lastRequestedAt || at > tally.lastRequestedAt)) tally.lastRequestedAt = at;
    }
  }

  const historyStartsAt = earliestHistory(requests, audit);
  // A kept "secret.added" row proves the history reaches back to when the credential was added.
  const addedInHistory = new Set<string>();
  for (const event of audit) {
    if (event.type === "secret.added" && event.handle) addedInHistory.add(event.handle);
  }
  const credentials: CredentialUsageRecord[] = [];
  for (const handle of handles) {
    const tally = tallies.get(handle.handle) || emptyTally();
    const createdAt = validTimestamp(handle.createdAt);
    const coversLifetime = Boolean(historyStartsAt && (addedInHistory.has(handle.handle) || (createdAt && createdAt >= historyStartsAt)));
    credentials.push({
      handle: handle.handle,
      useCount: tally.useCount,
      lastUsedAt: tally.lastUsedAt,
      firstUsedAt: tally.firstUsedAt,
      requestCount: tally.requestCount,
      lastRequestedAt: tally.lastRequestedAt,
      agents: sortedTally(tally.agents),
      commands: sortedTally(tally.commands),
      recordedSince: historyStartsAt ? (coversLifetime ? createdAt || historyStartsAt : historyStartsAt) : null,
      historyCoversLifetime: coversLifetime
    });
  }

  return {
    generatedAt: now.toISOString(),
    historyStartsAt,
    recordedUses: uses.length,
    credentials
  };
}

function collectUses(requests: RequestRecord[], audit: AuditEvent[]): UseRecord[] {
  const uses: UseRecord[] = [];
  const seen = new Set<string>();
  const known = new Set<string>();

  for (const request of requests) {
    known.add(request.id);
    if (request.state !== "executed") continue;
    seen.add(request.id);
    uses.push({
      handles: requestHandles(request),
      at: validTimestamp(request.executedAt) || validTimestamp(request.updatedAt),
      agent: request.agentName?.trim() || agentNameFromReason(request.reason || ""),
      command: commandLabel(request.action)
    });
  }

  // Recovery can bring back audit rows without their request, so the audit log fills those gaps.
  for (const event of audit) {
    if (event.type !== "request.executed" || !event.handle) continue;
    const key = event.requestId || `audit:${event.id}`;
    if (seen.has(key)) continue;
    if (event.requestId && known.has(event.requestId)) continue;
    seen.add(key);
    uses.push({ handles: [event.handle], at: validTimestamp(event.ts) });
  }

  return uses;
}

function requestHandles(request: RequestRecord): string[] {
  const out = [request.handle];
  for (const binding of request.action?.env || []) {
    if (binding?.handle && !out.includes(binding.handle)) out.push(binding.handle);
  }
  return out;
}

export function commandLabel(action: RequestRecord["action"] | undefined): string {
  if (!action) return "unknown";
  if (action.kind === "ssh_session") {
    const target = action.ssh?.target;
    if (!target) return "ssh";
    return action.ssh?.port && action.ssh.port !== 22 ? `ssh ${target}:${action.ssh.port}` : `ssh ${target}`;
  }
  if (action.kind === "http_request" && action.http) {
    return `${action.http.method} ${hostOf(action.http.url)}`;
  }
  const normalized = String(action.command || "").replace(/\\/g, "/");
  const parts = normalized.split("/");
  return parts[parts.length - 1] || "local command";
}

function hostOf(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return "unknown host";
  }
}

function earliestHistory(requests: RequestRecord[], audit: AuditEvent[]): string | null {
  const stamps: Array<string | null> = [];
  for (const request of requests) stamps.push(validTimestamp(request.createdAt));
  for (const event of audit) stamps.push(validTimestamp(event.ts));
  let earliest: string | null = null;
  for (const at of stamps) {
    if (at && (earliest === null || at < earliest)) earliest = at;
  }
  return earliest;
}

function validTimestamp(value: string | undefined | null): string | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return null;
  return new Date(parsed).toISOString();
}

function emptyTally(): Tally {
  return {
    useCount: 0,
    lastUsedAt: null,
    firstUsedAt: null,
    requestCount: 0,
    lastRequestedAt: null,
    agents: new Map(),
    commands: new Map()
  };
}

function bump(map: Map<string, number>, key: string) {
  map.set(key, (map.get(key) || 0) + 1);
}

function sortedTally(map: Map<string, number>): UsageTally[] {
  const out: UsageTally[] = [];
  for (const [name, count] of map) out.push({ name, count });
  out.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  return out;
}
