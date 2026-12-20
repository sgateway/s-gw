import type { AgentSummary, RequestRecord } from "./types";

export type ActivityRange = "24h" | "7d" | "14d" | "30d";

export const activityRanges: ActivityRange[] = ["24h", "7d", "14d", "30d"];
export const DEFAULT_ACTIVITY_RANGE: ActivityRange = "14d";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

export interface RangeSpec {
  range: ActivityRange;
  unit: "hour" | "day";
  buckets: number;
  spanLabel: string;
  priorLabel: string;
}

const rangeSpecs: Record<ActivityRange, RangeSpec> = {
  "24h": { range: "24h", unit: "hour", buckets: 24, spanLabel: "24 hours", priorLabel: "vs prior 24h" },
  "7d": { range: "7d", unit: "day", buckets: 7, spanLabel: "7 days", priorLabel: "vs prior week" },
  "14d": { range: "14d", unit: "day", buckets: 14, spanLabel: "14 days", priorLabel: "vs prior 14 days" },
  "30d": { range: "30d", unit: "day", buckets: 30, spanLabel: "30 days", priorLabel: "vs prior 30 days" }
};

export function rangeSpec(range: ActivityRange): RangeSpec {
  return rangeSpecs[range] || rangeSpecs[DEFAULT_ACTIVITY_RANGE];
}

export function isActivityRange(value: unknown): value is ActivityRange {
  return typeof value === "string" && (activityRanges as string[]).includes(value);
}

// Bucket edges for the prior period plus the shown period (2n buckets, 2n+1 edges).
// Days come from the local calendar (new Date(y, m, d - k)) so a DST day is 23 or 25
// hours instead of shifting every label by an hour. Hours step in absolute time from
// the start of the current local hour, which also keeps half-hour zones lined up.
export function bucketEdges(range: ActivityRange, now: Date): number[] {
  const spec = rangeSpec(range);
  const total = spec.buckets * 2;
  const edges: number[] = [];

  if (spec.unit === "hour") {
    const hourStart = new Date(now.getTime());
    hourStart.setMinutes(0, 0, 0);
    const end = hourStart.getTime() + HOUR_MS;
    for (let i = total; i >= 0; i--) {
      edges.push(end - i * HOUR_MS);
    }
    return edges;
  }

  const y = now.getFullYear();
  const m = now.getMonth();
  const d = now.getDate();
  for (let i = total - 1; i >= -1; i--) {
    edges.push(new Date(y, m, d - i).getTime());
  }
  return edges;
}

// Returns the bucket index in [0, edges.length - 2], or -1 when outside every bucket.
export function bucketIndex(edges: number[], time: number): number {
  if (!Number.isFinite(time) || edges.length < 2) return -1;
  if (time < edges[0] || time >= edges[edges.length - 1]) return -1;
  let lo = 0;
  let hi = edges.length - 2;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (edges[mid] <= time) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

export type ActivityTrend =
  | { kind: "new" }
  | { kind: "flat" }
  | { kind: "change"; percent: number };

export function trendFor(current: number, prior: number): ActivityTrend {
  if (prior <= 0) {
    return current > 0 ? { kind: "new" } : { kind: "flat" };
  }
  const percent = Math.round(((current - prior) / prior) * 100);
  if (percent === 0) return { kind: "flat" };
  return { kind: "change", percent };
}

export function trendLabel(trend: ActivityTrend): string {
  if (trend.kind === "new") return "new";
  if (trend.kind === "flat") return "0%";
  return `${trend.percent > 0 ? "+" : ""}${trend.percent}%`;
}

export interface AgentActivityRow {
  key: string;
  name: string;
  profileId?: string;
  total: number;
  prior: number;
  counts: number[];
  peak: number;
  lastAt: string;
  active: boolean;
  trend: ActivityTrend;
}

export interface IdleAgent {
  key: string;
  name: string;
}

export interface AgentActivityReport {
  range: ActivityRange;
  spec: RangeSpec;
  // start of each shown bucket, local time
  bucketStarts: number[];
  rows: AgentActivityRow[];
  idle: IdleAgent[];
  totalRequests: number;
  // rows whose chip says Active (a request in the last 24 hours)
  activeNow: number;
}

interface ProfileRef {
  id: string;
  name: string;
}

function squash(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

// Requests carry short runtime names ("Claude", "Gemini", "GitHub Copilot") while
// the Agents page lists profiles ("Claude Code", "Gemini CLI"). Match on profile id,
// aliases and display name so one agent never shows up twice.
export function buildAgentMatcher(agents: Pick<AgentSummary, "id" | "name" | "aliases">[]): (name: string) => ProfileRef | undefined {
  const lookup = new Map<string, ProfileRef>();
  const add = (raw: string | undefined, ref: ProfileRef) => {
    const key = squash(raw || "");
    if (key && !lookup.has(key)) lookup.set(key, ref);
  };
  for (const agent of agents) {
    add(agent.id, { id: agent.id, name: agent.name });
  }
  for (const agent of agents) {
    const ref = { id: agent.id, name: agent.name };
    for (const alias of agent.aliases || []) add(alias, ref);
    add(agent.name, ref);
  }
  return (name: string) => lookup.get(squash(name));
}

interface Tally {
  key: string;
  name: string;
  profileId?: string;
  counts: number[];
  prior: number;
  lastMs: number;
}

export function buildAgentActivity(
  requests: Pick<RequestRecord, "agentName" | "createdAt">[],
  agents: Pick<AgentSummary, "id" | "name" | "aliases" | "integration">[],
  range: ActivityRange,
  now: Date = new Date()
): AgentActivityReport {
  const spec = rangeSpec(range);
  const edges = bucketEdges(range, now);
  const n = spec.buckets;
  const rangeStart = edges[n];
  const matchProfile = buildAgentMatcher(agents);
  const tallies = new Map<string, Tally>();

  for (const request of requests) {
    const raw = (request.agentName || "").trim() || "Agent";
    const profile = matchProfile(raw);
    const key = profile ? `profile:${profile.id}` : `name:${squash(raw) || "agent"}`;
    let tally = tallies.get(key);
    if (!tally) {
      tally = { key, name: profile ? profile.name : raw, profileId: profile?.id, counts: new Array(n).fill(0), prior: 0, lastMs: -Infinity };
      tallies.set(key, tally);
    }

    const time = Date.parse(request.createdAt);
    if (!Number.isFinite(time)) continue;
    if (time > tally.lastMs) tally.lastMs = time;

    const index = bucketIndex(edges, time);
    if (index < 0) continue;
    if (index < n) tally.prior += 1;
    else tally.counts[index - n] += 1;
  }

  const rows: AgentActivityRow[] = [];
  const quiet: Tally[] = [];
  let totalRequests = 0;
  for (const tally of tallies.values()) {
    let total = 0;
    let peak = 0;
    for (const count of tally.counts) {
      total += count;
      if (count > peak) peak = count;
    }
    if (total === 0) {
      quiet.push(tally);
      continue;
    }
    totalRequests += total;
    rows.push({
      key: tally.key,
      name: tally.name,
      profileId: tally.profileId,
      total,
      prior: tally.prior,
      counts: tally.counts,
      peak,
      lastAt: new Date(tally.lastMs).toISOString(),
      active: tally.lastMs >= now.getTime() - DAY_MS,
      trend: trendFor(total, tally.prior)
    });
  }

  rows.sort((a, b) => b.lastAt.localeCompare(a.lastAt) || b.total - a.total || a.name.localeCompare(b.name));

  let activeNow = 0;
  for (const row of rows) if (row.active) activeNow += 1;

  return {
    range,
    spec,
    bucketStarts: edges.slice(n, n * 2),
    rows,
    idle: idleAgents(quiet, agents, rows, rangeStart),
    totalRequests,
    activeNow
  };
}

// "Known to s-gw" means it was connected on the Agents page or made a request
// before this range. Listing every catalog profile would bury the useful names.
function idleAgents(
  quiet: Tally[],
  agents: Pick<AgentSummary, "id" | "name" | "integration">[],
  rows: AgentActivityRow[],
  rangeStart: number
): IdleAgent[] {
  const seen = new Set(rows.map((row) => row.key));
  const out: IdleAgent[] = [];

  const older = quiet.filter((tally) => Number.isFinite(tally.lastMs) && tally.lastMs < rangeStart);
  older.sort((a, b) => b.lastMs - a.lastMs || a.name.localeCompare(b.name));
  for (const tally of older) {
    seen.add(tally.key);
    out.push({ key: tally.key, name: tally.name });
  }

  for (const agent of agents) {
    const key = `profile:${agent.id}`;
    if (seen.has(key)) continue;
    const state = agent.integration?.state;
    if (state !== "installed" && state !== "partial") continue;
    seen.add(key);
    out.push({ key, name: agent.name });
  }
  return out;
}

// "5 agents with activity in 14 days · 3 active in the last 24 hours · 343 requests".
// The active part comes from the same flag as the chips. In the 24h range every
// row is active by definition, so that part would only repeat the first one.
export function activitySummary(report: Pick<AgentActivityReport, "rows" | "activeNow" | "totalRequests" | "spec">): string {
  const count = report.rows.length;
  if (count === 0) return `No agent requests in the last ${report.spec.spanLabel}`;
  const agents = `${count} ${count === 1 ? "agent" : "agents"}`;
  const requests = `${report.totalRequests.toLocaleString()} ${report.totalRequests === 1 ? "request" : "requests"}`;
  if (report.spec.range === "24h") {
    return `${agents} with activity in the last 24 hours · ${requests}`;
  }
  return `${agents} with activity in ${report.spec.spanLabel} · ${report.activeNow} active in the last 24 hours · ${requests}`;
}

// How many rows fit fully in a list of the given height, from each row's bottom edge
// measured relative to the list top. Always at least one so the card is never blank.
export function rowsThatFit(listHeight: number, rowBottoms: number[]): number {
  if (rowBottoms.length === 0) return 0;
  let fit = 0;
  for (const bottom of rowBottoms) {
    if (bottom > listHeight + 0.5) break;
    fit += 1;
  }
  return Math.max(1, fit);
}

export function peakLabel(row: Pick<AgentActivityRow, "peak">, spec: RangeSpec): string {
  return `peak ${row.peak.toLocaleString()}/${spec.unit === "hour" ? "hr" : "day"}`;
}

// Points for an SVG polyline in a width x height box, scaled to the row's own peak.
// padTop leaves room for the "peak" label so it does not sit on the line.
export function sparklinePoints(counts: number[], width: number, height: number, pad = 3, padTop = pad): Array<[number, number]> {
  if (counts.length === 0) return [];
  let peak = 0;
  for (const c of counts) if (c > peak) peak = c;
  const usable = height - pad - padTop;
  const step = counts.length > 1 ? width / (counts.length - 1) : 0;
  const pts: Array<[number, number]> = [];
  for (let i = 0; i < counts.length; i++) {
    const ratio = peak > 0 ? counts[i] / peak : 0;
    const x = counts.length > 1 ? i * step : width / 2;
    const y = padTop + usable * (1 - ratio);
    pts.push([Math.round(x * 10) / 10, Math.round(y * 10) / 10]);
  }
  return pts;
}

export function axisLabels(report: Pick<AgentActivityReport, "bucketStarts" | "spec">): [string, string, string] {
  const starts = report.bucketStarts;
  if (starts.length === 0) return ["", "", ""];
  const mid = starts[Math.floor((starts.length - 1) / 2)];
  if (report.spec.unit === "hour") {
    const hour = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour: "numeric" });
    return [hour(starts[0]), hour(mid), "Now"];
  }
  const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  return [day(starts[0]), day(mid), "Today"];
}
