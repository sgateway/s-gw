import type { CredentialUsageRecord, CredentialUsageReport, HandleSummary } from "./types";

export const DEFAULT_STALE_DAYS = 30;
export const STALE_DAY_CHOICES = [7, 14, 30, 60, 90, 180, 365];

const DAY_MS = 24 * 60 * 60 * 1000;

export type UsageStatus = "never-used" | "no-use-recorded" | "stale" | "active" | "no-history";

export interface UsageRow {
  credential: HandleSummary;
  usage: CredentialUsageRecord | null;
  status: UsageStatus;
  label: string;
  daysSinceUse: number | null;
}

export function classifyUsage(
  credential: HandleSummary,
  usage: CredentialUsageRecord | null,
  staleDays: number,
  now: number
): Pick<UsageRow, "status" | "label" | "daysSinceUse"> {
  if (!usage || !usage.recordedSince) {
    if (usage && usage.useCount > 0) return activeOrStale(usage, staleDays, now);
    return { status: "no-history", label: "No usage history recorded", daysSinceUse: null };
  }

  if (usage.useCount === 0) {
    return { status: "no-use-recorded", label: "No retained use record", daysSinceUse: null };
  }

  return activeOrStale(usage, staleDays, now);
}

function activeOrStale(usage: CredentialUsageRecord, staleDays: number, now: number) {
  const last = usage.lastUsedAt ? Date.parse(usage.lastUsedAt) : Number.NaN;
  if (!Number.isFinite(last)) {
    return { status: "active" as const, label: "Recorded use, date unavailable", daysSinceUse: null };
  }
  if (last > now) return { status: "active" as const, label: "Recorded use has a future date", daysSinceUse: null };
  const days = Math.floor((now - last) / DAY_MS);
  if (days >= staleDays) {
    return { status: "stale" as const, label: `Last recorded use ${days} day${days === 1 ? "" : "s"} ago`, daysSinceUse: days };
  }
  return { status: "active" as const, label: days === 0 ? "Recorded use today" : `Recorded use ${days} day${days === 1 ? "" : "s"} ago`, daysSinceUse: days };
}

export function buildUsageRows(
  handles: HandleSummary[],
  report: CredentialUsageReport | undefined,
  staleDays: number,
  now = Date.now()
): UsageRow[] {
  const byHandle = new Map<string, CredentialUsageRecord>();
  for (const record of report?.credentials || []) byHandle.set(record.handle, record);

  const rows: UsageRow[] = [];
  for (const credential of handles) {
    const usage = byHandle.get(credential.handle) || null;
    rows.push({ credential, usage, ...classifyUsage(credential, usage, staleDays, now) });
  }
  return rows.sort(compareForReview);
}

export function isStaleOrUnused(row: UsageRow): boolean {
  return row.status === "never-used" || row.status === "no-use-recorded" || row.status === "stale";
}

const STATUS_ORDER: Record<UsageStatus, number> = {
  "never-used": 0,
  "no-use-recorded": 1,
  stale: 2,
  "no-history": 3,
  active: 4
};

// Unused first, oldest first inside each group, so the review starts with the likeliest clutter.
export function compareForReview(left: UsageRow, right: UsageRow): number {
  const byStatus = STATUS_ORDER[left.status] - STATUS_ORDER[right.status];
  if (byStatus !== 0) return byStatus;
  const byAge = ageKey(left) - ageKey(right);
  if (byAge !== 0) return byAge;
  return left.credential.name.localeCompare(right.credential.name, undefined, { numeric: true, sensitivity: "base" });
}

function ageKey(row: UsageRow): number {
  const value = row.usage?.lastUsedAt || row.credential.createdAt;
  const parsed = Date.parse(value || "");
  return Number.isFinite(parsed) ? parsed : 0;
}

export function normalizeStaleDays(value: unknown): number {
  const parsed = typeof value === "number" ? value : Number.parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(parsed) || parsed < 1) return DEFAULT_STALE_DAYS;
  return Math.min(Math.floor(parsed), 3650);
}

export function summarizeTally(items: Array<{ name: string; count: number }> | undefined, limit = 2): string {
  if (!items || items.length === 0) return "-";
  const shown = items.slice(0, limit).map((item) => `${item.name} (${item.count})`);
  const extra = items.length - limit;
  return extra > 0 ? `${shown.join(", ")} +${extra} more` : shown.join(", ");
}

export function dayLabel(value: string | null | undefined): string {
  if (!value) return "unknown date";
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime())) return "unknown date";
  return parsed.toISOString().slice(0, 10);
}

export function possibleMatches(handles: HandleSummary[]): Map<string, HandleSummary[]> {
  const groups = new Map<string, HandleSummary[]>();
  for (const handle of handles) {
    if (handle.demo || !handle.name.trim()) continue;
    const key = JSON.stringify([handle.name.trim().toLowerCase(), handle.type, handle.provider || "", handle.backend || ""]);
    const group = groups.get(key) || [];
    group.push(handle);
    groups.set(key, group);
  }
  const matches = new Map<string, HandleSummary[]>();
  for (const group of groups.values()) {
    if (group.length < 2) continue;
    for (const handle of group) matches.set(handle.handle, group.filter((other) => other.handle !== handle.handle));
  }
  return matches;
}

export function expirationStatus(value: string | undefined, today = new Date()): "expired" | "current" | "missing" | "invalid" {
  if (!value) return "missing";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return "invalid";
  const parsed = new Date(`${value}T00:00:00.000Z`);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== value) return "invalid";
  const localDay = [today.getFullYear(), String(today.getMonth() + 1).padStart(2, "0"), String(today.getDate()).padStart(2, "0")].join("-");
  return value < localDay ? "expired" : "current";
}
