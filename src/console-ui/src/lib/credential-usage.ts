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
    // Only call it "never used" when the history reaches back to when the credential was added.
    if (usage.historyCoversLifetime) {
      return { status: "never-used", label: `Never used (added ${dayLabel(credential.createdAt)})`, daysSinceUse: null };
    }
    return { status: "no-use-recorded", label: `No use recorded since ${dayLabel(usage.recordedSince)}`, daysSinceUse: null };
  }

  return activeOrStale(usage, staleDays, now);
}

function activeOrStale(usage: CredentialUsageRecord, staleDays: number, now: number) {
  const last = usage.lastUsedAt ? Date.parse(usage.lastUsedAt) : Number.NaN;
  if (!Number.isFinite(last)) {
    return { status: "active" as const, label: "Used, date not recorded", daysSinceUse: null };
  }
  const days = Math.max(0, Math.floor((now - last) / DAY_MS));
  if (days >= staleDays) {
    return { status: "stale" as const, label: `Not used in ${days} day${days === 1 ? "" : "s"}`, daysSinceUse: days };
  }
  return { status: "active" as const, label: days === 0 ? "Used today" : `Used ${days} day${days === 1 ? "" : "s"} ago`, daysSinceUse: days };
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
