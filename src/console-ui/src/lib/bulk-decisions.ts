import type { RequestRecord } from "@/lib/types";

// Bulk only offers the two decisions the row buttons already make. Timed, session and
// Always allow grants stay in the single-request review.
export type BulkDecision = "approve-once" | "deny";

export type BulkOutcomeKind = "approved" | "denied" | "settled" | "failed" | "unknown";

export interface BulkOutcome {
  id: string;
  label: string;
  decision: BulkDecision;
  kind: BulkOutcomeKind;
  detail: string;
}

export interface BulkDeps {
  approveOnce: (request: RequestRecord) => Promise<RequestRecord>;
  deny: (request: RequestRecord) => Promise<RequestRecord>;
  now?: () => number;
}

export function canBulkDecide(request: RequestRecord, pendingIds: Set<string>): boolean {
  return !request.demo && request.state === "pending" && pendingIds.has(request.id);
}

// Drop anything that stopped being decidable, so a refresh never leaves a settled row selected.
export function pruneSelection(selected: Set<string>, requests: RequestRecord[], pendingIds: Set<string>): Set<string> {
  const keep = new Set<string>();
  for (const request of requests) {
    if (selected.has(request.id) && canBulkDecide(request, pendingIds)) keep.add(request.id);
  }
  if (keep.size === selected.size) return selected;
  return keep;
}

export function toggleAllVisible(selected: Set<string>, visible: RequestRecord[], pendingIds: Set<string>): Set<string> {
  const eligible = visible.filter((request) => canBulkDecide(request, pendingIds)).map((request) => request.id);
  const next = new Set(selected);
  const allOn = eligible.length > 0 && eligible.every((id) => next.has(id));
  for (const id of eligible) {
    if (allOn) next.delete(id);
    else next.add(id);
  }
  return next;
}

function errorStatus(err: unknown): number | null {
  if (!err || typeof err !== "object") return null;
  const status = (err as { status?: unknown }).status;
  return typeof status === "number" ? status : null;
}

function errorText(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return String(err || "Unknown error");
}

export function classifyFailure(err: unknown): { kind: BulkOutcomeKind; detail: string } {
  const status = errorStatus(err);
  const message = errorText(err);
  if (status === null) {
    // fetch threw before any response came back, so the daemon may or may not have applied it
    return { kind: "unknown", detail: `The call did not finish (${message}). Check this request before deciding again.` };
  }
  if (status === 404) {
    return { kind: "unknown", detail: "The request no longer exists." };
  }
  const settled = /Only pending requests can be (?:approved|denied)\. Current state: (\w+)/.exec(message);
  if (status === 409 && settled) {
    return { kind: "settled", detail: `Already ${settled[1]}.` };
  }
  return { kind: "failed", detail: message };
}

// Approve is idempotent on the daemon, so an already-approved request comes back 200.
// Use who approved it, and when, to tell our approval from an earlier one.
export function classifyApproveResult(result: RequestRecord, startedAt: number): { kind: BulkOutcomeKind; detail: string } {
  if (result.state === "approved" || result.state === "executing" || result.state === "executed") {
    if (result.approvalSource === "policy") return { kind: "settled", detail: "Already approved by a policy." };
    const approvedAt = result.approvedAt ? Date.parse(result.approvedAt) : Number.NaN;
    if (Number.isFinite(approvedAt) && approvedAt < startedAt) {
      return { kind: "settled", detail: result.state === "approved" ? "Already approved." : `Already approved and ${result.state}.` };
    }
    return { kind: "approved", detail: "Approved once." };
  }
  return { kind: "unknown", detail: `Unexpected state after approve: ${result.state}.` };
}

export function classifyDenyResult(result: RequestRecord): { kind: BulkOutcomeKind; detail: string } {
  if (result.state === "denied") return { kind: "denied", detail: "Denied." };
  return { kind: "unknown", detail: `Unexpected state after deny: ${result.state}.` };
}

// One call per request through the same endpoints the row buttons use, in order, never retried.
export async function runBulkDecision(
  ids: string[],
  decision: BulkDecision,
  latest: () => { requests: RequestRecord[]; pendingIds: Set<string> },
  labelFor: (request: RequestRecord | undefined, id: string) => string,
  deps: BulkDeps,
  onProgress?: (outcomes: BulkOutcome[]) => void
): Promise<BulkOutcome[]> {
  const now = deps.now ?? Date.now;
  const outcomes: BulkOutcome[] = [];
  for (const id of ids) {
    const view = latest();
    const request = view.requests.find((item) => item.id === id);
    const label = labelFor(request, id);
    const push = (kind: BulkOutcomeKind, detail: string) => {
      outcomes.push({ id, label, decision, kind, detail });
      onProgress?.([...outcomes]);
    };

    if (!request) {
      push("unknown", "The request is no longer in the queue.");
      continue;
    }
    if (request.demo) {
      push("failed", "Demo requests cannot be decided.");
      continue;
    }
    if (!canBulkDecide(request, view.pendingIds)) {
      push("settled", `Already ${request.state}.`);
      continue;
    }

    const startedAt = now();
    try {
      if (decision === "approve-once") {
        const result = await deps.approveOnce(request);
        const verdict = classifyApproveResult(result, startedAt);
        push(verdict.kind, verdict.detail);
      } else {
        const result = await deps.deny(request);
        const verdict = classifyDenyResult(result);
        push(verdict.kind, verdict.detail);
      }
    } catch (err) {
      const verdict = classifyFailure(err);
      push(verdict.kind, verdict.detail);
    }
  }
  return outcomes;
}

export function summarizeOutcomes(outcomes: BulkOutcome[]): string {
  const counts: Record<BulkOutcomeKind, number> = { approved: 0, denied: 0, settled: 0, failed: 0, unknown: 0 };
  for (const outcome of outcomes) counts[outcome.kind] += 1;
  const parts: string[] = [];
  if (counts.approved) parts.push(`${counts.approved} approved`);
  if (counts.denied) parts.push(`${counts.denied} denied`);
  if (counts.settled) parts.push(`${counts.settled} already settled`);
  if (counts.failed) parts.push(`${counts.failed} failed`);
  if (counts.unknown) parts.push(`${counts.unknown} unknown`);
  return parts.join(", ") || "Nothing was submitted";
}
