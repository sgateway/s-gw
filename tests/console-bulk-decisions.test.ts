import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  canBulkDecide,
  classifyFailure,
  pruneSelection,
  runBulkDecision,
  summarizeOutcomes,
  toggleAllVisible
} from "../src/console-ui/src/lib/bulk-decisions.js";
import type { RequestRecord } from "../src/console-ui/src/lib/types.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function fakeRequest(id: string, extra: Partial<RequestRecord> = {}): RequestRecord {
  return {
    id,
    handle: "s-gw:api-token:synthetic",
    reason: `synthetic ${id}`,
    agentName: "Codex",
    action: { kind: "env_command", command: "/bin/echo", args: [id], injectEnv: "SYNTH_TOKEN", timeoutMs: 1000 },
    state: "pending",
    createdAt: "2026-12-19T10:00:00.000Z",
    updatedAt: "2026-12-19T10:00:00.000Z",
    ...extra
  };
}

class FakeApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

const label = (request: RequestRecord | undefined, id: string) => request ? `${request.agentName} ${request.id}` : id;

describe("bulk approval selection", () => {
  const a = fakeRequest("req_a");
  const b = fakeRequest("req_b");
  const demo = fakeRequest("req_demo", { demo: true });
  const done = fakeRequest("req_done", { state: "approved" });
  const pendingIds = new Set(["req_a", "req_b", "req_demo"]);

  it("only treats live pending requests as selectable", () => {
    expect(canBulkDecide(a, pendingIds)).toBe(true);
    expect(canBulkDecide(demo, pendingIds)).toBe(false);
    expect(canBulkDecide(done, pendingIds)).toBe(false);
    expect(canBulkDecide(fakeRequest("req_gone"), pendingIds)).toBe(false);
  });

  it("select all visible toggles only the eligible visible rows and leaves hidden picks alone", () => {
    const start = new Set<string>(["req_hidden"]);
    const on = toggleAllVisible(start, [a, b, demo, done], pendingIds);
    expect([...on].sort()).toEqual(["req_a", "req_b", "req_hidden"]);
    const off = toggleAllVisible(on, [a, b, demo, done], pendingIds);
    expect([...off]).toEqual(["req_hidden"]);
    // partial selection fills in rather than clearing
    expect([...toggleAllVisible(new Set(["req_a"]), [a, b], pendingIds)].sort()).toEqual(["req_a", "req_b"]);
  });

  it("drops rows that settled on refresh and keeps the same set when nothing changed", () => {
    const picked = new Set(["req_a", "req_b"]);
    expect(pruneSelection(picked, [a, b], pendingIds)).toBe(picked);
    const refreshed = pruneSelection(picked, [a, fakeRequest("req_b", { state: "denied" })], new Set(["req_a"]));
    expect([...refreshed]).toEqual(["req_a"]);
    expect([...pruneSelection(picked, [a], pendingIds)]).toEqual(["req_a"]);
  });
});

describe("bulk approval outcomes", () => {
  it("reports one approved, one already settled and one failed without retrying", async () => {
    const requests = [fakeRequest("req_ok"), fakeRequest("req_settled"), fakeRequest("req_fail")];
    const pendingIds = new Set(requests.map((request) => request.id));
    const approveOnce = vi.fn(async (request: RequestRecord) => {
      if (request.id === "req_ok") return { ...request, state: "approved" as const, approvalSource: "manual" as const, approvedAt: new Date(2_000).toISOString() };
      if (request.id === "req_settled") throw new FakeApiError("Only pending requests can be approved. Current state: denied", 409);
      throw new FakeApiError("Secret handle s-gw:api-token:synthetic is locked.", 500);
    });
    const deny = vi.fn();
    const outcomes = await runBulkDecision(
      requests.map((request) => request.id), "approve-once",
      () => ({ requests, pendingIds }), label,
      { approveOnce, deny, now: () => 1_000 }
    );
    expect(outcomes.map((outcome) => [outcome.id, outcome.kind])).toEqual([
      ["req_ok", "approved"],
      ["req_settled", "settled"],
      ["req_fail", "failed"]
    ]);
    expect(outcomes[1].detail).toBe("Already denied.");
    expect(outcomes[2].detail).toContain("is locked");
    expect(approveOnce).toHaveBeenCalledTimes(3);
    expect(deny).not.toHaveBeenCalled();
    expect(summarizeOutcomes(outcomes)).toBe("1 approved, 1 already settled, 1 failed");
  });

  it("reads an idempotent 200 for an earlier or policy approval as already settled", async () => {
    const requests = [fakeRequest("req_earlier"), fakeRequest("req_policy"), fakeRequest("req_ran")];
    const pendingIds = new Set(requests.map((request) => request.id));
    const approveOnce = vi.fn(async (request: RequestRecord) => {
      if (request.id === "req_earlier") return { ...request, state: "approved" as const, approvalSource: "manual" as const, approvedAt: new Date(500).toISOString() };
      if (request.id === "req_policy") return { ...request, state: "approved" as const, approvalSource: "policy" as const, approvedAt: new Date(5_000).toISOString() };
      return { ...request, state: "executed" as const, approvalSource: "manual" as const, approvedAt: new Date(10).toISOString() };
    });
    const outcomes = await runBulkDecision(
      requests.map((request) => request.id), "approve-once",
      () => ({ requests, pendingIds }), label,
      { approveOnce, deny: vi.fn(), now: () => 1_000 }
    );
    expect(outcomes.map((outcome) => outcome.kind)).toEqual(["settled", "settled", "settled"]);
    expect(outcomes[1].detail).toContain("policy");
    expect(outcomes[2].detail).toContain("executed");
  });

  it("marks vanished requests and calls that never answered as unknown, and sends nothing for settled or demo rows", async () => {
    const live = fakeRequest("req_net");
    const vanished = fakeRequest("req_404");
    const settled = fakeRequest("req_old", { state: "denied" });
    const demo = fakeRequest("req_demo", { demo: true });
    const requests = [live, vanished, settled, demo];
    const pendingIds = new Set(["req_net", "req_404", "req_demo"]);
    const deny = vi.fn(async (request: RequestRecord) => {
      if (request.id === "req_net") throw new TypeError("Failed to fetch");
      throw new FakeApiError("Unknown request: req_404", 404);
    });
    const approveOnce = vi.fn();
    const outcomes = await runBulkDecision(
      ["req_net", "req_404", "req_old", "req_demo", "req_missing"], "deny",
      () => ({ requests, pendingIds }), label,
      { approveOnce, deny }
    );
    expect(outcomes.map((outcome) => [outcome.id, outcome.kind])).toEqual([
      ["req_net", "unknown"],
      ["req_404", "unknown"],
      ["req_old", "settled"],
      ["req_demo", "failed"],
      ["req_missing", "unknown"]
    ]);
    expect(deny.mock.calls.map(([request]) => request.id)).toEqual(["req_net", "req_404"]);
    expect(approveOnce).not.toHaveBeenCalled();
  });

  it("reports a fresh deny as denied", async () => {
    const requests = [fakeRequest("req_x")];
    const outcomes = await runBulkDecision(
      ["req_x"], "deny",
      () => ({ requests, pendingIds: new Set(["req_x"]) }), label,
      { approveOnce: vi.fn(), deny: async (request) => ({ ...request, state: "denied" }) }
    );
    expect(outcomes[0].kind).toBe("denied");
  });

  it("keeps readable errors for other refusals", () => {
    expect(classifyFailure(new FakeApiError("Approval policy Block prod denies this request.", 409))).toEqual({
      kind: "failed", detail: "Approval policy Block prod denies this request."
    });
    expect(classifyFailure(new FakeApiError("Only pending requests can be denied. Current state: approved", 409)).kind).toBe("settled");
  });

  it("only ever sends a per-transaction approve or a deny from the bulk path", async () => {
    const source = await readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8");
    const start = source.indexOf("async function runBulk(");
    const end = source.indexOf("function toggleRow(", start);
    expect(start).toBeGreaterThan(0);
    const bulk = source.slice(start, end);
    expect(bulk).toContain('approveRequest(request, { mode: "per-transaction", agentScope: "same-agent" })');
    expect(bulk).toContain("denyRequest(request)");
    expect(bulk).not.toMatch(/timed-session|login-session|"always"|any-agent|approveRequestWithScopedPolicy|durationMs/);
    const lib = await readFile(path.join(repoRoot, "src/console-ui/src/lib/bulk-decisions.ts"), "utf8");
    expect(lib).not.toMatch(/timed-session|login-session|"always"|any-agent|retry\(/);
  });
});
