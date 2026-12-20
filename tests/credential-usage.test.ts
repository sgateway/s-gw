import { describe, expect, it } from "vitest";
import { buildCredentialUsage, commandLabel } from "../src/credential-usage.js";
import type { AuditEvent, HandleSummary, RequestRecord } from "../src/types.js";

const now = new Date("2026-12-19T12:00:00.000Z");

function handle(id: string, createdAt: string): HandleSummary {
  return {
    handle: `s-gw:api-token:${id}`,
    name: `Synthetic ${id}`,
    type: "api-token",
    createdAt,
    updatedAt: createdAt,
    fingerprint: `fp-${id}`,
    policy: { allowedCommands: [], maxOutputBytes: 1000 }
  };
}

function request(id: string, handleId: string, state: RequestRecord["state"], at: string, extra: Partial<RequestRecord> = {}): RequestRecord {
  return {
    id,
    handle: `s-gw:api-token:${handleId}`,
    reason: "synthetic",
    state,
    createdAt: at,
    updatedAt: at,
    executedAt: state === "executed" ? at : undefined,
    action: { kind: "env_command", command: "/usr/bin/git", args: ["push"], injectEnv: "TOKEN", timeoutMs: 1000 },
    ...extra
  };
}

function event(id: string, type: string, ts: string, extra: Partial<AuditEvent> = {}): AuditEvent {
  return { id, type, ts, message: "synthetic", ...extra };
}

describe("credential usage aggregation", () => {
  it("counts executed requests, agents and commands, and ignores denied ones as uses", () => {
    const used = handle("used", "2026-10-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [used],
      [
        request("r1", "used", "executed", "2026-11-01T00:00:00.000Z", { agentName: "Codex" }),
        request("r2", "used", "executed", "2026-12-10T00:00:00.000Z", { agentName: "Claude" }),
        request("r3", "used", "executed", "2026-12-11T00:00:00.000Z", {
          agentName: "Claude",
          action: { kind: "http_request", command: "http", args: [], injectEnv: "", timeoutMs: 1000,
            http: { url: "https://api.example.test/v1", method: "POST", headers: {}, auth: { kind: "bearer" } } }
        }),
        request("r4", "used", "denied", "2026-12-18T00:00:00.000Z", { agentName: "Cursor" })
      ],
      [event("a0", "secret.added", "2026-10-01T00:00:00.000Z", { handle: used.handle })],
      now
    );

    const row = report.credentials[0];
    expect(row.useCount).toBe(3);
    expect(row.lastUsedAt).toBe("2026-12-11T00:00:00.000Z");
    expect(row.firstUsedAt).toBe("2026-11-01T00:00:00.000Z");
    expect(row.requestCount).toBe(4);
    expect(row.lastRequestedAt).toBe("2026-12-18T00:00:00.000Z");
    expect(row.agents).toEqual([{ name: "Claude", count: 2 }, { name: "Codex", count: 1 }]);
    expect(row.commands).toEqual([{ name: "git", count: 2 }, { name: "POST api.example.test", count: 1 }]);
    expect(row.historyCoversLifetime).toBe(true);
    expect(report.recordedUses).toBe(3);
  });

  it("marks a credential added after history began as fully covered with zero uses", () => {
    const fresh = handle("fresh", "2026-11-15T00:00:00.000Z");
    const report = buildCredentialUsage(
      [fresh],
      [],
      [event("a1", "approval.settings.updated", "2026-09-01T00:00:00.000Z"), event("a2", "secret.added", "2026-11-15T00:00:00.000Z", { handle: fresh.handle })],
      now
    );

    expect(report.historyStartsAt).toBe("2026-09-01T00:00:00.000Z");
    expect(report.credentials[0]).toMatchObject({
      useCount: 0,
      lastUsedAt: null,
      historyCoversLifetime: true,
      recordedSince: "2026-11-15T00:00:00.000Z"
    });
  });

  it("does not claim never used when the credential predates the retained history", () => {
    // Pruned or restored history: the store kept the credential from 2025 but history only from Dec 1.
    const old = handle("old", "2025-03-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [old],
      [request("r9", "other", "executed", "2026-12-01T00:00:00.000Z")],
      [event("a9", "request.executed", "2026-12-01T00:00:00.000Z", { handle: "s-gw:api-token:other", requestId: "r9" })],
      now
    );

    expect(report.historyStartsAt).toBe("2026-12-01T00:00:00.000Z");
    expect(report.credentials[0]).toMatchObject({
      useCount: 0,
      historyCoversLifetime: false,
      recordedSince: "2026-12-01T00:00:00.000Z"
    });
  });

  it("trusts a kept secret.added row even when it is stamped just after the credential", () => {
    const first = handle("first", "2026-12-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [first],
      [],
      [event("a1", "secret.added", "2026-12-01T00:00:00.002Z", { handle: first.handle })],
      now
    );
    expect(report.credentials[0]).toMatchObject({ historyCoversLifetime: true, recordedSince: "2026-12-01T00:00:00.000Z" });
  });

  it("reports no history at all when requests and audit are empty", () => {
    const report = buildCredentialUsage([handle("lonely", "2026-01-01T00:00:00.000Z")], [], [], now);
    expect(report.historyStartsAt).toBeNull();
    expect(report.credentials[0]).toMatchObject({ useCount: 0, recordedSince: null, historyCoversLifetime: false });
  });

  it("counts audit executions whose request record is gone, once, without double counting kept requests", () => {
    const h = handle("audit", "2026-06-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [h],
      [request("kept", "audit", "executed", "2026-12-05T00:00:00.000Z", { agentName: "Codex" })],
      [
        event("e1", "request.executed", "2026-12-05T00:00:00.000Z", { handle: h.handle, requestId: "kept" }),
        event("e2", "request.executed", "2026-07-01T00:00:00.000Z", { handle: h.handle, requestId: "lost" }),
        event("e3", "request.executed", "2026-07-01T00:00:00.000Z", { handle: h.handle, requestId: "lost" }),
        event("e0", "secret.added", "2026-06-01T00:00:00.000Z", { handle: h.handle })
      ],
      now
    );

    const row = report.credentials[0];
    expect(row.useCount).toBe(2);
    expect(row.firstUsedAt).toBe("2026-07-01T00:00:00.000Z");
    expect(row.lastUsedAt).toBe("2026-12-05T00:00:00.000Z");
    expect(row.agents).toEqual([{ name: "Codex", count: 1 }]);
  });

  it("credits every handle bound into a multi-credential env command", () => {
    const primary = handle("primary", "2026-06-01T00:00:00.000Z");
    const extra = handle("extra", "2026-06-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [primary, extra],
      [request("multi", "primary", "executed", "2026-12-01T00:00:00.000Z", {
        action: {
          kind: "env_command", command: "/usr/local/bin/aws", args: ["s3", "ls"], injectEnv: "A", timeoutMs: 1000,
          env: [{ handle: extra.handle, injectEnv: "B" }]
        }
      })],
      [],
      now
    );

    expect(report.credentials.map((row) => [row.handle, row.useCount, row.commands[0]?.name])).toEqual([
      [primary.handle, 1, "aws"],
      [extra.handle, 1, "aws"]
    ]);
  });

  it("ignores uses of deleted handles and invalid timestamps", () => {
    const h = handle("live", "2026-06-01T00:00:00.000Z");
    const report = buildCredentialUsage(
      [h],
      [
        request("gone", "deleted", "executed", "2026-12-01T00:00:00.000Z"),
        request("bad", "live", "executed", "not a date")
      ],
      [],
      now
    );

    expect(report.credentials).toHaveLength(1);
    expect(report.credentials[0]).toMatchObject({ useCount: 1, lastUsedAt: null });
  });

  it("labels ssh sessions with their destination", () => {
    expect(commandLabel({ kind: "ssh_session", command: "ssh", args: [], injectEnv: "", timeoutMs: 1, ssh: { target: "deploy@host", port: 2222 } })).toBe("ssh deploy@host:2222");
    expect(commandLabel({ kind: "env_command", command: "C:\\Tools\\gh.exe", args: [], injectEnv: "", timeoutMs: 1 })).toBe("gh.exe");
  });
});
