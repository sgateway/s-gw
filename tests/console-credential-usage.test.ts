import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_STALE_DAYS,
  buildUsageRows,
  isStaleOrUnused,
  normalizeStaleDays,
  possibleMatches,
  expirationStatus,
  summarizeTally
} from "../src/console-ui/src/lib/credential-usage.js";
import type { CredentialUsageRecord, CredentialUsageReport, HandleSummary } from "../src/console-ui/src/lib/types.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const now = Date.parse("2026-12-19T12:00:00.000Z");

function cred(id: string, createdAt: string): HandleSummary {
  return {
    handle: `s-gw:api-token:${id}`,
    name: id,
    type: "api-token",
    createdAt,
    updatedAt: createdAt,
    fingerprint: `fp-${id}`,
    policy: { allowedCommands: [], maxOutputBytes: 1000 }
  };
}

function usage(id: string, patch: Partial<CredentialUsageRecord>): CredentialUsageRecord {
  return {
    handle: `s-gw:api-token:${id}`,
    useCount: 0,
    lastUsedAt: null,
    firstUsedAt: null,
    requestCount: 0,
    lastRequestedAt: null,
    agents: [],
    commands: [],
    recordedSince: "2026-09-01T00:00:00.000Z",
    historyCoversLifetime: false,
    ...patch
  };
}

const handles = [
  cred("recent", "2026-06-01T00:00:00.000Z"),
  cred("idle", "2026-06-01T00:00:00.000Z"),
  cred("older-idle", "2026-05-01T00:00:00.000Z"),
  cred("brand-new", "2026-12-01T00:00:00.000Z"),
  cred("predates-history", "2025-01-01T00:00:00.000Z")
];

const report: CredentialUsageReport = {
  generatedAt: "2026-12-19T12:00:00.000Z",
  historyStartsAt: "2026-09-01T00:00:00.000Z",
  recordedUses: 4,
  credentials: [
    usage("recent", { useCount: 2, lastUsedAt: "2026-12-18T00:00:00.000Z", agents: [{ name: "Codex", count: 2 }] }),
    usage("idle", { useCount: 1, lastUsedAt: "2026-10-01T00:00:00.000Z" }),
    usage("older-idle", { useCount: 1, lastUsedAt: "2026-09-02T00:00:00.000Z" }),
    usage("brand-new", { historyCoversLifetime: true, recordedSince: "2026-12-01T00:00:00.000Z" }),
    usage("predates-history", { recordedSince: "2026-09-01T00:00:00.000Z" })
  ]
};

describe("credential usage view model", () => {
  it("does not infer lifetime non-use from incomplete retained history", () => {
    const rows = buildUsageRows(handles, report, DEFAULT_STALE_DAYS, now);
    const byName = new Map(rows.map((row) => [row.credential.name, row]));

    expect(byName.get("brand-new")).toMatchObject({ status: "no-use-recorded", label: "No retained use record" });
    expect(byName.get("predates-history")).toMatchObject({ status: "no-use-recorded", label: "No retained use record" });
    expect(byName.get("predates-history")?.label).not.toMatch(/never/i);
    expect(byName.get("idle")).toMatchObject({ status: "stale", label: "Last recorded use 79 days ago", daysSinceUse: 79 });
    expect(byName.get("recent")).toMatchObject({ status: "active", label: "Recorded use 1 day ago" });
  });

  it("sorts unused first, then the oldest last use", () => {
    const rows = buildUsageRows(handles, report, DEFAULT_STALE_DAYS, now);
    expect(rows.map((row) => row.credential.name)).toEqual(["predates-history", "brand-new", "older-idle", "idle", "recent"]);
    expect(rows.filter(isStaleOrUnused).map((row) => row.credential.name)).toEqual(["predates-history", "brand-new", "older-idle", "idle"]);
  });

  it("uses metadata only for possible matches and ignores demo handles", () => {
    const first = { ...cred("one", "2026-01-01"), name: "Same", backend: "local" };
    const second = { ...cred("two", "2026-01-01"), name: " same ", backend: "local" };
    const demo = { ...cred("demo", "2026-01-01"), name: "Same", backend: "local", demo: true };
    expect(possibleMatches([first, second, demo]).get(first.handle)?.map((item) => item.handle)).toEqual([second.handle]);
    expect(possibleMatches([first, { ...second, backend: "keychain" }]).size).toBe(0);
  });

  it("distinguishes missing and invalid expiry and the expiry day as current", () => {
    const today = new Date(2026, 11, 19, 12);
    expect(expirationStatus(undefined, today)).toBe("missing");
    expect(expirationStatus("2026-02-30", today)).toBe("invalid");
    expect(expirationStatus("2026-12-18", today)).toBe("expired");
    expect(expirationStatus("2026-12-19", today)).toBe("current");
    expect(expirationStatus("2099-01-01", today)).toBe("current");
  });

  it("does not call a future or undated recorded use recent", () => {
    const records = { ...report, credentials: [
      usage("recent", { useCount: 1, lastUsedAt: "2027-01-01T00:00:00Z" }),
      usage("idle", { useCount: 1, lastUsedAt: null })
    ] };
    const rows = buildUsageRows(handles.slice(0, 2), records, DEFAULT_STALE_DAYS, now);
    expect(rows.find((row) => row.credential.name === "recent")?.label).toBe("Recorded use has a future date");
    expect(rows.find((row) => row.credential.name === "idle")?.label).toBe("Recorded use, date unavailable");
  });

  it("moves the stale cutoff with the chosen number of days", () => {
    const strict = buildUsageRows(handles, report, 1, now);
    expect(strict.find((row) => row.credential.name === "recent")?.status).toBe("stale");
    const relaxed = buildUsageRows(handles, report, 365, now);
    expect(relaxed.filter((row) => row.status === "stale")).toHaveLength(0);
  });

  it("says history is missing instead of never used when the daemon sent no usage data", () => {
    const rows = buildUsageRows(handles.slice(0, 1), undefined, DEFAULT_STALE_DAYS, now);
    expect(rows[0]).toMatchObject({ status: "no-history", label: "No usage history recorded" });
    expect(isStaleOrUnused(rows[0])).toBe(false);
  });

  it("falls back to the default days for junk input", () => {
    expect(normalizeStaleDays("")).toBe(DEFAULT_STALE_DAYS);
    expect(normalizeStaleDays("0")).toBe(DEFAULT_STALE_DAYS);
    expect(normalizeStaleDays("abc")).toBe(DEFAULT_STALE_DAYS);
    expect(normalizeStaleDays("45")).toBe(45);
    expect(normalizeStaleDays(99999)).toBe(3650);
  });

  it("summarizes agents and commands compactly", () => {
    expect(summarizeTally([])).toBe("-");
    expect(summarizeTally([{ name: "Codex", count: 3 }, { name: "Claude", count: 1 }, { name: "Cursor", count: 1 }])).toBe("Codex (3), Claude (1) +1 more");
  });

  it("adds the view to the console without changing the Credentials page", async () => {
    const [app, view] = await Promise.all([
      readFile(path.join(repoRoot, "src/console-ui/src/App.tsx"), "utf8"),
      readFile(path.join(repoRoot, "src/console-ui/src/components/CredentialUsageView.tsx"), "utf8")
    ]);
    expect(app).toContain('{ id: "credential-usage", label: "Credential Usage"');
    expect(app).toContain('case "credential-usage":');
    expect(app).toContain('<CredentialUsageView state={ctx.state} setCredential={setCredential} search={search} setSearch={setSearch} stale={Boolean(ctx.error)} />');
    expect(app).toContain("<CredentialsView state={ctx.state} setCredential={setCredential} search={search} setSearch={setSearch} />");
    // rows open the existing credential sheet, where edit and delete already live
    expect(view).toContain("onClick={() => setCredential(row.credential)}");
    expect(view).not.toMatch(/deleteSecret|bulk/i);
  });
});
