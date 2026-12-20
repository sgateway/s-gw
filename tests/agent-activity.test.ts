import { afterEach, describe, expect, it } from "vitest";
import {
  activitySummary,
  bucketEdges,
  bucketIndex,
  buildAgentActivity,
  buildAgentMatcher,
  peakLabel,
  rangeSpec,
  rowsThatFit,
  sparklinePoints,
  trendFor,
  trendLabel
} from "../src/console-ui/src/lib/agent-activity.js";
import type { AgentSummary } from "../src/console-ui/src/lib/types.js";

type AgentStub = Pick<AgentSummary, "id" | "name" | "aliases" | "integration">;

function agent(id: string, name: string, aliases: string[] = [], state = "available"): AgentStub {
  return { id, name, aliases, integration: { state } as AgentSummary["integration"] };
}

const catalog: AgentStub[] = [
  agent("openclaw", "OpenClaw", ["open-claw"], "installed"),
  agent("claudecode", "Claude Code", ["claude", "claude-code"], "installed"),
  agent("codex", "Codex", ["openai-codex"], "installed"),
  agent("hermes", "Hermes Agent", ["hermes-agent"]),
  agent("cursor", "Cursor"),
  agent("geminicli", "Gemini CLI", ["gemini", "gemini-cli"]),
  agent("copilot", "GitHub Copilot CLI", ["copilot-cli", "github-copilot", "github-copilot-cli"]),
  agent("opencode", "OpenCode", ["open-code"], "partial"),
  agent("windsurf", "Windsurf", ["codeium-windsurf"])
];

function req(agentName: string | undefined, created: Date) {
  return { agentName, createdAt: created.toISOString() };
}

const originalTz = process.env.TZ;
afterEach(() => {
  if (originalTz === undefined) delete process.env.TZ;
  else process.env.TZ = originalTz;
});

describe("agent activity buckets", () => {
  it("builds daily buckets on local midnights, prior period first", () => {
    const now = new Date(2026, 11, 19, 15, 30);
    const edges = bucketEdges("14d", now);
    expect(edges).toHaveLength(29);
    expect(edges[28]).toBe(new Date(2026, 11, 20).getTime());
    expect(edges[14]).toBe(new Date(2026, 11, 6).getTime());
    expect(edges[0]).toBe(new Date(2026, 10, 22).getTime());
    expect(bucketIndex(edges, new Date(2026, 11, 19, 0, 0).getTime())).toBe(27);
    expect(bucketIndex(edges, new Date(2026, 11, 18, 23, 59).getTime())).toBe(26);
    expect(bucketIndex(edges, new Date(2026, 11, 6, 0, 0).getTime())).toBe(14);
    expect(bucketIndex(edges, new Date(2026, 11, 5, 23, 59).getTime())).toBe(13);
    expect(bucketIndex(edges, new Date(2026, 10, 21, 23, 59).getTime())).toBe(-1);
    expect(bucketIndex(edges, new Date(2026, 11, 20, 0, 0).getTime())).toBe(-1);
  });

  it("builds hourly buckets ending at the current hour", () => {
    const now = new Date(2026, 11, 19, 15, 30);
    const edges = bucketEdges("24h", now);
    expect(edges).toHaveLength(49);
    expect(edges[48]).toBe(new Date(2026, 11, 19, 16).getTime());
    expect(edges[24]).toBe(new Date(2026, 11, 18, 16).getTime());
    expect(bucketIndex(edges, new Date(2026, 11, 19, 15, 0).getTime())).toBe(47);
    expect(bucketIndex(edges, new Date(2026, 11, 19, 14, 59).getTime())).toBe(46);
    expect(rangeSpec("24h").unit).toBe("hour");
    expect(rangeSpec("7d").unit).toBe("day");
  });

  it("keeps a DST day as one local calendar day", () => {
    process.env.TZ = "America/Los_Angeles";
    // US DST ended on Nov 1 2026, so that day is 25 hours long
    const now = new Date(2026, 10, 3, 9);
    const edges = bucketEdges("7d", now);
    const nov1 = new Date(2026, 10, 1).getTime();
    const nov2 = new Date(2026, 10, 2).getTime();
    expect(nov2 - nov1).toBe(25 * 60 * 60 * 1000);
    expect(edges).toContain(nov1);
    expect(edges).toContain(nov2);
    const lateNov1 = new Date(2026, 10, 1, 23, 30).getTime();
    expect(edges[bucketIndex(edges, lateNov1)]).toBe(nov1);
    for (let i = 0; i < edges.length; i++) {
      expect(new Date(edges[i]).getHours()).toBe(0);
    }
  });

  it("lines hourly buckets up with local hours in a half-hour zone", () => {
    process.env.TZ = "Asia/Kolkata";
    const now = new Date(2026, 11, 19, 10, 45);
    expect(now.getTimezoneOffset()).toBe(-330);
    const edges = bucketEdges("24h", now);
    for (const edge of edges) {
      expect(new Date(edge).getMinutes()).toBe(0);
    }
    expect(edges[edges.length - 1]).toBe(new Date(2026, 11, 19, 11).getTime());
  });

  it("assigns the same request to the same day in different zones by local date", () => {
    for (const tz of ["UTC", "Pacific/Auckland", "America/New_York"]) {
      process.env.TZ = tz;
      const now = new Date(2026, 11, 19, 12);
      const report = buildAgentActivity([req("Codex", new Date(2026, 11, 18, 23, 50))], catalog, "7d", now);
      expect(report.rows[0].counts).toEqual([0, 0, 0, 0, 0, 1, 0]);
    }
  });
});

describe("agent activity aggregation", () => {
  const now = new Date(2026, 11, 19, 12);
  const daysAgo = (days: number, hour = 10) => new Date(2026, 11, 19 - days, hour);

  it("maps request agent names onto profiles so one agent is not split", () => {
    const match = buildAgentMatcher(catalog);
    expect(match("Claude")?.id).toBe("claudecode");
    expect(match("claude-code")?.id).toBe("claudecode");
    expect(match("Claude Code")?.id).toBe("claudecode");
    expect(match("Gemini")?.id).toBe("geminicli");
    expect(match("GitHub Copilot")?.id).toBe("copilot");
    expect(match("Hermes")?.id).toBe("hermes");
    expect(match("codex")?.id).toBe("codex");
    expect(match("Claude Desktop")).toBeUndefined();

    const report = buildAgentActivity(
      [req("Claude", daysAgo(1)), req("Claude Code", daysAgo(2)), req("claude-code", daysAgo(2))],
      catalog,
      "14d",
      now
    );
    expect(report.rows).toHaveLength(1);
    expect(report.rows[0]).toMatchObject({ key: "profile:claudecode", name: "Claude Code", total: 3 });
  });

  it("gives agents without a profile their own row", () => {
    const report = buildAgentActivity(
      [req("Claude Desktop", daysAgo(3)), req("claude desktop", daysAgo(2)), req(undefined, daysAgo(1))],
      catalog,
      "14d",
      now
    );
    expect(report.rows.map((row) => [row.name, row.total])).toEqual([
      ["Agent", 1],
      ["Claude Desktop", 2]
    ]);
    expect(report.rows[1].profileId).toBeUndefined();
  });

  it("counts per bucket and keeps the peak per agent", () => {
    const report = buildAgentActivity(
      [req("Codex", daysAgo(0, 9)), req("Codex", daysAgo(0, 11)), req("Codex", daysAgo(6)), req("Codex", daysAgo(9))],
      catalog,
      "7d",
      now
    );
    const row = report.rows[0];
    expect(row.counts).toEqual([1, 0, 0, 0, 0, 0, 2]);
    expect(row.total).toBe(3);
    expect(row.prior).toBe(1);
    expect(row.peak).toBe(2);
    expect(report.totalRequests).toBe(3);
    expect(peakLabel(row, report.spec)).toBe("peak 2/day");
    expect(peakLabel(row, rangeSpec("24h"))).toBe("peak 2/hr");
  });

  it("sorts rows by most recent request, not by volume", () => {
    const requests = [
      ...Array.from({ length: 20 }, () => req("Codex", daysAgo(4))),
      req("Cursor", daysAgo(0, 8)),
      req("Claude", daysAgo(1)),
      req("Gemini", daysAgo(0, 11))
    ];
    const report = buildAgentActivity(requests, catalog, "14d", now);
    expect(report.rows.map((row) => row.name)).toEqual(["Gemini CLI", "Cursor", "Claude Code", "Codex"]);
  });

  it("marks agents active only when they made a request in the last 24 hours", () => {
    const report = buildAgentActivity(
      [req("Codex", new Date(now.getTime() - 23 * 3600_000)), req("Cursor", new Date(now.getTime() - 25 * 3600_000))],
      catalog,
      "14d",
      now
    );
    const byName = Object.fromEntries(report.rows.map((row) => [row.name, row.active]));
    expect(byName).toEqual({ Codex: true, Cursor: false });
  });

  it("computes the trend against the previous equal period", () => {
    expect(trendFor(166, 100)).toEqual({ kind: "change", percent: 66 });
    expect(trendFor(61, 100)).toEqual({ kind: "change", percent: -39 });
    expect(trendFor(0, 3)).toEqual({ kind: "change", percent: -100 });
    expect(trendFor(5, 0)).toEqual({ kind: "new" });
    expect(trendFor(0, 0)).toEqual({ kind: "flat" });
    expect(trendFor(4, 4)).toEqual({ kind: "flat" });
    expect(trendLabel({ kind: "change", percent: 66 })).toBe("+66%");
    expect(trendLabel({ kind: "change", percent: -39 })).toBe("-39%");
    expect(trendLabel({ kind: "new" })).toBe("new");

    const report = buildAgentActivity(
      [req("Codex", daysAgo(1)), req("Codex", daysAgo(2)), req("Codex", daysAgo(8)), req("Cursor", daysAgo(1))],
      catalog,
      "7d",
      now
    );
    const byName = Object.fromEntries(report.rows.map((row) => [row.name, trendLabel(row.trend)]));
    expect(byName).toEqual({ Codex: "+100%", Cursor: "new" });
  });

  it("lists connected or previously seen agents with no requests in range as idle", () => {
    const report = buildAgentActivity(
      [
        req("Codex", daysAgo(1)),
        req("Hermes", daysAgo(20)),
        req("Windsurf", daysAgo(40)),
        req("Claude Desktop", daysAgo(25))
      ],
      catalog,
      "14d",
      now
    );
    expect(report.rows.map((row) => row.name)).toEqual(["Codex"]);
    // older activity first (most recent first), then connected profiles that never ran
    expect(report.idle.map((item) => item.name)).toEqual([
      "Hermes Agent",
      "Claude Desktop",
      "Windsurf",
      "OpenClaw",
      "Claude Code",
      "OpenCode"
    ]);
  });

  it("returns an empty report when nothing happened in range", () => {
    const report = buildAgentActivity([req("Codex", daysAgo(40))], catalog, "30d", now);
    expect(report.rows).toEqual([]);
    expect(report.totalRequests).toBe(0);
    expect(report.idle.map((item) => item.name)).toContain("Codex");
    expect(report.bucketStarts).toHaveLength(30);
  });

  it("ignores records with an unreadable created time", () => {
    const report = buildAgentActivity([{ agentName: "Codex", createdAt: "not a date" }, req("Codex", daysAgo(1))], catalog, "7d", now);
    expect(report.rows[0].total).toBe(1);
  });
});

describe("agent activity summary", () => {
  const now = new Date(2026, 11, 19, 12);
  const hoursAgo = (hours: number) => new Date(now.getTime() - hours * 3600_000);
  const requests = [
    req("Codex", hoursAgo(1)),
    req("Codex", hoursAgo(30)),
    req("Claude", hoursAgo(2)),
    req("Cursor", hoursAgo(5)),
    req("Claude Desktop", hoursAgo(50)),
    req("Gemini", hoursAgo(9 * 24))
  ];

  it("counts active-now from the same flag as the Active chips", () => {
    for (const range of ["24h", "7d", "14d", "30d"] as const) {
      const report = buildAgentActivity(requests, catalog, range, now);
      const chips = report.rows.filter((row) => row.active).length;
      expect(report.activeNow).toBe(chips);
    }
    const report = buildAgentActivity(requests, catalog, "14d", now);
    expect(report.rows.map((row) => row.active)).toEqual([true, true, true, false, false]);
    expect(report.activeNow).toBe(3);
  });

  it("says how many agents had activity and how many are active now", () => {
    expect(activitySummary(buildAgentActivity(requests, catalog, "14d", now))).toBe(
      "5 agents with activity in 14 days · 3 active in the last 24 hours · 6 requests"
    );
    expect(activitySummary(buildAgentActivity(requests, catalog, "7d", now))).toBe(
      "4 agents with activity in 7 days · 3 active in the last 24 hours · 5 requests"
    );
    expect(activitySummary(buildAgentActivity(requests, catalog, "30d", now))).toBe(
      "5 agents with activity in 30 days · 3 active in the last 24 hours · 6 requests"
    );
    // every row is active in a 24 hour range, so the active part is left out
    expect(activitySummary(buildAgentActivity(requests, catalog, "24h", now))).toBe(
      "3 agents with activity in the last 24 hours · 3 requests"
    );
    expect(activitySummary(buildAgentActivity([req("Codex", hoursAgo(3))], catalog, "7d", now))).toBe(
      "1 agent with activity in 7 days · 1 active in the last 24 hours · 1 request"
    );
    expect(activitySummary(buildAgentActivity([], catalog, "14d", now))).toBe("No agent requests in the last 14 days");
  });
});

describe("rows that fit", () => {
  it("counts only rows that fit whole and never returns zero for a non-empty list", () => {
    expect(rowsThatFit(300, [60, 128, 196, 264, 332])).toBe(4);
    expect(rowsThatFit(332, [60, 128, 196, 264, 332])).toBe(5);
    expect(rowsThatFit(40, [60, 128])).toBe(1);
    expect(rowsThatFit(100, [])).toBe(0);
  });
});

describe("sparkline points", () => {
  it("scales to the agent's own peak", () => {
    const pts = sparklinePoints([0, 5, 10], 200, 40, 0);
    expect(pts).toEqual([[0, 40], [100, 20], [200, 0]]);
    const flat = sparklinePoints([0, 0], 100, 40, 0);
    expect(flat).toEqual([[0, 40], [100, 40]]);
  });
});
