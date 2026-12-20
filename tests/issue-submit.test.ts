import { describe, expect, it } from "vitest";
import type { IssueReport } from "../src/issue-report.js";
import {
  buildIssueSubmission,
  IssueSubmitRefused,
  ISSUE_SUBMIT_NEW_URL,
  MAX_SUBMIT_URL_LENGTH,
  parseSubmittedIssueUrl,
  TRIMMED_NOTE
} from "../src/issue-submit.js";

function joined(...parts: string[]): string {
  return parts.join("");
}

function issue(overrides: Partial<IssueReport> = {}): IssueReport {
  return {
    id: "rpt_synthetic",
    kind: "fix",
    title: "Approve & deny buttons swap places",
    whatHappened: "After a refresh the Approve and Deny buttons trade places, so a quick click denies.",
    stepsToReproduce: "1. Open a pending request.\n2. Refresh the page.\n3. Click where Approve was.",
    expected: "Buttons keep their order (100% of the time).",
    actual: "Deny is where Approve was? Sometimes #2 = #1.",
    status: "open",
    agentName: "Codex",
    sgwVersion: "9.9.9",
    osFamily: "Linux",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    lastReportedAt: "2026-01-01T00:00:00.000Z",
    repeatCount: 4,
    ...overrides
  };
}

async function refusal(report: IssueReport): Promise<string[]> {
  try {
    await buildIssueSubmission(report);
  } catch (error) {
    expect(error).toBeInstanceOf(IssueSubmitRefused);
    return (error as IssueSubmitRefused).problems;
  }
  throw new Error("expected the submission to be refused");
}

describe("GitHub submission link", () => {
  it("encodes title and body into the fixed new-issue URL", async () => {
    const submission = await buildIssueSubmission(issue());
    expect(submission.url.startsWith(`${ISSUE_SUBMIT_NEW_URL}?title=`)).toBe(true);
    const url = new URL(submission.url);
    expect(url.protocol).toBe("https:");
    expect(url.host).toBe("github.com");
    expect(url.pathname).toBe("/sgateway/s-gw/issues/new");
    expect([...url.searchParams.keys()]).toEqual(["title", "body"]);
    expect(url.searchParams.get("title")).toBe("Fix: Approve & deny buttons swap places");
    expect(url.searchParams.get("body")).toBe(submission.body);
    // raw separators never survive unencoded inside the values
    expect(submission.url).toContain("title=Fix%3A%20Approve%20%26%20deny");
    expect(submission.url).not.toMatch(/[ \n#]/);
    expect(submission.trimmed).toBe(false);
    expect(submission.warning).toMatch(/GitHub issues are public/);
  });

  it("ends the body with the version and OS footer and leaves out the agent and machine details", async () => {
    const { body } = await buildIssueSubmission(issue());
    expect(body.trimEnd().endsWith("---\nFiled from s-gw 9.9.9 on Linux")).toBe(true);
    expect(body).toContain("### What happened");
    expect(body).not.toContain("Codex");
    expect(body).not.toContain("rpt_synthetic");
    expect(body).not.toContain("2026-01-01");
  });

  it("ignores any attempt to move the destination through the environment or the record", async () => {
    const old = { ...process.env };
    process.env.SGW_ISSUES_URL = "https://attacker.invalid/new";
    process.env.SGW_GITHUB_REPO = "attacker/repo";
    try {
      const tampered = { ...issue(), destination: "https://attacker.invalid", repo: "attacker/repo" } as IssueReport;
      const { url } = await buildIssueSubmission(tampered);
      expect(new URL(url).origin + new URL(url).pathname).toBe(ISSUE_SUBMIT_NEW_URL);
    } finally {
      process.env = old;
    }
  });

  it("keeps the title and trims a body that would make the link too long", async () => {
    const long = Array.from({ length: 28 }, (_, i) => `Line ${i} says the approval list flickers when it refreshes quickly.`).join("\n").slice(0, 1990);
    const report = issue({ whatHappened: long, stepsToReproduce: long, expected: long.slice(0, 990), actual: long.slice(0, 990), tried: long.slice(0, 990) });
    const submission = await buildIssueSubmission(report);
    expect(submission.trimmed).toBe(true);
    expect(submission.url.length).toBeLessThanOrEqual(MAX_SUBMIT_URL_LENGTH);
    const url = new URL(submission.url);
    expect(url.searchParams.get("title")).toBe("Fix: Approve & deny buttons swap places");
    expect(submission.body).toContain(TRIMMED_NOTE);
    expect(submission.body.trimEnd().endsWith("Filed from s-gw 9.9.9 on Linux")).toBe(true);
    expect(submission.fullBody.length).toBeGreaterThan(submission.body.length);
    expect(submission.fullBody).not.toContain(TRIMMED_NOTE);
  });

  it("refuses when the stored record no longer passes the privacy guard", async () => {
    const token = joined("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789ABCD");
    const problems = await refusal(issue({ actual: `It printed ${token}` }));
    expect(problems.join(" ")).toMatch(/GitHub token/);
    expect(problems.join(" ")).not.toContain(token);

    expect((await refusal(issue({ whatHappened: "Mail someone@example.org about it." }))).join(" ")).toMatch(/placeholders \(email\)/);
    expect((await refusal(issue({ actual: "```\nboom\n```" }))).join(" ")).toMatch(/fenced code block/);
    expect((await refusal(issue({ title: "t".repeat(130) }))).join(" ")).toMatch(/title is longer than 120/);
  });

  it("does not trip on text that is already sanitized", async () => {
    const report = issue({ whatHappened: "Calls to https://<url> from <host> at <ip> for <handle> under ~/project by <user> fail." });
    await expect(buildIssueSubmission(report)).resolves.toBeTruthy();
  });

  it("escapes angle brackets in the body so GitHub keeps placeholders visible", async () => {
    const report = issue({ title: "Calls to <host> fail", whatHappened: "Calls to https://<url> from <host> at <ip> fail when a > b." });
    const submission = await buildIssueSubmission(report);
    const sent = new URL(submission.url).searchParams.get("body") || "";
    expect(sent).toContain("Calls to https://\\<url\\> from \\<host\\> at \\<ip\\> fail when a \\> b.");
    expect(sent).not.toMatch(/(^|[^\\])[<>]/);
    expect(submission.fullBody).toContain("\\<host\\>");
    // titles are plain text on GitHub, so they go as written
    expect(new URL(submission.url).searchParams.get("title")).toBe("Fix: Calls to <host> fail");
  });
});

describe("pasted GitHub issue URL", () => {
  it("accepts only issues on the fixed repository and returns the canonical form", () => {
    expect(parseSubmittedIssueUrl("https://github.com/sgateway/s-gw/issues/12")).toBe("https://github.com/sgateway/s-gw/issues/12");
    expect(parseSubmittedIssueUrl("  https://github.com/SGateway/S-GW/issues/12/#issuecomment-9  ")).toBe("https://github.com/sgateway/s-gw/issues/12");
    expect(parseSubmittedIssueUrl("https://github.com/sgateway/s-gw/issues/12?x=1")).toBe("https://github.com/sgateway/s-gw/issues/12");
  });

  it.each([
    "",
    "not a url",
    "http://github.com/sgateway/s-gw/issues/12",
    "https://github.com.attacker.invalid/sgateway/s-gw/issues/12",
    "https://user:pw@github.com/sgateway/s-gw/issues/12",
    "https://github.com:444/sgateway/s-gw/issues/12",
    "https://github.com/other/s-gw/issues/12",
    "https://github.com/sgateway/s-gw/pull/12",
    "https://github.com/sgateway/s-gw/issues/0",
    "https://github.com/sgateway/s-gw/issues/new",
    "https://github.com/sgateway/s-gw/issues/12/extra",
    "javascript:alert(1)"
  ])("rejects %j", (value) => {
    expect(() => parseSubmittedIssueUrl(value)).toThrow();
  });
});
