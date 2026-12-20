import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { IssueReportRejected, plainTextBlock, sanitizeIssueReport, type IssueReportInput } from "../src/issue-report.js";

// The s-gw.com intake runs this same file against its own guard, pinned by commit.
type Value = string | { join: string[] };

interface GuardCase {
  name: string;
  input: Record<string, Value>;
  expect: "accept" | "refuse";
  output?: Record<string, Value>;
  replaced?: string[];
  refusals?: Array<{ field: string; code: string }>;
}

interface Corpus {
  version: number;
  base: Record<string, string>;
  guardCases: GuardCase[];
  renderCases: Array<{ name: string; text: string; output: string }>;
}

const corpus = JSON.parse(
  readFileSync(path.join(process.cwd(), "tests", "fixtures", "issue-guard-corpus.json"), "utf8")
) as Corpus;

function resolve(value: Value): string {
  return typeof value === "string" ? value : value.join.join("");
}

function resolved(fields: Record<string, Value> = {}): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(fields)) out[key] = resolve(value);
  return out;
}

describe("shared issue guard corpus", () => {
  it("has guard and render cases", () => {
    expect(corpus.version).toBe(2);
    expect(corpus.guardCases.length).toBeGreaterThan(60);
    expect(corpus.renderCases.length).toBeGreaterThan(5);
  });

  it.each(corpus.guardCases.map((item) => [item.name, item] as const))("%s", async (_name, item) => {
    const input = { ...corpus.base, ...resolved(item.input) } as unknown as IssueReportInput;
    if (item.expect === "accept") {
      const result = await sanitizeIssueReport(input);
      const { kind, ...baseText } = corpus.base;
      expect(result.report).toEqual({ kind: input.kind || kind, ...baseText, ...resolved(item.input), ...resolved(item.output) });
      if (item.replaced) expect(result.replaced).toEqual(item.replaced);
      return;
    }
    let error: unknown;
    try {
      await sanitizeIssueReport(input);
    } catch (caught) {
      error = caught;
    }
    expect(error, "expected a refusal").toBeInstanceOf(IssueReportRejected);
    const got = (error as IssueReportRejected).issues.map(({ field, code }) => ({ field, code }));
    expect(got).toEqual(item.refusals);
    // a refusal names the problem, never the value
    for (const value of Object.values(resolved(item.input))) {
      if (value.length >= 16) expect((error as Error).message).not.toContain(value);
    }
  });

  it.each(corpus.renderCases.map((item) => [item.name, item] as const))("render: %s", (_name, item) => {
    expect(plainTextBlock(item.text)).toBe(item.output);
  });
});
