import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IssueReportRejected, sanitizeIssueReport, type IssueReportInput } from "../src/issue-report.js";
import { buildCorpus, CORPUS_PATH, corpusText, readCorpus, resolveFields } from "./issue-guard-corpus-build.js";

// The s-gw.com intake pins this file by commit and SHA-256 and runs its own guard on it.
const corpus = readCorpus();

describe("shared issue guard corpus", () => {
  it("matches what the client sanitizer produces today", async () => {
    const built = corpusText(await buildCorpus(corpus));
    // out of date? run: npx tsx tests/issue-guard-corpus-build.ts --write, then review the diff
    expect(readFileSync(CORPUS_PATH, "utf8")).toBe(built);
  }, 60_000);

  it("has hand-written, generated and render cases", () => {
    expect(corpus.version).toBe(3);
    expect(corpus.guardCases.length).toBeGreaterThan(70);
    expect(corpus.generatedCases.length).toBeGreaterThan(60);
    expect(corpus.renderCases.length).toBeGreaterThan(5);
  });

  it("accepts every accepted output unchanged when it is filed again", async () => {
    for (const item of [...corpus.guardCases, ...corpus.generatedCases]) {
      if (item.expect !== "accept") continue;
      const again = await sanitizeIssueReport(item.output as unknown as IssueReportInput);
      expect(again.report, item.name).toEqual(item.output);
      expect(again.replaced, item.name).toEqual([]);
    }
  });

  it("never names the refused value in a refusal", async () => {
    for (const item of [...corpus.guardCases, ...corpus.generatedCases]) {
      if (item.expect !== "refuse") continue;
      let message = "";
      try {
        await sanitizeIssueReport({ ...corpus.base, ...resolveFields(item.input) } as unknown as IssueReportInput);
      } catch (error) {
        expect(error, item.name).toBeInstanceOf(IssueReportRejected);
        message = (error as Error).message;
      }
      for (const value of Object.values(resolveFields(item.input))) {
        if (value.length >= 16 && !corpus.base.title.includes(value)) expect(message, item.name).not.toContain(value);
      }
    }
  });
});
