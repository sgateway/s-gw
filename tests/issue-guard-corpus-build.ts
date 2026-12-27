import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { IssueReportRejected, plainTextBlock, sanitizeIssueReport, type IssueReportInput } from "../src/issue-report.js";

// Builds tests/fixtures/issue-guard-corpus.json. Case inputs are written by hand (guardCases) or
// generated here (generatedCases); every expected result comes from the real client sanitizer.
// Regenerate after a guard change with: npx tsx tests/issue-guard-corpus-build.ts --write

export type Value = string | { join: string[] };

export interface CaseInput {
  name: string;
  input: Record<string, Value>;
}

export interface CaseResult extends CaseInput {
  expect: "accept" | "refuse";
  output?: Record<string, string>;
  replaced?: string[];
  refusals?: Array<{ field: string; code: string }>;
}

export const CORPUS_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "issue-guard-corpus.json");

export function resolveValue(value: Value): string {
  return typeof value === "string" ? value : value.join.join("");
}

export function resolveFields(fields: Record<string, Value> = {}): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(fields)) out[key] = resolveValue(value);
  return out;
}

export async function runCase(base: Record<string, string>, item: CaseInput): Promise<CaseResult> {
  const input = { ...base, ...resolveFields(item.input) } as unknown as IssueReportInput;
  try {
    const result = await sanitizeIssueReport(input);
    const output: Record<string, string> = {};
    for (const [key, value] of Object.entries(result.report)) {
      if (typeof value === "string") output[key] = value;
    }
    return { name: item.name, input: item.input, expect: "accept", output, replaced: result.replaced };
  } catch (error) {
    if (!(error instanceof IssueReportRejected)) throw error;
    return {
      name: item.name,
      input: item.input,
      expect: "refuse",
      refusals: error.issues.map(({ field, code }) => ({ field, code }))
    };
  }
}

// a split keeps blob-shaped inputs out of the repository secret scan
function split(text: string): Value {
  const mid = Math.floor(text.length / 2);
  return { join: [text.slice(0, mid), text.slice(mid)] };
}

function filler(length: number): string {
  return `${"ab ".repeat(length).slice(0, length - 1)}z`;
}

function sentence(value: string): Value {
  return split(`The value ${value} showed up.`);
}

export function boundaryInputs(): CaseInput[] {
  const cases: CaseInput[] = [];
  const add = (name: string, input: Record<string, Value>) => cases.push({ name, input });

  // field length caps
  for (const [field, cap] of [["title", 120], ["whatHappened", 2000], ["stepsToReproduce", 2000], ["expected", 1000], ["actual", 1000], ["tried", 1000]] as const) {
    add(`${field} at ${cap} characters`, { [field]: filler(cap) });
    add(`${field} at ${cap + 1} characters`, { [field]: filler(cap + 1) });
  }

  // rule 3 thresholds
  const lower = "abcdefghijklmnopqrstuvwxyzabcdefghij";
  add("base64 run of 15 with a digit", { whatHappened: sentence(`${lower.slice(0, 14)}1`) });
  add("base64 run of 16 with a digit", { whatHappened: sentence(`${lower.slice(0, 15)}1`) });
  for (const symbol of ["+", "/"]) {
    add(`base64 run of 15 with ${symbol}`, { whatHappened: sentence(`${lower.slice(0, 7)}${symbol}${lower.slice(7, 14)}`) });
    add(`base64 run of 16 with ${symbol}`, { whatHappened: sentence(`${lower.slice(0, 8)}${symbol}${lower.slice(8, 15)}`) });
  }
  // padding only counts at the end, where base64 puts it
  add("base64 run of 15 ending in =", { whatHappened: sentence(`${lower.slice(0, 14)}=`) });
  add("base64 run of 16 ending in =", { whatHappened: sentence(`${lower.slice(0, 15)}=`) });
  add("mixed-case run of 15", { whatHappened: sentence(`${lower.slice(0, 7)}H${lower.slice(8, 15)}`) });
  add("mixed-case run of 16", { whatHappened: sentence(`${lower.slice(0, 7)}H${lower.slice(8, 16)}`) });
  add("lowercase run of 31", { whatHappened: sentence(lower.slice(0, 31)) });
  add("lowercase run of 32", { whatHappened: sentence(lower.slice(0, 32)) });
  add("uppercase run of 31", { whatHappened: sentence(lower.slice(0, 31).toUpperCase()) });
  add("uppercase run of 32", { whatHappened: sentence(lower.slice(0, 32).toUpperCase()) });
  add("capitalized run of 31", { whatHappened: sentence(`A${lower.slice(1, 31)}`) });
  add("capitalized run of 32", { whatHappened: sentence(`A${lower.slice(1, 32)}`) });
  add("hex run of 15", { whatHappened: sentence("deadbeefcafe123") });
  add("hex run of 16", { whatHappened: sentence("deadbeefcafe1234") });
  add("letters and digits with underscores, 19", { whatHappened: sentence("a1_b2_c3_d4_e5_f6_g") });
  add("letters and digits with underscores, 20", { whatHappened: sentence("a1_b2_c3_d4_e5_f6_g7") });
  add("three dash segments", { whatHappened: sentence("abc-def-ghi") });
  add("four dash segments", { whatHappened: sentence("abc-def-ghi-jkl") });
  add("four segments of two characters", { whatHappened: sentence("ab-cd-ef-gh") });
  add("four segments with one of eight characters", { whatHappened: sentence("abcdefgh-abc-def-ghi") });
  add("four segments with one of nine characters", { whatHappened: sentence("abcdefghi-abc-def-ghi") });
  add("650 emoji", { whatHappened: "\u{1F431}".repeat(650) });

  // rule 4 paths, including Unicode and punctuation right after the slash
  const paths = ["/\u{1F98A}private", "/!secret", "/\u65e5\u672c/\u8a2d\u5b9a", "/\u00fc/x", "\"/quoted/path\"", "(/in/parens)",
    "/a", "C:\\\u{1F98A}\\x", "c:/lower/drive", "\\\\\u{1F98A}srv\\share\\x", "\\\\srv\\share", "\\\\server",
    "path#/private/x", "path?/private/x", "note:/private/x", "~/private/x", "_/private/x", "./run/x", "-/private/x"];
  for (const value of paths) add(`path ${value}`, { whatHappened: `It read ${value} first.` });
  for (const value of ["and/or", "1/2", "a / b", "\u00e9t\u00e9/hiver", "s-gw/cli"]) add(`not a path: ${value}`, { whatHappened: `It read ${value} first.` });

  // rule 4 allowlist spellings
  const links = [
    "http://s-gw.com", "https://S-GW.COM", "https://github.com/SGATEWAY/s-gw", "HTTPS://GitHub.com/sgateway/S-GW/issues/7",
    "http://github.com/sgateway/s-gw/issues/12", "https://github.com/sgateway/s-gw/issues/0", "https://github.com/sgateway/s-gw/issues/12/files",
    "https://s-gw.com:8443/x", "https://s-gw.com@evil.example", "https://s-gw.com.evil.example", "https://github.com/sgateway/s-gw-x",
    "S-GW.COM", "GitHub.com/SGateway/S-GW", "github.com/sgateway/s-gw-x", "s-gw.com/", "//s-gw.com"
  ];
  for (const value of links) add(`allowlist spelling ${value}`, { whatHappened: `Open ${value} now.` });
  return cases;
}

interface CorpusFile {
  version: number;
  description: string;
  options: string;
  differences: unknown[];
  base: Record<string, string>;
  guardCases: CaseResult[];
  generatedCases: CaseResult[];
  renderCases: Array<{ name: string; text: string; output: string }>;
}

export async function buildCorpus(current: CorpusFile): Promise<CorpusFile> {
  const guardCases: CaseResult[] = [];
  for (const item of current.guardCases) guardCases.push(await runCase(current.base, item));
  const generatedCases: CaseResult[] = [];
  for (const item of boundaryInputs()) generatedCases.push(await runCase(current.base, item));
  return {
    version: current.version,
    description: current.description,
    options: current.options,
    differences: current.differences,
    base: current.base,
    guardCases,
    generatedCases,
    renderCases: current.renderCases.map((item) => ({ name: item.name, text: item.text, output: plainTextBlock(item.text) }))
  };
}

export function corpusText(corpus: CorpusFile): string {
  return `${JSON.stringify(corpus, null, 2)}\n`;
}

export function readCorpus(): CorpusFile {
  return JSON.parse(readFileSync(CORPUS_PATH, "utf8")) as CorpusFile;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url) && process.argv.includes("--write")) {
  const built = await buildCorpus(readCorpus());
  writeFileSync(CORPUS_PATH, corpusText(built));
  process.stdout.write(`Wrote ${CORPUS_PATH}: ${built.guardCases.length} guard, ${built.generatedCases.length} generated, ${built.renderCases.length} render cases.\n`);
}
