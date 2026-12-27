import {
  outgoingTextProblems,
  placeholderDigest,
  plainTextBlock,
  sanitizeIssueReport,
  type IssueReport,
  type PlaceholderOffsets,
  type SanitizeOptions,
  type TextField
} from "./issue-report.js";

// Fixed in code on purpose. No flag, environment variable or store field can move it,
// so an agent that controls any of those still cannot redirect a submission.
export const ISSUE_SUBMIT_OWNER = "sgateway";
export const ISSUE_SUBMIT_REPO = "s-gw";
export const ISSUE_SUBMIT_NEW_URL = "https://github.com/sgateway/s-gw/issues/new";

// GitHub starts refusing long prefilled links somewhere past 8 KB.
export const MAX_SUBMIT_URL_LENGTH = 8000;

export const TRIMMED_NOTE = "_The rest of this report was trimmed to fit a GitHub link. The full text is in the local s-gw issue._";

export const PUBLIC_WARNING = "GitHub issues are public. Anyone can read the title and body below once you submit them on GitHub.";

export interface IssueSubmission {
  title: string;
  body: string;
  fullBody: string;
  url: string;
  trimmed: boolean;
  warning: string;
}

export class IssueSubmitRefused extends Error {
  constructor(readonly problems: string[]) {
    super(`This issue cannot be submitted: ${problems.join(" ")}`);
    this.name = "IssueSubmitRefused";
  }
}

export function submissionTitle(report: Pick<IssueReport, "kind" | "title">): string {
  return `${report.kind === "fix" ? "Fix" : "Feature"}: ${report.title}`;
}

type Section = [string, string];

function submissionSections(report: IssueReport): Section[] {
  const all: Array<[string, string | undefined]> = [
    [report.kind === "fix" ? "What happened" : "What is missing", report.whatHappened],
    ["Steps to reproduce", report.stepsToReproduce],
    ["Expected", report.expected],
    ["Actual", report.actual],
    ["What was tried", report.tried]
  ];
  const out: Section[] = [];
  for (const [heading, text] of all) {
    if (text) out.push([heading, text]);
  }
  return out;
}

// Headings come from s-gw; each user field sits in its own fenced block (rule 6).
// plain: true gives the unfenced text the guard checks.
export function submissionBody(report: IssueReport, options: { plain?: boolean } = {}): string {
  return renderBody(report, submissionSections(report), { plain: options.plain });
}

function renderBody(report: IssueReport, sections: Section[], extra: { plain?: boolean; note?: string }): string {
  const parts: string[] = [];
  for (const [heading, text] of sections) {
    parts.push(`### ${heading}\n\n${extra.plain ? text : plainTextBlock(text)}`);
  }
  if (extra.note) parts.push(extra.note);
  return `${parts.join("\n\n")}\n\n${submissionFooter(report)}\n`;
}

function submissionFooter(report: Pick<IssueReport, "sgwVersion" | "osFamily">): string {
  return `---\nFiled from s-gw ${report.sgwVersion} on ${report.osFamily}`;
}

export function newIssueUrl(title: string, body: string): string {
  return `${ISSUE_SUBMIT_NEW_URL}?title=${encodeURIComponent(title)}&body=${encodeURIComponent(body)}`;
}

export async function buildIssueSubmission(report: IssueReport, options: SanitizeOptions = {}): Promise<IssueSubmission> {
  // Rule 7: nothing leaves without the stored-credential comparison.
  if (!options.storedValues) {
    if (options.storedValuesUnavailable === "unreadable") {
      throw new IssueSubmitRefused(["s-gw could not read every stored credential, so this issue cannot be compared with them before it leaves the machine. Check that s-gw can read its credentials, then try again."]);
    }
    throw new IssueSubmitRefused(["Unlock s-gw first so this issue can be checked against stored credentials before it leaves the machine."]);
  }
  // Only the placeholders s-gw recorded writing at filing are trusted. One the agent typed is
  // compared like any other text, also when the issue was filed while s-gw was locked.
  const own = recordedPlaceholders(report);
  options = { ...options, trustedPlaceholders: own };
  await assertStillClean(report, options);

  // GitHub shows issue titles as plain text. The guard checks the unfenced body, which is
  // what it was written for; the fences only wrap it.
  const title = submissionTitle(report);
  const plainBody = submissionBody(report, { plain: true });
  const titleShift = title.length - report.title.length;
  const problems = [
    ...await outgoingTextProblems(title, options, offsetsIn(own.title, titleShift)),
    ...await outgoingTextProblems(plainBody, options, bodyOffsets(report, own, plainBody))
  ].map((problem) => problem.message);
  if (problems.length) throw new IssueSubmitRefused(unique(problems));
  const fullBody = submissionBody(report);

  let body = fullBody;
  let trimmed = false;
  if (newIssueUrl(title, body).length > MAX_SUBMIT_URL_LENGTH) {
    body = trimToFit(title, report);
    trimmed = true;
  }
  const url = newIssueUrl(title, body);
  if (url.length > MAX_SUBMIT_URL_LENGTH) {
    throw new IssueSubmitRefused(["The title is too long for a GitHub link."]);
  }
  return { title, body, fullBody, url, trimmed, warning: PUBLIC_WARNING };
}

// The offsets saved at filing, only while their digest still matches the saved text.
function recordedPlaceholders(report: IssueReport): PlaceholderOffsets {
  const saved = report.sgwPlaceholders;
  if (!saved || typeof saved !== "object" || typeof report.sgwPlaceholderDigest !== "string") return {};
  if (placeholderDigest(report, saved) !== report.sgwPlaceholderDigest) return {};
  return saved;
}

function offsetsIn(offsets: unknown, shift: number): number[] {
  if (!Array.isArray(offsets)) return [];
  const out: number[] = [];
  for (const at of offsets) {
    if (Number.isInteger(at)) out.push(at + shift);
  }
  return out;
}

// Where each field's recorded placeholders land in the plain body, the same layout as renderBody.
function bodyOffsets(report: IssueReport, own: PlaceholderOffsets, body: string): number[] {
  const fields: TextField[] = ["whatHappened", "stepsToReproduce", "expected", "actual", "tried"];
  const present = fields.filter((field) => report[field]);
  const sections = submissionSections(report);
  if (present.length !== sections.length) return [];
  const out: number[] = [];
  let at = 0;
  for (let k = 0; k < sections.length; k += 1) {
    const [heading, text] = sections[k];
    const start = at + `### ${heading}\n\n`.length;
    // a layout change must not shift trust onto the wrong text
    if (body.slice(start, start + text.length) !== text) return [];
    out.push(...offsetsIn(own[present[k]], start));
    at = start + text.length + 2;
  }
  return out;
}

// The record was sanitized when it was filed. Run the whole guard again in case the
// store was edited by hand or the rules got stricter since then.
async function assertStillClean(report: IssueReport, options: SanitizeOptions): Promise<void> {
  let again;
  try {
    again = await sanitizeIssueReport(report, options);
  } catch (error) {
    const problems = (error as { problems?: string[] }).problems;
    throw new IssueSubmitRefused(problems?.length ? problems : [String((error as Error).message || error)]);
  }
  if (again.replaced.length) {
    throw new IssueSubmitRefused([`It still contains details that should be placeholders (${again.replaced.join(", ")}).`]);
  }
}

// Trims the field text, not the rendered body, so every fence stays closed.
function trimToFit(title: string, report: IssueReport): string {
  const sections = submissionSections(report);
  let total = 0;
  for (const [, text] of sections) total += text.length;
  const render = (budget: number) => renderBody(report, cutSections(sections, budget), { note: TRIMMED_NOTE });
  let low = 0;
  let high = total;
  // largest text budget whose encoded link still fits
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (newIssueUrl(title, render(mid)).length <= MAX_SUBMIT_URL_LENGTH) low = mid;
    else high = mid - 1;
  }
  return render(low);
}

function cutSections(sections: Section[], budget: number): Section[] {
  const out: Section[] = [];
  let left = budget;
  for (const [heading, text] of sections) {
    if (left <= 0) break;
    if (text.length <= left) {
      out.push([heading, text]);
      left -= text.length;
      continue;
    }
    let cut = text.slice(0, left);
    const lastBreak = cut.search(/\s\S*$/);
    if (lastBreak > 0 && lastBreak > cut.length - 200) cut = cut.slice(0, lastBreak);
    // never end on half of a surrogate pair; encodeURIComponent throws on it
    if (/[\ud800-\udbff]$/.test(cut)) cut = cut.slice(0, -1);
    cut = cut.trimEnd();
    if (cut) out.push([heading, cut]);
    break;
  }
  return out;
}

// Accepts only an existing issue on the fixed repository and returns its canonical form.
export function parseSubmittedIssueUrl(value: unknown): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error("Paste the GitHub issue URL, like https://github.com/sgateway/s-gw/issues/123.");
  }
  let parsed: URL;
  try {
    parsed = new URL(value.trim());
  } catch {
    throw new Error("That is not a URL. Paste the GitHub issue URL, like https://github.com/sgateway/s-gw/issues/123.");
  }
  const match = parsed.pathname.match(/^\/([^/]+)\/([^/]+)\/issues\/([1-9]\d{0,9})\/?$/);
  const valid = parsed.protocol === "https:"
    && parsed.hostname === "github.com"
    && !parsed.port
    && !parsed.username
    && !parsed.password
    && match
    && match[1].toLowerCase() === ISSUE_SUBMIT_OWNER
    && match[2].toLowerCase() === ISSUE_SUBMIT_REPO;
  if (!valid || !match) {
    throw new Error("Only issue URLs on https://github.com/sgateway/s-gw/issues/ are accepted.");
  }
  return `https://github.com/${ISSUE_SUBMIT_OWNER}/${ISSUE_SUBMIT_REPO}/issues/${match[3]}`;
}

function unique(items: string[]): string[] {
  return [...new Set(items)];
}
