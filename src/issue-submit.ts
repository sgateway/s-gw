import {
  escapeMarkdownText,
  outgoingTextProblems,
  sanitizeIssueReport,
  type IssueReport,
  type SanitizeOptions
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

export function submissionBody(report: IssueReport, options: { escape?: boolean } = {}): string {
  const shown = options.escape === false ? (text: string) => text : escapeMarkdownText;
  const sections: Array<[string, string | undefined]> = [
    [report.kind === "fix" ? "What happened" : "What is missing", report.whatHappened],
    ["Steps to reproduce", report.stepsToReproduce],
    ["Expected", report.expected],
    ["Actual", report.actual],
    ["What was tried", report.tried]
  ];
  const parts: string[] = [];
  for (const [heading, text] of sections) {
    if (!text) continue;
    parts.push(`### ${heading}\n\n${shown(text)}`);
  }
  return `${parts.join("\n\n")}\n\n${submissionFooter(report)}\n`;
}

function submissionFooter(report: Pick<IssueReport, "sgwVersion" | "osFamily">): string {
  return `---\nFiled from s-gw ${report.sgwVersion} on ${report.osFamily}`;
}

export function newIssueUrl(title: string, body: string): string {
  return `${ISSUE_SUBMIT_NEW_URL}?title=${encodeURIComponent(title)}&body=${encodeURIComponent(body)}`;
}

export async function buildIssueSubmission(report: IssueReport, options: SanitizeOptions = {}): Promise<IssueSubmission> {
  await assertStillClean(report, options);

  // GitHub titles are plain text, so only the body needs escaping. The guard checks the
  // unescaped text, which is what it was written for; escaping only adds backslashes.
  const title = submissionTitle(report);
  const problems = [
    ...await outgoingTextProblems(title, options),
    ...await outgoingTextProblems(submissionBody(report, { escape: false }), options)
  ];
  if (problems.length) throw new IssueSubmitRefused(unique(problems));
  const fullBody = submissionBody(report);

  let body = fullBody;
  let trimmed = false;
  if (newIssueUrl(title, body).length > MAX_SUBMIT_URL_LENGTH) {
    body = trimToFit(title, report, fullBody);
    trimmed = true;
  }
  const url = newIssueUrl(title, body);
  if (url.length > MAX_SUBMIT_URL_LENGTH) {
    throw new IssueSubmitRefused(["The title is too long for a GitHub link."]);
  }
  return { title, body, fullBody, url, trimmed, warning: PUBLIC_WARNING };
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

function trimToFit(title: string, report: IssueReport, fullBody: string): string {
  const tail = `\n\n${TRIMMED_NOTE}\n\n${submissionFooter(report)}\n`;
  const content = fullBody.slice(0, fullBody.lastIndexOf("\n\n---\n"));
  let low = 0;
  let high = content.length;
  // largest prefix whose encoded link still fits
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (newIssueUrl(title, `${content.slice(0, mid)}${tail}`).length <= MAX_SUBMIT_URL_LENGTH) low = mid;
    else high = mid - 1;
  }
  let cut = content.slice(0, low);
  const lastBreak = cut.search(/\s\S*$/);
  if (lastBreak > cut.length - 200 && lastBreak > 0) cut = cut.slice(0, lastBreak);
  return `${cut.trimEnd()}${tail}`;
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
