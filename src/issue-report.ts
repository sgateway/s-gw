import os from "node:os";
import { scanText } from "./scanner.js";

// s-gw issues: local fix and feature requests that agents file instead of working around s-gw.
// Nothing here talks to the network. The guard below is the real privacy boundary:
// the instruction text tells agents what to leave out, this code refuses what slipped through.

export type IssueReportKind = "fix" | "feature";
export type IssueReportStatus = "open" | "submitted" | "done" | "dismissed";

export const ISSUE_REPORT_KINDS: IssueReportKind[] = ["fix", "feature"];
export const ISSUE_REPORT_STATUSES: IssueReportStatus[] = ["open", "submitted", "done", "dismissed"];

// Same paragraph on every surface (MCP instructions, tool description, skill, README).
export const ISSUE_REPORT_GUIDANCE =
  "If you hit a problem or a missing capability with credentials or s-gw, file an s-gw issue with sgw_report_issue as a fix or feature request. " +
  "Describe the issue and the steps to reproduce in plain words. " +
  "Never include secret values, code, file contents, personal data, hostnames or paths. " +
  "Do not work around s-gw to get past the problem.";

export interface IssueReportInput {
  kind: string;
  title: string;
  whatHappened: string;
  stepsToReproduce: string;
  expected: string;
  actual: string;
  tried?: string;
}

export interface IssueReportText {
  kind: IssueReportKind;
  title: string;
  whatHappened: string;
  stepsToReproduce: string;
  expected: string;
  actual: string;
  tried?: string;
}

export interface IssueReport extends IssueReportText {
  id: string;
  status: IssueReportStatus;
  agentName: string;
  sgwVersion: string;
  osFamily: string;
  createdAt: string;
  updatedAt: string;
  lastReportedAt: string;
  repeatCount: number;
  // set by a person from the console, never by an agent
  submittedAt?: string;
  issueUrl?: string;
}

type TextField = Exclude<keyof IssueReportText, "kind">;

const FIELD_LIMITS: Record<TextField, number> = {
  title: 120,
  whatHappened: 2000,
  stepsToReproduce: 2000,
  expected: 1000,
  actual: 1000,
  tried: 1000
};

const REQUIRED_FIELDS: TextField[] = ["title", "whatHappened", "stepsToReproduce", "expected", "actual"];

export class IssueReportRejected extends Error {
  constructor(readonly problems: string[]) {
    super(`Report not saved. Rewrite it and file it again: ${problems.join(" ")}`);
    this.name = "IssueReportRejected";
  }
}

export interface SanitizeOptions {
  // Matches an exact stored secret value. Catches a real credential that has no well-known shape.
  isStoredSecret?: (value: string) => boolean;
  homeDir?: string;
  username?: string;
}

export interface SanitizedIssueReport {
  report: IssueReportText;
  replaced: string[];
}

export async function sanitizeIssueReport(input: IssueReportInput, options: SanitizeOptions = {}): Promise<SanitizedIssueReport> {
  const problems: string[] = [];
  const kind = String(input?.kind ?? "").trim().toLowerCase();
  if (!ISSUE_REPORT_KINDS.includes(kind as IssueReportKind)) {
    problems.push("kind must be fix or feature.");
  }

  const raw: Partial<Record<TextField, string>> = {};
  for (const field of Object.keys(FIELD_LIMITS) as TextField[]) {
    const value = (input as unknown as Record<string, unknown>)?.[field];
    if (value === undefined || value === null) continue;
    if (typeof value !== "string") {
      problems.push(`${field} must be text.`);
      continue;
    }
    const text = normalizeText(value);
    if (text) raw[field] = text;
  }

  for (const field of REQUIRED_FIELDS) {
    if (!raw[field]) problems.push(`${field} is required.`);
  }
  if (raw.title && raw.title.includes("\n")) {
    problems.push("title must be one line.");
  }

  // Handle IDs are fine to mention and are swapped for a placeholder, so they must not trip the scanner.
  const replaced = new Set<string>();
  for (const [field, text] of Object.entries(raw) as Array<[TextField, string]>) {
    raw[field] = replaceHandles(text, replaced);
  }

  for (const [field, text] of Object.entries(raw) as Array<[TextField, string]>) {
    problems.push(...await fieldProblems(field, text, options));
  }

  if (problems.length) throw new IssueReportRejected(problems);

  const out: Partial<Record<TextField, string>> = {};
  for (const [field, text] of Object.entries(raw) as Array<[TextField, string]>) {
    out[field] = replacePrivateDetails(text, replaced, options);
  }

  // Placeholders can grow the text, so check the caps again on what is actually stored.
  const late: string[] = [];
  for (const [field, text] of Object.entries(out) as Array<[TextField, string]>) {
    if (text.length > FIELD_LIMITS[field]) {
      late.push(`${field} is longer than ${FIELD_LIMITS[field]} characters. Shorten it.`);
    }
  }
  if (late.length) throw new IssueReportRejected(late);

  const report: IssueReportText = {
    kind: kind as IssueReportKind,
    title: out.title!,
    whatHappened: out.whatHappened!,
    stepsToReproduce: out.stepsToReproduce!,
    expected: out.expected!,
    actual: out.actual!
  };
  if (out.tried) report.tried = out.tried;
  return { report, replaced: [...replaced].sort() };
}

function normalizeText(value: string): string {
  return value
    .replace(/\r\n?/g, "\n")
    // control characters make a report hard to review; keep tabs and newlines
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .split("\n")
    .map((line) => line.replace(/\s+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

async function fieldProblems(field: TextField, text: string, options: SanitizeOptions): Promise<string[]> {
  const problems: string[] = [];

  if (text.length > FIELD_LIMITS[field]) {
    problems.push(`${field} is longer than ${FIELD_LIMITS[field]} characters. Shorten it.`);
  }

  const secretKinds = await secretShapes(text);
  for (const label of secretKinds) {
    problems.push(`${field} contains something that looks like a ${label}. Remove the value and describe it in words.`);
  }

  if (/-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|KEY BLOCK)-----/.test(text) || /\bPuTTY-User-Key-File-\d/.test(text)) {
    if (!secretKinds.includes("private key block")) {
      problems.push(`${field} contains private key material. Remove it.`);
    }
  }

  if (options.isStoredSecret && containsStoredSecret(text, options.isStoredSecret)) {
    problems.push(`${field} contains a value that matches a credential stored in s-gw. Remove it.`);
  }

  if (!secretKinds.length && hasTokenShape(text)) {
    problems.push(`${field} contains a long random-looking string that may be a token or key. Remove it or describe it in words.`);
  }

  if (/(^|\n)\s*(```|~~~)/.test(text)) {
    problems.push(`${field} contains a fenced code block. Describe the problem in words instead of pasting code.`);
  } else if (codeLineCount(text) >= 2) {
    problems.push(`${field} looks like it contains code. Describe what the code does in words instead.`);
  }

  if (stackFrameCount(text) > 2) {
    problems.push(`${field} contains a stack trace. Keep only the one-line error message.`);
  }

  return problems;
}

async function secretShapes(text: string): Promise<string[]> {
  const result = await scanText(text, () => "s-gw:report:check");
  const labels: string[] = [];
  for (const finding of result.findings) {
    if (!labels.includes(finding.label)) labels.push(finding.label);
  }
  return labels;
}

function containsStoredSecret(text: string, isStoredSecret: (value: string) => boolean): boolean {
  const words = text.split(/[\s"'`<>()[\]{},;]+/);
  for (const word of words) {
    if (word.length < 8) continue;
    if (isStoredSecret(word)) return true;
    // a value glued to a label, as in KEY=value or token:value
    const tail = word.replace(/^[^=:]*[=:]/, "");
    if (tail !== word && tail.length >= 8 && isStoredSecret(tail)) return true;
  }
  return false;
}

function hasTokenShape(text: string): boolean {
  // URLs are rewritten to scheme://<url> later, so whatever they carry is dropped anyway
  const stripped = text.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, " ");
  const candidates = stripped.match(/[A-Za-z0-9+/_=-]{32,}/g) || [];
  for (const candidate of candidates) {
    const core = candidate.replace(/=+$/, "");
    // plain lowercase hex is a commit or a digest, not a credential
    if (/^[0-9a-f]+$/.test(core)) continue;
    const hasDigit = /\d/.test(core);
    const hasLower = /[a-z]/.test(core);
    const hasUpper = /[A-Z]/.test(core);
    if (hasDigit && hasLower && hasUpper) return true;
    if (hasDigit && (hasLower || hasUpper) && core.length >= 40) return true;
  }
  return false;
}

const CODE_LINE_PATTERNS = [
  /^\s*(import|export|from)\s+\S+/,
  /^\s*(const|let|var|function|class|def|fn|func|pub|public|private|async function|interface|type)\s+[A-Za-z_$][\w$]*\s*[=({<:]/,
  /^\s*(if|for|while|switch|try|catch)\s*\(.*\)\s*\{?\s*$/,
  /^\s*return\b.*;\s*$/,
  /^\s*#include\s*[<"]/,
  /^\s*[\w$.[\]]+\s*(=|\+=|-=)\s*.+;\s*$/,
  /^\s*[\w$.]+\(.*\)\s*;\s*$/,
  /^\s*[{}]\s*;?\s*$/,
  /=>\s*\{\s*$/,
  /^\s*<\/?[a-zA-Z][\w-]*(\s[^>]*)?>\s*$/,
  /^\s*"[\w-]+"\s*:\s*.+,?\s*$/
];

function codeLineCount(text: string): number {
  let count = 0;
  for (const line of text.split("\n")) {
    if (CODE_LINE_PATTERNS.some((pattern) => pattern.test(line))) count += 1;
  }
  return count;
}

function stackFrameCount(text: string): number {
  let count = 0;
  for (const line of text.split("\n")) {
    if (/^\s*at\s+.+[:(]\d+(:\d+)?\)?\s*$/.test(line)) count += 1;
    else if (/^\s*File ".+", line \d+/.test(line)) count += 1;
    else if (/^\s*Traceback \(most recent call last\)/.test(line)) count += 1;
    else if (/^\s*\d+:\s+0x[0-9a-f]+\s/.test(line)) count += 1;
    else if (/^\s+[\w$.<>]+\.[\w$<>]+\([\w$.]+\.(java|kt|scala):\d+\)/.test(line)) count += 1;
  }
  return count;
}

const COMMON_TLDS = new Set([
  "com", "net", "org", "io", "dev", "ai", "co", "us", "uk", "de", "fr", "jp", "cn", "ca", "au", "in", "nl",
  "eu", "ch", "se", "no", "es", "it", "br", "ru", "kr", "info", "biz", "me", "xyz", "tech", "cloud", "site", "online",
  "gov", "edu", "mil", "int", "internal", "local", "lan", "corp", "home", "intranet", "example", "invalid"
]);

// a name with three or more labels is a hostname unless it ends like a file
const FILE_EXTENSIONS = new Set([
  "md", "ts", "tsx", "js", "jsx", "mjs", "cjs", "json", "jsonc", "yml", "yaml", "toml", "txt", "log", "py", "rb", "rs",
  "go", "sh", "zsh", "ps1", "bat", "cmd", "exe", "dll", "so", "dylib", "app", "plist", "html", "css", "csv", "xml",
  "lock", "tgz", "gz", "zip", "tar", "pem", "key", "crt", "cer", "pub", "env", "cfg", "conf", "ini", "swift", "java",
  "kt", "c", "h", "cpp", "hpp", "cs", "php", "sql", "db", "sqlite", "png", "jpg", "svg", "pdf", "map", "d", "test", "spec"
]);

function replaceHandles(text: string, replaced: Set<string>): string {
  let out = text;
  for (const pattern of [/<<SGW_SECRET:[^>\s]+>>/g, /(?<![\w-])s-gw:[a-z0-9-]+:[A-Za-z0-9_-]+/g]) {
    out = out.replace(pattern, () => {
      replaced.add("handle");
      return "<handle>";
    });
  }
  return out;
}

function replacePrivateDetails(text: string, replaced: Set<string>, options: SanitizeOptions): string {
  let out = text;
  const swap = (pattern: RegExp, label: string, replacement: string | ((...match: string[]) => string)) => {
    out = out.replace(pattern, (...args: unknown[]) => {
      replaced.add(label);
      if (typeof replacement === "string") return replacement;
      return replacement(...(args.filter((arg) => typeof arg === "string") as string[]));
    });
  };

  swap(/\b([a-z][a-z0-9+.-]{1,15}):\/\/(?!<url>)(?:[^\s<>"'`)\]]*[^\s<>"'`)\].,;:!?])?/gi, "url", (_match, scheme) => `${scheme.toLowerCase()}://<url>`);
  swap(/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g, "email", "<email>");
  swap(/(^|[^\w@/])@([A-Za-z0-9][A-Za-z0-9-]{1,38})(?![\w/-])/g, "mention", (_match, lead) => `${lead}<user>`);
  swap(/\b[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/\s]+/gi, "home path", "~");
  swap(/(?<![\w.-])\/(?:Users|home)\/[^/\s]+/g, "home path", "~");
  swap(/(?<![\w.-])\/root(?=\/|\s|$)/g, "home path", "~");
  if (options.homeDir && options.homeDir.length > 3) {
    out = replaceLiteral(out, options.homeDir, "~", replaced, "home path");
  }
  swap(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g, "ip address", "<ip>");
  swap(/(?<![\w:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![\w:])/gi, "ip address", "<ip>");
  swap(/(?<![\w:])(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![\w:])/gi, "ip address", (match) => (
    /[0-9a-f]/i.test(match) ? "<ip>" : match
  ));
  out = out.replace(/(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?::\d{1,5})?(?![\w-]|\.[a-z0-9])/gi, (match, host: string, tld: string) => {
    if (!looksLikeHostname(host, tld)) return match;
    replaced.add("hostname");
    return "<host>";
  });
  const username = options.username;
  if (username && username.length >= 3 && !/^(root|user|admin|runner)$/i.test(username)) {
    const escaped = username.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    swap(new RegExp(`(?<![\\w-])${escaped}(?![\\w-])`, "gi"), "username", "<user>");
  }
  return out;
}

function looksLikeHostname(host: string, tld: string): boolean {
  const lowerTld = tld.toLowerCase();
  const labels = host.split(".");
  if (FILE_EXTENSIONS.has(lowerTld) && !COMMON_TLDS.has(lowerTld)) return false;
  if (COMMON_TLDS.has(lowerTld)) {
    // "e.g" style abbreviations never get here (one-letter tld); "Node.co" style names are rare enough
    return labels.length >= 2 && labels[0].length >= 1;
  }
  return labels.length >= 3;
}

function replaceLiteral(text: string, literal: string, replacement: string, replaced: Set<string>, label: string): string {
  if (!text.includes(literal)) return text;
  replaced.add(label);
  return text.split(literal).join(replacement);
}

// Defence in depth for text about to leave the machine: the same refusals as filing,
// without the per-field length caps, plus a check that sanitizing again changes nothing.
export async function outgoingTextProblems(text: string, options: SanitizeOptions = {}): Promise<string[]> {
  const problems = (await fieldProblems("whatHappened", text, options))
    .filter((problem) => !problem.includes("is longer than"))
    .map((problem) => problem.replace(/^whatHappened /, "The text "));
  const again = replacePrivateDetails(replaceHandles(text, new Set()), new Set(), options);
  if (again !== text) problems.push("The text still contains details that would be replaced with placeholders.");
  return problems;
}

export function osFamily(platform: NodeJS.Platform = process.platform): string {
  if (platform === "darwin") return "macOS";
  if (platform === "win32") return "Windows";
  if (platform === "linux") return "Linux";
  return "Other";
}

export function defaultSanitizeOptions(): Pick<SanitizeOptions, "homeDir" | "username"> {
  let username: string | undefined;
  try {
    username = os.userInfo().username;
  } catch {
    username = undefined;
  }
  return { homeDir: os.homedir(), username };
}

export function sameReportTitle(left: string, right: string): boolean {
  const norm = (value: string) => value.trim().toLowerCase().replace(/\s+/g, " ");
  return norm(left) === norm(right);
}

export function isValidStoredIssueReport(value: unknown): value is IssueReport {
  if (!value || typeof value !== "object") return false;
  const item = value as Record<string, unknown>;
  return typeof item.id === "string"
    && ISSUE_REPORT_KINDS.includes(item.kind as IssueReportKind)
    && ISSUE_REPORT_STATUSES.includes(item.status as IssueReportStatus)
    && typeof item.title === "string"
    && typeof item.createdAt === "string"
    && typeof item.repeatCount === "number";
}

// GitHub reads <url> or <host> as HTML and drops it, so keep placeholders visible.
export function escapeMarkdownText(text: string): string {
  return text.replace(/[<>]/g, (char) => `\\${char}`);
}

export function issueReportMarkdown(report: IssueReport): string {
  const kindLabel = report.kind === "fix" ? "Fix request" : "Feature request";
  const sections: Array<[string, string | undefined]> = [
    [report.kind === "fix" ? "What happened" : "What is missing", report.whatHappened],
    ["Steps to reproduce", report.stepsToReproduce],
    ["Expected", report.expected],
    ["Actual", report.actual],
    ["What was tried", report.tried]
  ];
  const lines = [`## ${kindLabel}: ${escapeMarkdownText(report.title)}`, ""];
  for (const [heading, body] of sections) {
    if (!body) continue;
    lines.push(`### ${heading}`, "", escapeMarkdownText(body), "");
  }
  lines.push(
    "### Environment",
    "",
    `- s-gw version: ${report.sgwVersion}`,
    `- OS: ${report.osFamily}`,
    `- Agent: ${report.agentName}`,
    `- First reported: ${report.createdAt}`
  );
  if (report.repeatCount > 1) {
    lines.push(`- Seen ${report.repeatCount} times, last at ${report.lastReportedAt}`);
  }
  return `${lines.join("\n")}\n`;
}

export function issueReportsMarkdown(reports: IssueReport[]): string {
  if (!reports.length) return "No issues.\n";
  return reports.map((report) => issueReportMarkdown(report)).join("\n---\n\n");
}
