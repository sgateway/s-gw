import { createHash } from "node:crypto";
import os from "node:os";
import { scanText } from "./scanner.js";

// s-gw issues: local fix and feature requests that agents file instead of working around s-gw.
// Nothing here talks to the network. The guard is best effort: it refuses and masks what it can
// recognize, and a person still reviews the exact text before anything leaves the machine.
// The rules match the s-gw.com intake; tests/fixtures/issue-guard-corpus.json pins the behaviour.

export type IssueReportKind = "fix" | "feature";
export type IssueReportStatus = "open" | "opened" | "submitted" | "done" | "dismissed";

export const ISSUE_REPORT_KINDS: IssueReportKind[] = ["fix", "feature"];
export const ISSUE_REPORT_STATUSES: IssueReportStatus[] = ["open", "opened", "submitted", "done", "dismissed"];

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
  // "pending" when the store was locked at filing, so stored values were not compared yet
  credentialCheck?: "pending";
  // where s-gw wrote its own placeholders at filing; only these are trusted on submit, and only
  // while sgwPlaceholderDigest still matches the saved text
  sgwPlaceholders?: PlaceholderOffsets;
  sgwPlaceholderDigest?: string;
  lastRepeatAuditAt?: string;
  // set by a person, never by an agent
  openedAt?: string;
  submittedAt?: string;
  issueUrl?: string;
}

export type TextField = Exclude<keyof IssueReportText, "kind">;

// Start offsets, per field, of placeholders s-gw wrote itself.
export type PlaceholderOffsets = Partial<Record<TextField, number[]>>;

export const TEXT_FIELDS: TextField[] = ["title", "whatHappened", "stepsToReproduce", "expected", "actual", "tried"];

const FIELD_LIMITS: Record<TextField, number> = {
  title: 120,
  whatHappened: 2000,
  stepsToReproduce: 2000,
  expected: 1000,
  actual: 1000,
  tried: 1000
};

const REQUIRED_FIELDS: TextField[] = ["title", "whatHappened", "stepsToReproduce", "expected", "actual"];

export type GuardCode =
  | "required" | "invalid_type" | "invalid_kind" | "multiline_title" | "too_long"
  | "secret" | "private_key" | "stored_secret" | "blob" | "fenced_code" | "code" | "stack_trace"
  | "quota" | "store_full" | "unchecked" | "not_clean";

export interface GuardProblem {
  // a field name, "all" for the fields read together, or "issue" for the record as a whole
  field: string;
  code: GuardCode;
  message: string;
}

export class IssueReportRejected extends Error {
  readonly problems: string[];

  constructor(readonly issues: GuardProblem[]) {
    super(`Issue not saved. Rewrite it and file it again: ${issues.map((item) => item.message).join(" ")}`);
    this.name = "IssueReportRejected";
    this.problems = issues.map((item) => item.message);
  }
}

export interface SanitizeOptions {
  // Decrypted stored credential values, compared in this process only. Absent when the store
  // is locked or a value could not be read; storedValuesUnavailable then says which.
  storedValues?: string[];
  storedValuesUnavailable?: "locked" | "unreadable";
  // Re-checking a saved record: the placeholders s-gw recorded writing when it was filed.
  // Anything else placeholder-shaped is text the agent typed and gets no exemption.
  trustedPlaceholders?: PlaceholderOffsets;
  homeDir?: string;
  username?: string;
}

export interface SanitizedIssueReport {
  report: IssueReportText;
  replaced: string[];
  // placeholders s-gw wrote, saved with the record so submit can tell them from typed ones
  placeholders: PlaceholderOffsets;
}

export async function sanitizeIssueReport(input: IssueReportInput, options: SanitizeOptions = {}): Promise<SanitizedIssueReport> {
  const problems: GuardProblem[] = [];
  const kind = String(input?.kind ?? "").trim().toLowerCase();
  if (!ISSUE_REPORT_KINDS.includes(kind as IssueReportKind)) {
    problems.push({ field: "kind", code: "invalid_kind", message: "kind must be fix or feature." });
  }

  const { raw, problems: shapeProblems } = normalizedFields(input);
  problems.push(...shapeProblems);
  if (problems.some((item) => item.code === "too_long")) throw new IssueReportRejected(problems);

  for (const field of REQUIRED_FIELDS) {
    if (!raw[field]) problems.push({ field, code: "required", message: `${field} is required.` });
  }
  if (raw.title && raw.title.includes("\n")) {
    problems.push({ field: "title", code: "multiline_title", message: "title must be one line." });
  }

  // Stored credential values go first, before s-gw writes any placeholder of its own, so a
  // placeholder the agent typed cannot shelter a value.
  const replaced = new Set<string>();
  const trusted: PlaceholderOffsets = {};
  const typed: PlaceholderOffsets = {};
  for (const field of TEXT_FIELDS) {
    if (!raw[field]) continue;
    trusted[field] = checkedOffsets(raw[field]!, options.trustedPlaceholders?.[field]);
    typed[field] = placeholderStarts(raw[field]!).filter((at) => !trusted[field]!.includes(at));
  }
  if (options.storedValues) {
    const matcher = storedMatcher(options.storedValues);
    // a value split across fields cannot be masked in place, so it is refused
    if (crossesFields(raw, matcher, trusted)) problems.push(storedProblem("all"));
    for (const field of TEXT_FIELDS) {
      if (!raw[field]) continue;
      const spans = storedSecretSpans(raw[field]!, matcher, trusted[field]!);
      if (!spans.length) continue;
      replaced.add("stored credential");
      typed[field] = typedAfterMasking(raw[field]!, typed[field]!, spans);
      raw[field] = maskSpans(raw[field]!, spans);
    }
  }
  const beforePasses = { ...raw };

  // Handle IDs are fine to mention and become a placeholder, so they must not trip the scanner.
  for (const field of TEXT_FIELDS) {
    if (raw[field]) raw[field] = replaceHandles(raw[field]!, replaced);
  }

  for (const field of TEXT_FIELDS) {
    if (raw[field]) problems.push(...await fieldProblems(field, raw[field]!, options, { lengthCap: FIELD_LIMITS[field] }));
  }

  // A secret split across fields only shows up when they are read together. Joining glues
  // words ("pending" + "Restarted"), so only the case-independent checks run here.
  const together = TEXT_FIELDS.map((field) => raw[field] || "").join("");
  for (const problem of await valueProblems("all", together, options, { caseChecks: false })) {
    if (!problems.some((item) => item.code === problem.code)) problems.push(problem);
  }

  if (problems.length) throw new IssueReportRejected(problems);

  const out: Partial<Record<TextField, string>> = {};
  for (const field of TEXT_FIELDS) {
    if (raw[field]) out[field] = replacePrivateDetails(raw[field]!, replaced, options);
  }

  // Placeholders can grow the text, so check the caps again on what is actually stored.
  const late: GuardProblem[] = [];
  for (const field of TEXT_FIELDS) {
    const text = out[field];
    if (text && text.length > FIELD_LIMITS[field]) late.push(tooLong(field, FIELD_LIMITS[field]));
  }
  if (late.length) throw new IssueReportRejected(late);

  const placeholders: PlaceholderOffsets = {};
  for (const field of TEXT_FIELDS) {
    if (!out[field]) continue;
    const own = ownPlaceholders(out[field]!, beforePasses[field]!, typed[field]!, options);
    if (own.length) placeholders[field] = own;
  }

  const report: IssueReportText = {
    kind: kind as IssueReportKind,
    title: out.title!,
    whatHappened: out.whatHappened!,
    stepsToReproduce: out.stepsToReproduce!,
    expected: out.expected!,
    actual: out.actual!
  };
  if (out.tried) report.tried = out.tried;
  return { report, replaced: [...replaced].sort(), placeholders };
}

// Caps run on the raw and the normalized text before anything else, including reading stored
// credentials, so oversized input costs nothing.
function normalizedFields(input: IssueReportInput): { raw: Partial<Record<TextField, string>>; problems: GuardProblem[] } {
  const raw: Partial<Record<TextField, string>> = {};
  const problems: GuardProblem[] = [];
  for (const field of TEXT_FIELDS) {
    const value = (input as unknown as Record<string, unknown>)?.[field];
    if (value === undefined || value === null) continue;
    if (typeof value !== "string") {
      problems.push({ field, code: "invalid_type", message: `${field} must be text.` });
      continue;
    }
    if (value.length > FIELD_LIMITS[field]) {
      problems.push(tooLong(field, FIELD_LIMITS[field]));
      continue;
    }
    const text = normalizeText(value);
    if (text.length > FIELD_LIMITS[field]) {
      problems.push(tooLong(field, FIELD_LIMITS[field]));
      continue;
    }
    if (text) raw[field] = text;
  }
  return { raw, problems };
}

// For callers that must refuse oversized input before acquiring stored values.
export function assertIssueInputWithinCaps(input: IssueReportInput): void {
  const tooLongProblems = normalizedFields(input).problems.filter((item) => item.code === "too_long");
  if (tooLongProblems.length) throw new IssueReportRejected(tooLongProblems);
}

// Rule 1: compatibility forms and invisible characters are folded away before any check,
// so "api\u200b.example.com" is checked, stored and sent as "api.example.com".
const INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]/g;

export function normalizeText(value: string): string {
  return characterForm(value)
    .split("\n")
    .map((line) => line.replace(/\s+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

// The per-character part of normalizeText: no trimming and no folding of blank lines.
function characterForm(value: string): string {
  return value
    .normalize("NFKC")
    .replace(INVISIBLE, "")
    // a lone surrogate cannot be encoded into a link later
    .replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "")
    .replace(/\r\n?/g, "\n")
    // control characters make a report hard to review; keep tabs and newlines
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
}

function tooLong(field: string, cap: number): GuardProblem {
  return { field, code: "too_long", message: `${field} is longer than ${cap} characters. Shorten it.` };
}

async function fieldProblems(field: string, text: string, options: SanitizeOptions, limits: { lengthCap?: number }): Promise<GuardProblem[]> {
  const problems: GuardProblem[] = [];
  if (limits.lengthCap && text.length > limits.lengthCap) problems.push(tooLong(field, limits.lengthCap));
  problems.push(...await valueProblems(field, text, options, { caseChecks: true }));

  if (/(^|\n)\s*(```|~~~)/.test(text)) {
    problems.push({ field, code: "fenced_code", message: `${field} contains a fenced code block. Describe the problem in words instead of pasting code.` });
  } else {
    const reason = firstCodeReason(text);
    if (reason) {
      problems.push({ field, code: "code", message: `${field} looks like it contains code (${reason}). Describe it in plain words instead.` });
    }
  }

  if (stackFrameCount(text) > 2) {
    problems.push({ field, code: "stack_trace", message: `${field} contains a stack trace. Keep only the one-line error message.` });
  }
  return problems;
}

// Checks that also run on all fields read together (with caseChecks off).
async function valueProblems(field: string, text: string, options: SanitizeOptions, blobOptions: { caseChecks: boolean }): Promise<GuardProblem[]> {
  const problems: GuardProblem[] = [];
  const secretKinds = await secretShapes(text);
  for (const label of secretKinds) {
    problems.push({ field, code: "secret", message: `${fieldLabel(field)} contains something that looks like a ${label}. Remove the value and describe it in words.` });
  }

  if (/-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|KEY BLOCK)-----/.test(text) || /\bPuTTY-User-Key-File-\d/.test(text)) {
    if (!secretKinds.includes("private key block")) {
      problems.push({ field, code: "private_key", message: `${fieldLabel(field)} contains private key material. Remove it.` });
    }
  }

  if (!secretKinds.length) {
    const blob = opaqueBlobKind(text, blobOptions.caseChecks);
    if (blob) {
      problems.push({ field, code: "blob", message: `${fieldLabel(field)} contains ${blob} that may be a token, key or encoded data. Remove it or describe it in words.` });
    }
  }
  return problems;
}

function fieldLabel(field: string): string {
  return field === "all" ? "The fields read together" : field;
}

async function secretShapes(text: string): Promise<string[]> {
  const result = await scanText(text, () => "s-gw:report:check");
  const labels: string[] = [];
  for (const finding of result.findings) {
    if (!labels.includes(finding.label)) labels.push(finding.label);
  }
  return labels;
}

function storedProblem(field: string): GuardProblem {
  return { field, code: "stored_secret", message: `${fieldLabel(field)} contains a value that matches a credential stored in s-gw. Remove it.` };
}

// Rule 7. Stored values are compared in this process, the same way command output is redacted.
// Both sides go through the same normalization as report text, then are compared decomposed
// (NFKD), so trimming or a combining mark at either edge cannot leave part of a value readable.
// A value is matched in two forms: normalized like a report field, and with only the
// per-character part applied, spaces and line breaks at its edges kept. A form of 3 characters
// or more matches at any position, inside words and across spaces, at any length. So " a " is
// matched as " a " while "a" alone is not; values of 1 or 2 characters are not matched, they
// would mask ordinary text. One Aho-Corasick pass finds them all, so the work grows with report
// size plus the total length of the stored values, never with how often they overlap.
// Reports are capped first.
const STORED_MIN_LENGTH = 3;
const PLACEHOLDER = /<(?:credential|path|host|url|email|user|ip|handle|package)>/g;

interface StoredMatcher {
  next: Array<Map<number, number>>;
  fail: number[];
  // length of the longest stored value that ends at this node, 0 when none
  longest: number[];
}

const matcherCache = new WeakMap<string[], StoredMatcher>();

function storedForms(value: string): string[] {
  const forms: string[] = [];
  for (const form of [normalizeText(value), characterForm(value)]) {
    if ([...form].length >= STORED_MIN_LENGTH && !forms.includes(form)) forms.push(form);
  }
  return forms;
}

function storedMatcher(values: string[]): StoredMatcher {
  const cached = matcherCache.get(values);
  if (cached) return cached;
  const next: Array<Map<number, number>> = [new Map()];
  const depth: number[] = [0];
  const terminal: boolean[] = [false];
  const addForm = (form: string) => {
    const units = form.normalize("NFKD");
    let node = 0;
    for (let i = 0; i < units.length; i += 1) {
      const code = units.charCodeAt(i);
      let child = next[node].get(code);
      if (child === undefined) {
        child = next.length;
        next.push(new Map());
        depth.push(depth[node] + 1);
        terminal.push(false);
        next[node].set(code, child);
      }
      node = child;
    }
    terminal[node] = true;
  };
  for (const value of values) {
    if (typeof value !== "string") continue;
    for (const form of storedForms(value)) addForm(form);
  }

  const fail = new Array<number>(next.length).fill(0);
  const longest = new Array<number>(next.length).fill(0);
  const queue: number[] = [];
  for (const child of next[0].values()) queue.push(child);
  for (let head = 0; head < queue.length; head += 1) {
    const node = queue[head];
    longest[node] = terminal[node] ? depth[node] : longest[fail[node]];
    for (const [code, child] of next[node]) {
      let probe = fail[node];
      while (probe && !next[probe].has(code)) probe = fail[probe];
      const target = next[probe].get(code);
      fail[child] = target !== undefined && target !== child ? target : 0;
      queue.push(child);
    }
  }
  const matcher = { next, fail, longest };
  matcherCache.set(values, matcher);
  return matcher;
}

// trusted: start offsets of placeholders s-gw wrote itself (already checked by checkedOffsets)
function storedSecretSpans(text: string, matcher: StoredMatcher, trusted: number[]): Array<[number, number]> {
  if (matcher.next.length === 1) return [];
  // decomposed units, each remembering the original character it came from
  const from: number[] = [];
  const to: number[] = [];
  let units = "";
  let at = 0;
  for (const char of text) {
    const parts = char.normalize("NFKD");
    for (let k = 0; k < parts.length; k += 1) {
      from.push(at);
      to.push(at + char.length);
    }
    units += parts;
    at += char.length;
  }

  const tokenEnd = new Int32Array(text.length + 1);
  for (const start of trusted) {
    const length = placeholderLengthAt(text, start);
    for (let i = start; i < start + length; i += 1) tokenEnd[i] = start + length;
  }

  // furthest match end for each start; every shorter match ending at the same place lies inside
  const reach = new Int32Array(text.length + 1);
  let node = 0;
  for (let j = 0; j < units.length; j += 1) {
    const code = units.charCodeAt(j);
    while (node && !matcher.next[node].has(code)) node = matcher.fail[node];
    node = matcher.next[node].get(code) ?? 0;
    const length = matcher.longest[node];
    if (!length) continue;
    const start = from[j - length + 1];
    const end = to[j];
    if (tokenEnd[start] > 0 && end <= tokenEnd[start]) continue;
    if (end > reach[start]) reach[start] = end;
  }

  const spans: Array<[number, number]> = [];
  let open = -1;
  let close = -1;
  for (let i = 0; i < text.length; i += 1) {
    if (!reach[i]) continue;
    if (i < close) {
      if (reach[i] > close) close = reach[i];
      continue;
    }
    if (open !== -1) spans.push([open, close]);
    open = i;
    close = reach[i];
  }
  if (open !== -1) spans.push([open, close]);
  return spans;
}

function crossesFields(raw: Partial<Record<TextField, string>>, matcher: StoredMatcher, trusted: PlaceholderOffsets): boolean {
  const bounds: number[] = [];
  const shifted: number[] = [];
  let together = "";
  for (const field of TEXT_FIELDS) {
    for (const at of trusted[field] || []) shifted.push(together.length + at);
    together += raw[field] || "";
    bounds.push(together.length);
  }
  for (const [start, end] of storedSecretSpans(together, matcher, shifted)) {
    for (const edge of bounds) {
      if (start < edge && end > edge) return true;
    }
  }
  return false;
}

function maskSpans(text: string, spans: Array<[number, number]>): string {
  let out = text;
  for (let k = spans.length - 1; k >= 0; k -= 1) {
    const [start, end] = spans[k];
    out = `${out.slice(0, start)}<credential>${out.slice(end)}`;
  }
  return out;
}

// Placeholder provenance. s-gw trusts a placeholder on submit only when it wrote it, so the
// record keeps where those are. A placeholder the agent typed stays plain text forever, even
// when the store was locked at filing and the comparison only runs on submit.

function placeholderLengthAt(text: string, at: number): number {
  const sticky = new RegExp(PLACEHOLDER.source, "y");
  sticky.lastIndex = at;
  const match = sticky.exec(text);
  return match ? match[0].length : 0;
}

function placeholderStarts(text: string): number[] {
  const starts: number[] = [];
  for (const match of text.matchAll(PLACEHOLDER)) starts.push(match.index ?? 0);
  return starts;
}

// Keeps only offsets that point at a placeholder. This is a shape check, not proof that s-gw
// wrote it; placeholderDigest binds the offsets to the saved text.
export function checkedOffsets(text: string, offsets: unknown): number[] {
  if (!Array.isArray(offsets)) return [];
  const kept: number[] = [];
  for (const at of offsets) {
    if (!Number.isInteger(at) || at < 0 || kept.includes(at)) continue;
    if (placeholderLengthAt(text, at)) kept.push(at);
  }
  return kept;
}

// Binds the recorded offsets to the exact saved text of every field and to the placeholder
// spelled at each offset. A stale list, an edited field or a different placeholder at the same
// position no longer matches, and submit then trusts no placeholder in the issue. It is a plain
// hash, not a key: anyone who can rewrite the s-gw store under the same OS account can
// recompute it, which the threat model leaves out of scope.
export function placeholderDigest(report: Partial<Record<TextField, string>>, offsets: PlaceholderOffsets): string {
  const material: unknown[] = [];
  for (const field of TEXT_FIELDS) {
    const text = typeof report[field] === "string" ? report[field]! : "";
    const marks: Array<[number, string]> = [];
    const list = offsets[field];
    if (Array.isArray(list)) {
      for (const at of list) {
        const length = Number.isInteger(at) ? placeholderLengthAt(text, at) : 0;
        marks.push([Number(at), text.slice(at, at + length)]);
      }
    }
    material.push([field, text, marks]);
  }
  return createHash("sha256").update(JSON.stringify(["s-gw issue placeholders v1", material])).digest("hex");
}

// Typed placeholders after stored masking: ones a span touched are gone, the rest move.
function typedAfterMasking(text: string, typed: number[], spans: Array<[number, number]>): number[] {
  const out: number[] = [];
  for (const at of typed) {
    const length = placeholderLengthAt(text, at);
    let shift = 0;
    let hit = false;
    for (const [start, end] of spans) {
      if (end <= at) shift += "<credential>".length - (end - start);
      else if (start < at + length) hit = true;
    }
    if (!hit) out.push(at + shift);
  }
  return out;
}

// Placeholders in the final text that s-gw wrote. The handle and detail passes are replayed with
// every typed placeholder swapped for a same-length marker; wherever the marker survives, that
// placeholder was typed. If the replay differs anywhere else, nothing in the field is trusted.
const MARK = "\u0001";

function ownPlaceholders(final: string, beforePasses: string, typed: number[], options: SanitizeOptions): number[] {
  if (!typed.length) return placeholderStarts(final);
  let marked = beforePasses;
  for (const at of typed) {
    const length = placeholderLengthAt(marked, at);
    if (!length) return [];
    marked = `${marked.slice(0, at)}<${MARK.repeat(length - 2)}>${marked.slice(at + length)}`;
  }
  const replay = replacePrivateDetails(replaceHandles(marked, new Set()), new Set(), options);
  if (replay.length !== final.length) return [];
  for (let i = 0; i < final.length; i += 1) {
    if (replay[i] !== final[i] && !(replay[i] === MARK && /[a-z]/.test(final[i]))) return [];
  }
  return placeholderStarts(final).filter((at) => replay[at + 1] !== MARK);
}

// Rule 3. URLs, emails, accounts and absolute paths are masked whole later, so what they carry
// never leaves; skip them here so a path is masked rather than refused.
function opaqueBlobKind(text: string, caseChecks: boolean): string | undefined {
  const stripped = text
    .replace(/\b[a-z][a-z0-9+.-]{1,15}:\/\/\S*/gi, " ")
    .replace(/(^|[^\w:/])\/\/[^\s/]\S*/g, " ")
    .replace(ACCOUNT, " ")
    .replace(/(?<![\w.@/-])(?:[a-z0-9-]+\.)+[a-z]{2,63}[/?#]\S*/gi, " ")
    .replace(UNIX_PATH, " ")
    .replace(WINDOWS_PATH, " ")
    .replace(UNC_PATH, " ");

  if (/(?<![0-9A-Za-z])[0-9A-Fa-f]{16,}(?![0-9A-Za-z])/.test(stripped)) return "a long hex string";
  for (const run of stripped.match(/[A-Za-z0-9_-]{20,}/g) || []) {
    if (/[A-Za-z]/.test(run) && /\d/.test(run)) return "a long string of mixed letters and digits";
  }
  for (const run of stripped.match(/[A-Za-z0-9+/]+={0,2}/g) || []) {
    if (run.length < 16) continue;
    if (/[\d+/=]/.test(run)) return "a base64-like string";
    if (!caseChecks) continue;
    if (mixedCase(run)) return "a base64-like string";
    if (run.length >= 32) return "a very long run of letters";
  }
  if (caseChecks && KEY_GROUPS.test(stripped)) return "a key-like group of short segments";
  return undefined;
}

// "Internationalization" is one word, not random case; only a capital past the first letter counts.
function mixedCase(run: string): boolean {
  if (!/[a-z]/.test(run) || !/[A-Z]/.test(run)) return false;
  return !/^[A-Z][a-z]+$/.test(run);
}

// abc-def-ghi-jkl and similar recovery-code shapes: 4 or more segments of 3 to 8 characters.
const KEY_GROUPS = /(?<![A-Za-z0-9_-])[A-Za-z0-9]{3,8}(?:[-_][A-Za-z0-9]{3,8}){3,}(?![A-Za-z0-9_-])/;

// Rule 5. One code-looking line is enough. A plain s-gw CLI invocation is allowed in steps.
const CODE_RULES: Array<[RegExp, string]> = [
  [/;\s*$/, "statement terminator"],
  [/[{}]/, "braces"],
  [/=>|->/, "arrow"],
  [/[\w\])$]\s*=\s*[^=\s][^=]*?[\w\])$'"]\s*=\s*[^=\s]/, "assignment chain"],
  [/^\s*(?:(?:export|const|let|var|local|set)\s+)?[A-Za-z_$][\w$.]*(?:\[[^\]]*\])?\s*(?:[+\-*/]?=|:=)(?!=)\s*\S/, "assignment"],
  [/\$\(|\$\{|`[^`]+`/, "shell substitution or inline command"],
  [/^\s*(?:import|export)\s+\S|^\s*from\s+\S+\s+import\b|\brequire\s*\(/, "import or require"],
  [/\b(?:function|def|fn|func)\s+[A-Za-z_$][\w$]*\s*\(|^\s*(?:class|interface|struct|enum)\s+[A-Z]\w*|^\s*(?:public|private|protected|static|async)\s+\w/, "function or type definition"],
  [/^\s*#include\s*[<"]|^\s*#!\//, "preprocessor or shebang"],
  [/^\s*<\/?[a-zA-Z][\w-]*(\s[^>]*)?>\s*$/, "markup"],
  [/^\s*"[\w-]+"\s*:\s*\S/, "JSON"]
];

const SGW_CLI_LINE = /^s-gw\s[^|<>`$;&]*$/;
const LONE_DETAIL = /^<(?:path|host|url|email|user|ip|package)>$/;

function firstCodeReason(text: string): string | undefined {
  for (const rawLine of text.split("\n")) {
    const line = rawLine.replace(/^\s*(?:\d+[.)]|[-*+])\s+/, "");
    if (SGW_CLI_LINE.test(line.trim())) continue;
    // inline spans that only hold a plain s-gw command are steps, not code
    const withoutCli = line.replace(/`([^`]*)`/g, (span, inner: string) => (SGW_CLI_LINE.test(inner.trim()) ? " " : span));
    // a line holding only a masked detail is s-gw's own output; re-checking a saved report
    // must not refuse it. <handle> and <credential> are written before this check runs, so a
    // line of only one of those is still refused, the same as on the s-gw.com intake.
    const loneDetail = LONE_DETAIL.test(line.trim());
    for (const [pattern, reason] of CODE_RULES) {
      if (loneDetail && reason === "markup") continue;
      if (pattern.test(withoutCli)) return reason;
    }
  }
  return undefined;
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

// Rule 4 allowlist: a dotted name stays readable only when it is a file name with one of these
// extensions, s-gw.com, or github.com/sgateway/s-gw. Every other dotted name is a host.
const FILE_EXTENSIONS = new Set([
  "md", "ts", "tsx", "js", "jsx", "mjs", "cjs", "json", "jsonc", "yml", "yaml", "toml", "txt", "log", "py", "rb", "rs",
  "go", "sh", "zsh", "ps1", "bat", "cmd", "exe", "dll", "so", "dylib", "app", "plist", "html", "css", "csv", "xml",
  "lock", "tgz", "gz", "zip", "tar", "pem", "crt", "cer", "pub", "env", "cfg", "conf", "ini", "swift", "java",
  "kt", "cpp", "hpp", "cs", "php", "sql", "db", "sqlite", "png", "jpg", "svg", "pdf", "map", "mts", "cts", "vue"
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

// Rule 4 shapes. Each one is masked whole, trailing sentence punctuation excluded.
const PATH_TAIL = String.raw`(?:[^\s<>"'${"`"})\]]*[^\s<>"'${"`"})\].,;:!?])?`;
// Path rule, shared with the s-gw.com intake. URLs are masked before it runs. A slash opens a path
// when it is not preceded by a letter or digit, is not one of the two slashes of "://", and is
// followed by a character that is not whitespace or one of < > " ' ` ) ]. The path runs to the
// next whitespace or one of those characters, minus trailing . , ; : ! ?
const UNIX_PATH = new RegExp(String.raw`(?<![\p{L}\p{N}])(?!(?<=:)\/\/)(?<!:\/)\/(?=[^\s<>"'${"`"})\]])` + PATH_TAIL, "gu");
const WINDOWS_PATH = new RegExp(String.raw`(?<![\w])[A-Za-z]:[\\/](?![\\/])` + PATH_TAIL, "g");
// \\server alone or \\server\share\...
const UNC_PATH = new RegExp(String.raw`(?<![\p{L}\p{N}\\])\\\\[^\s\\<>"'${"`"})\]]+(?:\\` + PATH_TAIL + ")?", "gu");
// user@host with or without a domain; the host must start with a letter so pkg@1.2.3 stays
const ACCOUNT = /[A-Za-z0-9._%+-]+@[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*/g;

function replacePrivateDetails(text: string, replaced: Set<string>, options: SanitizeOptions): string {
  let out = text;
  const swap = (pattern: RegExp, label: string, replacement: string | ((...match: string[]) => string)) => {
    out = out.replace(pattern, (...args: unknown[]) => {
      replaced.add(label);
      if (typeof replacement === "string") return replacement;
      return replacement(...(args.filter((arg) => typeof arg === "string") as string[]));
    });
  };

  out = out.replace(/\b([a-z][a-z0-9+.-]{1,15}):\/\/(?!<url>)((?:[^\s<>"'`)\]]*[^\s<>"'`)\].,;:!?])?)/gi, (match: string, scheme: string, body: string) => {
    const kept = allowedUrl(scheme, body);
    // lowercasing an allowlisted link is not a placeholder
    if (kept.includes("<")) replaced.add("url");
    return kept;
  });
  swap(/(^|[^\w:/\\])\/\/[^\s/<>"'`)\]]+(?:\/[^\s<>"'`)\]]*[^\s<>"'`)\].,;:!?])?/g, "url", (_match, lead) => `${lead}<url>`);
  // the local home first, in case it has a space the generic shapes would stop at
  if (options.homeDir && options.homeDir.length > 3) {
    swap(new RegExp(escapeRegExp(options.homeDir) + PATH_TAIL, "g"), "path", "<path>");
  }
  swap(UNC_PATH, "path", "<path>");
  swap(WINDOWS_PATH, "path", "<path>");
  swap(UNIX_PATH, "path", "<path>");
  swap(ACCOUNT, "email", "<email>");
  swap(/(^|[^\w@/])@(?!s-gw\/)[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*/g, "package", (_match, lead) => `${lead}<package>`);
  swap(/(^|[^\w@/])@([A-Za-z0-9][A-Za-z0-9-]{1,38})(?![\w/-])/g, "mention", (_match, lead) => `${lead}<user>`);
  swap(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g, "ip address", "<ip>");
  swap(/(?<![\w:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![\w:])/gi, "ip address", "<ip>");
  swap(/(?<![\w:])(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?(?![\w:])/gi, "ip address", (match) => (
    /[0-9a-f]/i.test(match) ? "<ip>" : match
  ));
  out = out.replace(
    /(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}))(:\d{1,5})?((?:[/?#](?:[^\s<>"'`)\]]*[^\s<>"'`)\].,;:!?])?)?)(?![\w-]|\.[a-z0-9])/gi,
    (match: string, host: string, tld: string, port: string | undefined, tail: string) => {
      const kept = allowedDottedName(host, tld, port || "", tail || "");
      if (kept === undefined || kept.includes("<")) replaced.add("hostname");
      return kept ?? "<host>";
    }
  );
  const username = options.username;
  if (username && username.length >= 3 && !/^(root|user|admin|runner)$/i.test(username)) {
    const escaped = escapeRegExp(username);
    swap(new RegExp(`(?<![\\w-])${escaped}(?![\\w-])`, "gi"), "username", "<user>");
  }
  return out;
}

// Allowlisted hosts keep only the host itself; anything after it becomes /<path>.
function keepEntry(entry: string, rest: string): string {
  return rest === "" || rest === "/" ? `${entry}${rest}` : `${entry}/<path>`;
}

// Allowlisted links come out lowercase and on https, so the s-gw.com intake accepts them as is.
function allowedUrl(scheme: string, body: string): string {
  const lower = scheme.toLowerCase();
  if (lower !== "https" && lower !== "http") return `${lower}://<url>`;
  const issue = body.match(/^github\.com\/sgateway\/s-gw\/issues\/([1-9]\d{0,9})$/i);
  if (issue) return `https://github.com/sgateway/s-gw/issues/${issue[1]}`;
  const entry = body.match(/^(?:s-gw\.com|github\.com\/sgateway\/s-gw)(?![\w.:@-])/i);
  if (entry) return `https://${keepEntry(entry[0].toLowerCase(), body.slice(entry[0].length))}`;
  return `${lower}://<url>`;
}

// Returns the kept text, or undefined to mask the whole name.
function allowedDottedName(host: string, tld: string, port: string, tail: string): string | undefined {
  const lower = host.toLowerCase();
  // printer.js could be a host too; it reads as a file name, a known tradeoff (cli.js:10 is a line)
  if (FILE_EXTENSIONS.has(tld.toLowerCase())) return tail ? undefined : `${host}${port}`;
  if (port) return undefined;
  if (lower === "s-gw.com") return keepEntry(lower, tail);
  if (lower !== "github.com") return undefined;
  const repo = tail.match(/^\/sgateway\/s-gw(?![\w.-])/i);
  if (!repo) return undefined;
  return keepEntry(`${lower}${repo[0].toLowerCase()}`, tail.slice(repo[0].length));
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Defence in depth for text about to leave the machine: the same refusals as filing,
// without the per-field length caps, plus a check that sanitizing again changes nothing.
// trusted: offsets in text of placeholders s-gw wrote, from the saved record.
export async function outgoingTextProblems(text: string, options: SanitizeOptions = {}, trusted: number[] = []): Promise<GuardProblem[]> {
  const problems = await fieldProblems("text", text, options, {});
  if (options.storedValues && storedSecretSpans(text, storedMatcher(options.storedValues), checkedOffsets(text, trusted)).length) {
    problems.push(storedProblem("text"));
  }
  const again = replacePrivateDetails(replaceHandles(text, new Set()), new Set(), options);
  if (again !== text) {
    problems.push({ field: "text", code: "not_clean", message: "The text still contains details that would be replaced with placeholders." });
  }
  return problems;
}

// Rule 6. GitHub renders fenced content literally: no emphasis, lists, links, autolinks, HTML,
// mentions or issue references. The fence is longer than any backtick run so the text cannot close it.
export function plainTextBlock(text: string): string {
  let longest = 0;
  for (const run of text.match(/`+/g) || []) {
    if (run.length > longest) longest = run.length;
  }
  const fence = "`".repeat(Math.max(3, longest + 1));
  return `${fence}\n${text}\n${fence}`;
}

export function issueContentKey(report: IssueReportText): string {
  const norm = (value?: string) => (value || "").toLowerCase().replace(/\s+/g, " ").trim();
  const material = [report.kind, ...TEXT_FIELDS.slice(1).map((field) => norm(report[field]))].join("\u0000");
  return createHash("sha256").update(material).digest("hex");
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

export function issueReportMarkdown(report: IssueReport): string {
  const kindLabel = report.kind === "fix" ? "Fix request" : "Feature request";
  const sections: Array<[string, string | undefined]> = [
    ["Title", report.title],
    [report.kind === "fix" ? "What happened" : "What is missing", report.whatHappened],
    ["Steps to reproduce", report.stepsToReproduce],
    ["Expected", report.expected],
    ["Actual", report.actual],
    ["What was tried", report.tried]
  ];
  const lines = [`## ${kindLabel}`, ""];
  for (const [heading, body] of sections) {
    if (!body) continue;
    lines.push(`### ${heading}`, "", plainTextBlock(body), "");
  }
  const env = [
    `s-gw version: ${report.sgwVersion}`,
    `OS: ${report.osFamily}`,
    `Agent: ${report.agentName}`,
    `First reported: ${report.createdAt}`
  ];
  if (report.repeatCount > 1) env.push(`Seen ${report.repeatCount} times, last at ${report.lastReportedAt}`);
  lines.push("### Environment", "", plainTextBlock(env.join("\n")));
  return `${lines.join("\n")}\n`;
}

export function issueReportsMarkdown(reports: IssueReport[]): string {
  if (!reports.length) return "No issues.\n";
  return reports.map((report) => issueReportMarkdown(report)).join("\n---\n\n");
}
