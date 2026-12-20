import { spawn } from "node:child_process";
import { stdin } from "node:process";
import {
  ISSUE_REPORT_STATUSES,
  IssueReportRejected,
  issueReportMarkdown,
  issueReportsMarkdown,
  type IssueReportInput,
  type IssueReportStatus
} from "./issue-report.js";
import { IssueSubmitRefused } from "./issue-submit.js";
import type { SecretStore } from "./store.js";

type Flags = Record<string, string | boolean | string[]>;

export interface IssuesCliDeps {
  printJson(value: unknown): void;
  getFlag(flags: Flags, key: string): string | undefined;
}

export const ISSUES_HELP = `  s-gw issues add --kind fix|feature --title TEXT --what-happened TEXT --steps TEXT --expected TEXT --actual TEXT [--tried TEXT] [--agent NAME]
  s-gw issues add --input-stdin                      (JSON with kind, title, whatHappened, stepsToReproduce, expected, actual, tried)
  s-gw issues list [--status open|submitted|done|dismissed]
  s-gw issues show ISSUE_ID
  s-gw issues status ISSUE_ID open|submitted|done|dismissed
  s-gw issues link ISSUE_ID https://github.com/sgateway/s-gw/issues/NUMBER
  s-gw issues export [ISSUE_ID] [--status open|submitted|done|dismissed|all]   (Markdown to review by hand)
  s-gw issues submit ISSUE_ID                       (prints the prefilled GitHub link; opens it in an interactive terminal)
`;

export async function handleIssuesCommand(store: SecretStore, args: string[], flags: Flags, deps: IssuesCliDeps): Promise<void> {
  const [sub, target, extra] = args;

  // never let a help flag fall through into a write
  if (!sub || sub === "help" || flags.help !== undefined || target === "-h") {
    process.stdout.write(`s-gw issues: local fix and feature requests. s-gw never sends them anywhere itself.\n\n${ISSUES_HELP}`);
    return;
  }

  if (sub === "add") {
    const input = flags["input-stdin"] !== undefined ? await readInputJson() : inputFromFlags(flags, deps);
    try {
      const result = await store.fileIssueReport(input, { agentName: deps.getFlag(flags, "agent") });
      deps.printJson({ ok: true, ...result });
    } catch (error) {
      if (!(error instanceof IssueReportRejected)) throw error;
      deps.printJson({ ok: false, error: "report_rejected", problems: error.problems });
      process.exitCode = 1;
    }
    return;
  }

  if (sub === "list") {
    deps.printJson(await store.listIssueReports(statusFlag(flags, deps)));
    return;
  }

  if (sub === "show") {
    if (!target) throw new Error("issues show requires an issue id.");
    deps.printJson(await store.getIssueReport(target));
    return;
  }

  if (sub === "status") {
    const status = extra || deps.getFlag(flags, "status");
    if (!target || !status) throw new Error(`issues status requires an issue id and one of: ${ISSUE_REPORT_STATUSES.join(", ")}.`);
    deps.printJson(await store.setIssueReportStatus(target, parseStatus(status)));
    return;
  }

  if (sub === "link") {
    if (!target || !extra) throw new Error("issues link requires an issue id and the GitHub issue URL.");
    deps.printJson(await store.linkIssueUrl(target, extra));
    return;
  }

  if (sub === "submit") {
    if (!target) throw new Error("issues submit requires an issue id.");
    await printSubmission(store, target);
    return;
  }

  if (sub === "export") {
    if (target) {
      process.stdout.write(issueReportMarkdown(await store.getIssueReport(target)));
      return;
    }
    const raw = deps.getFlag(flags, "status") || "open";
    const reports = await store.listIssueReports(raw === "all" ? undefined : parseStatus(raw));
    process.stdout.write(issueReportsMarkdown(reports));
    return;
  }

  throw new Error(`Unknown issues command: ${sub}. Run \`s-gw issues help\`.`);
}

// Prints the link and nothing else changes: the person reviews it on GitHub and submits it
// under their own account. Status moves to submitted from the console or `issues status`.
async function printSubmission(store: SecretStore, id: string): Promise<void> {
  let submission;
  try {
    submission = await store.prepareIssueSubmission(id);
  } catch (error) {
    if (!(error instanceof IssueSubmitRefused)) throw error;
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  const interactive = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  if (interactive) {
    process.stderr.write(`${submission.warning}\n${submission.trimmed ? "The body was trimmed to fit a GitHub link. Use `s-gw issues export` for the full text.\n" : ""}`);
  }
  process.stdout.write(`${submission.url}\n`);
  if (interactive) openInBrowser(submission.url);
}

function openInBrowser(url: string): void {
  const [command, args] = process.platform === "darwin"
    ? ["open", [url]]
    : process.platform === "win32"
      ? ["rundll32", ["url.dll,FileProtocolHandler", url]]
      : ["xdg-open", [url]];
  try {
    const child = spawn(command as string, args as string[], { stdio: "ignore", detached: true });
    child.on("error", () => {
      process.stderr.write("Could not open a browser. Open the link above by hand.\n");
    });
    child.unref();
  } catch {
    process.stderr.write("Could not open a browser. Open the link above by hand.\n");
  }
}

function inputFromFlags(flags: Flags, deps: IssuesCliDeps): IssueReportInput {
  return {
    kind: deps.getFlag(flags, "kind") || "",
    title: deps.getFlag(flags, "title") || "",
    whatHappened: deps.getFlag(flags, "what-happened") || deps.getFlag(flags, "what-is-missing") || "",
    stepsToReproduce: deps.getFlag(flags, "steps") || "",
    expected: deps.getFlag(flags, "expected") || "",
    actual: deps.getFlag(flags, "actual") || "",
    tried: deps.getFlag(flags, "tried")
  };
}

async function readInputJson(): Promise<IssueReportInput> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.byteLength;
    if (size > 256 * 1024) throw new Error("Issue input is too large.");
    chunks.push(buffer);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("--input-stdin expects a JSON object.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("--input-stdin expects a JSON object.");
  }
  return parsed as IssueReportInput;
}

function statusFlag(flags: Flags, deps: IssuesCliDeps): IssueReportStatus | undefined {
  const raw = deps.getFlag(flags, "status");
  return raw ? parseStatus(raw) : undefined;
}

function parseStatus(raw: string): IssueReportStatus {
  const value = raw.trim().toLowerCase();
  if (!ISSUE_REPORT_STATUSES.includes(value as IssueReportStatus)) {
    throw new Error(`Issue status must be one of: ${ISSUE_REPORT_STATUSES.join(", ")}.`);
  }
  return value as IssueReportStatus;
}
