import { spawn } from "node:child_process";
import { stdin } from "node:process";
import { createInterface } from "node:readline/promises";
import {
  ISSUE_REPORT_STATUSES,
  IssueReportRejected,
  issueReportMarkdown,
  issueReportsMarkdown,
  type IssueReportInput,
  type IssueReportStatus
} from "./issue-report.js";
import { IssueSubmitRefused, type IssueSubmission } from "./issue-submit.js";
import type { SecretStore } from "./store.js";

type Flags = Record<string, string | boolean | string[]>;

export interface IssuesCliDeps {
  printJson(value: unknown): void;
  getFlag(flags: Flags, key: string): string | undefined;
}

export const ISSUES_HELP = `  s-gw issues add --kind fix|feature --title TEXT --what-happened TEXT --steps TEXT --expected TEXT --actual TEXT [--tried TEXT] [--agent NAME]
  s-gw issues add --input-stdin                      (JSON with kind, title, whatHappened, stepsToReproduce, expected, actual, tried)
  s-gw issues list [--status open|opened|submitted|done|dismissed]
  s-gw issues show ISSUE_ID
  s-gw issues status ISSUE_ID open|opened|submitted|done|dismissed   (opened and submitted ask for a typed confirmation at a terminal)
  s-gw issues link ISSUE_ID https://github.com/sgateway/s-gw/issues/NUMBER   (asks for a typed confirmation at a terminal)
  s-gw issues recheck ISSUE_ID   (runs the saved text through the filing guard again, for an issue that cannot be submitted)
  s-gw issues export [ISSUE_ID] [--status open|opened|submitted|done|dismissed|all]   (Markdown to review by hand)
  s-gw issues submit ISSUE_ID                       (asks for a typed confirmation at a terminal; opens the prefilled GitHub draft)
`;

export async function handleIssuesCommand(store: SecretStore, args: string[], flags: Flags, deps: IssuesCliDeps): Promise<void> {
  const [sub, target, extra] = args;

  // never let a help flag fall through into a write
  if (!sub || sub === "help" || flags.help !== undefined || target === "-h") {
    process.stdout.write(`s-gw issues: local fix and feature requests. Opening a GitHub draft sends its title and body to GitHub.\n\n${ISSUES_HELP}`);
    return;
  }

  if (sub === "add") {
    const input = flags["input-stdin"] !== undefined ? await readInputJson() : inputFromFlags(flags, deps);
    try {
      const result = await store.fileIssueReport(input, { agentName: deps.getFlag(flags, "agent") });
      deps.printJson({ ok: true, ...result });
    } catch (error) {
      if (!(error instanceof IssueReportRejected)) throw error;
      deps.printJson({ ok: false, error: "report_rejected", problems: error.problems, refusals: error.issues });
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
    const next = parseStatus(status);
    // claiming it went out deserves a confirmation; done and dismissed are plain housekeeping
    if (next === "submitted" || next === "opened") await confirmAtTerminal(target, `mark it ${next}`);
    deps.printJson(await store.setIssueReportStatus(target, next));
    return;
  }

  if (sub === "link") {
    if (!target || !extra) throw new Error("issues link requires an issue id and the GitHub issue URL.");
    await confirmAtTerminal(target, "link it to a GitHub issue");
    // only the format is checked; s-gw does not ask GitHub whether the issue exists
    deps.printJson({ ...await store.linkIssueUrl(target, extra), linkVerified: false });
    return;
  }

  if (sub === "submit") {
    if (!target) throw new Error("issues submit requires an issue id.");
    await openSubmission(store, target);
    return;
  }

  if (sub === "recheck") {
    if (!target) throw new Error("issues recheck requires an issue id.");
    try {
      deps.printJson({ ok: true, ...await store.recheckIssueReport(target) });
    } catch (error) {
      if (!(error instanceof IssueReportRejected)) throw error;
      deps.printJson({ ok: false, error: "report_rejected", problems: error.problems, refusals: error.issues });
      process.exitCode = 1;
    }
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

// Status, link and submit change what s-gw claims about an issue, so they ask for the issue id
// at an interactive terminal. This stops accidental runs from scripts and pipes. It is not a
// boundary against an agent, which can drive a pseudo-terminal.
async function confirmAtTerminal(id: string, action: string): Promise<void> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error(`To ${action}, run this in an interactive terminal and confirm it, or use the Issues tab in the s-gw console. Non-interactive runs are refused so a script cannot do it by accident.`);
  }
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const typed = (await prompt.question(`To ${action}, type the issue id (${id}): `)).trim();
    if (typed !== id) throw new Error("The issue id did not match. Nothing was changed.");
  } finally {
    prompt.close();
  }
}

// Opens the prefilled GitHub draft. The person reviews it there and submits it under their
// own account, then confirms with `issues status ID submitted` or `issues link`.
async function openSubmission(store: SecretStore, id: string): Promise<void> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error("To open it as a GitHub draft, run this in an interactive terminal and confirm it, or use the Issues tab in the s-gw console. Non-interactive runs are refused so a script cannot do it by accident.");
  }
  let submission;
  try {
    submission = await store.prepareIssueSubmission(id);
  } catch (error) {
    if (!(error instanceof IssueSubmitRefused)) throw error;
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  process.stderr.write(submissionReview(submission));
  await confirmAtTerminal(id, "open it as a GitHub draft");
  process.stdout.write(`${submission.url}\n`);
  openInBrowser(submission.url);
  await store.markIssueOpened(id);
  process.stderr.write("After you submit it on GitHub, run `s-gw issues link ID URL` or confirm it in the console.\n");
}

export function submissionReview(submission: IssueSubmission): string {
  return `${submission.warning}\nOpening the link sends its title and body to GitHub before you submit the issue.\nTitle:\n${submission.title}\nFull body:\n${submission.fullBody}\n${submission.trimmed ? `The link contains this trimmed body:\n${submission.body}\nUse s-gw issues export for the full text.\n` : ""}`;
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
