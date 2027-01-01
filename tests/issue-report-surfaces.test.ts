import { spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { startConsoleServer, type RunningConsoleServer } from "../src/console-server.js";
import { ISSUE_REPORT_GUIDANCE } from "../src/issue-report.js";
import { IssueSubmitRefused } from "../src/issue-submit.js";
import { submissionReview } from "../src/issues-cli.js";
import { SecretStore } from "../src/store.js";

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");

let home = "";
let testEnv: NodeJS.ProcessEnv;
let oldEnv: NodeJS.ProcessEnv;
let running: RunningConsoleServer | undefined;

function fakeGithubToken(): string {
  return ["gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"].join("");
}

const cleanArgs = [
  "--kind", "fix",
  "--title", "Timed approval stops matching after a restart",
  "--what-happened", "A timed approval was granted, the machine restarted, and the next request asked again.",
  "--steps", "1. Approve a request for eight hours. 2. Restart. 3. Send the same request.",
  "--expected", "The grant still applies inside its window.",
  "--actual", "A new approval is requested."
];

beforeEach(async () => {
  oldEnv = { ...process.env };
  home = await mkdtemp(path.join(os.tmpdir(), "sgw-report-surface-"));
  testEnv = {
    ...process.env,
    SGW_HOME: home,
    SGW_RECOVERY_HOME: `${home}-recovery`,
    SGW_MASTER_PASSPHRASE: "report surface passphrase",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_SECRET_BACKEND: "local",
    SGW_DISABLE_UPDATE_CHECK: "1"
  };
  Object.assign(process.env, {
    SGW_HOME: home,
    SGW_RECOVERY_HOME: `${home}-recovery`,
    SGW_MASTER_PASSPHRASE: "report surface passphrase",
    SGW_DISABLE_KEYCHAIN: "1",
    SGW_SECRET_BACKEND: "local"
  });
});

afterEach(async () => {
  if (running) {
    await running.close();
    running = undefined;
  }
  process.env = oldEnv;
  await rm(home, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
  await rm(`${home}-recovery`, { recursive: true, force: true, maxRetries: 4, retryDelay: 250 });
});

function cli(args: string[], input?: string) {
  return spawnSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
    cwd: repoRoot,
    env: testEnv,
    encoding: "utf8",
    input
  });
}

describe("s-gw issues CLI", () => {
  it("shows the full and transmitted text before opening a trimmed draft", () => {
    const fullBody = "A long issue paragraph. ".repeat(500) + " END OF FULL BODY";
    const body = "A long issue paragraph.\n[trimmed]";
    const review = submissionReview({ title: "Fix: synthetic", body, fullBody, trimmed: true, url: "https://github.com/example", warning: "GitHub issues are public." });
    expect(review).toContain(fullBody);
    expect(review).toContain(body);
    expect(review).toMatch(/sends its title and body to GitHub before you submit/);
  });
  it("keeps the missing issue error text", () => {
    const result = cli(["issues", "show", "rpt_missing"]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Unknown issue: rpt_missing");
  });
  it("adds, lists, shows, sets status and exports Markdown", () => {
    const added = cli(["issues", "add", ...cleanArgs, "--agent", "Codex"]);
    expect(added.status, added.stderr).toBe(0);
    const payload = JSON.parse(added.stdout);
    expect(payload.ok).toBe(true);
    expect(payload.merged).toBe(false);
    const id = payload.report.id as string;
    expect(id).toMatch(/^rpt_/);

    const repeat = JSON.parse(cli(["issues", "add", ...cleanArgs, "--agent", "Codex"]).stdout);
    expect(repeat.merged).toBe(true);
    expect(repeat.report.repeatCount).toBe(2);

    const list = JSON.parse(cli(["issues", "list", "--status", "open"]).stdout);
    expect(list.map((item: { id: string }) => item.id)).toEqual([id]);
    expect(JSON.parse(cli(["issues", "show", id]).stdout).title).toBe("Timed approval stops matching after a restart");

    const markdown = cli(["issues", "export", id]).stdout;
    expect(markdown).toContain("## Fix request\n\n### Title\n\n```\nTimed approval stops matching after a restart\n```");
    expect(markdown).toContain("\nAgent: Codex\n");
    expect(markdown).toContain("Seen 2 times");

    const rechecked = cli(["issues", "recheck", id]);
    expect(rechecked.status, rechecked.stderr).toBe(0);
    expect(JSON.parse(rechecked.stdout)).toMatchObject({ ok: true, replaced: [], report: { id, title: "Timed approval stops matching after a restart" } });

    expect(JSON.parse(cli(["issues", "status", id, "done"]).stdout).status).toBe("done");
    expect(cli(["issues", "export"]).stdout).toBe("No issues.\n");
    expect(cli(["issues", "export", "--status", "all"]).stdout).toContain("Timed approval");
  }, 40_000);

  it("rejects a report with a secret and stores nothing", () => {
    const token = fakeGithubToken();
    const args = [...cleanArgs];
    args[args.indexOf("--actual") + 1] = `It printed ${token}`;
    const result = cli(["issues", "add", ...args]);
    expect(result.status).toBe(1);
    const payload = JSON.parse(result.stdout);
    expect(payload.ok).toBe(false);
    expect(payload.problems.join(" ")).toMatch(/actual contains something that looks like a GitHub token/);
    expect(result.stdout).not.toContain(token);
    expect(JSON.parse(cli(["issues", "list"]).stdout)).toEqual([]);
  }, 30_000);

  it("reads JSON input from stdin and prints help without writing", () => {
    const input = JSON.stringify({
      kind: "feature",
      title: "Let a policy match a whole tool family",
      whatHappened: "There is no way to allow every subcommand of one tool at once.",
      stepsToReproduce: "1. Open Policies. 2. Try to allow the tool for all of its subcommands.",
      expected: "One rule covers the tool.",
      actual: "Each subcommand needs its own rule."
    });
    const added = cli(["issues", "add", "--input-stdin"], input);
    expect(added.status, added.stderr).toBe(0);
    expect(JSON.parse(added.stdout).report.kind).toBe("feature");

    const help = cli(["issues", "add", "--help"]);
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("s-gw issues add");
    expect(JSON.parse(cli(["issues", "list"]).stdout)).toHaveLength(1);
  }, 30_000);

  it("refuses submit, link and claiming submitted outside an interactive terminal", () => {
    const id = JSON.parse(cli(["issues", "add", ...cleanArgs]).stdout).report.id as string;
    for (const args of [
      ["issues", "submit", id],
      ["issues", "link", id, "https://github.com/sgateway/s-gw/issues/42"],
      ["issues", "status", id, "submitted"],
      ["issues", "status", id, "opened"]
    ]) {
      const result = cli(args, "");
      expect(result.status, args.join(" ")).toBe(1);
      expect(result.stderr).toMatch(/run this in an interactive terminal and confirm it, or use the Issues tab in the s-gw console/);
      expect(result.stdout).not.toContain("github.com/sgateway/s-gw/issues/new");
    }
    const after = JSON.parse(cli(["issues", "show", id]).stdout);
    expect(after.status).toBe("open");
    expect(after.issueUrl).toBeUndefined();
    expect(JSON.parse(cli(["issues", "status", id, "dismissed"]).stdout).status).toBe("dismissed");
  }, 40_000);
});

describe("sgw_report_issue MCP tool", () => {
  it("is described with the shared guidance and returns the sanitized saved text", async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [tsxCli, "src/mcp-server.ts"],
      cwd: repoRoot,
      env: testEnv as Record<string, string>,
      stderr: "pipe"
    });
    const client = new Client({ name: "codex-mcp-client", version: "0.0.1" });
    await client.connect(transport);
    try {
      expect(client.getInstructions()).toContain(ISSUE_REPORT_GUIDANCE);
      const tools = await client.listTools();
      const tool = tools.tools.find((item) => item.name === "sgw_report_issue");
      expect(tool?.description).toContain(ISSUE_REPORT_GUIDANCE);
      // agents can file but never submit, link or pick a destination
      for (const item of tools.tools) {
        expect(item.name).not.toMatch(/submit|issue_url|link_issue|github/i);
      }
      expect(Object.keys((tool?.inputSchema as { properties: Record<string, unknown> }).properties).sort()).toEqual([
        "actual", "expected", "kind", "stepsToReproduce", "title", "tried", "whatHappened"
      ]);

      const saved = await client.callTool({
        name: "sgw_report_issue",
        arguments: {
          kind: "fix",
          title: "SSH upload refuses a file in the workspace",
          whatHappened: "Uploading from /Users/someone/project to deploy.example.com was refused.",
          stepsToReproduce: "1. Request an SSH upload. 2. Approve it.",
          expected: "The upload runs.",
          actual: "The upload is refused."
        }
      });
      const payload = JSON.parse((saved.content as Array<{ text: string }>)[0].text);
      expect(payload.ok).toBe(true);
      expect(payload.saved.whatHappened).toBe("Uploading from <path> to <host> was refused.");
      expect(payload.saved.agentName).toBe("Codex");
      expect(payload.replacedWithPlaceholders).toEqual(["hostname", "path"]);
      expect(JSON.stringify(payload)).not.toContain("github.com/sgateway");

      const refused = await client.callTool({
        name: "sgw_report_issue",
        arguments: {
          kind: "fix",
          title: "Paste",
          whatHappened: "```\nexport TOKEN=1\n```",
          stepsToReproduce: "1. Run it.",
          expected: "Works.",
          actual: "Fails."
        }
      });
      const refusal = JSON.parse((refused.content as Array<{ text: string }>)[0].text);
      expect(refusal.ok).toBe(false);
      expect(refusal.error).toBe("report_rejected");
      expect(refusal.problems.join(" ")).toMatch(/fenced code block/);
    } finally {
      await client.close();
    }
    const store = new SecretStore(home);
    expect(await store.listIssueReports()).toHaveLength(1);
  }, 30_000);
});

describe("console issues API", () => {
  async function call(pathName: string, init: { method?: string; body?: unknown; token?: boolean } = {}) {
    const response = await fetch(new URL(pathName, running!.url), {
      method: init.method || "GET",
      headers: {
        "Content-Type": "application/json",
        ...(init.token === false ? {} : { "X-SGW-Console-Token": running!.token })
      },
      body: init.body === undefined ? undefined : JSON.stringify(init.body)
    });
    return { status: response.status, body: await response.json() };
  }

  it("returns a safe 404 for missing issues on every issue endpoint", async () => {
    running = await startConsoleServer({ port: 0 });
    const cases = [
      ["api/issues/rpt_missing", {}],
      ["api/issues/export?id=rpt_missing", {}],
      ["api/issues/rpt_missing/submission", {}],
      ["api/issues/rpt_missing/submit", { method: "POST", body: {} }],
      ["api/issues/rpt_missing/recheck", { method: "POST", body: {} }],
      ["api/issues/rpt_missing/status", { method: "POST", body: { status: "done" } }],
      ["api/issues/rpt_missing/link", { method: "POST", body: { url: "https://github.com/sgateway/s-gw/issues/7" } }]
    ] as const;
    for (const [endpoint, options] of cases) {
      expect(await call(endpoint, options)).toEqual({ status: 404, body: { error: "Unknown issue." } });
      expect((await call(endpoint, { ...options, token: false })).status).toBe(403);
    }
  });

  it("does not expose unexpected errors that resemble a missing issue", async () => {
    const failure = vi.spyOn(SecretStore.prototype, "getIssueReport")
      .mockRejectedValue(new Error("Unknown issue: /private/secret"));
    const quiet = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      running = await startConsoleServer({ port: 0 });
      const result = await call("api/issues/rpt_missing");
      expect(result.status).toBe(500);
      expect(JSON.stringify(result.body)).not.toContain("/private/secret");
    } finally {
      failure.mockRestore();
      quiet.mockRestore();
    }
  });

  it("preserves validation precedence and existing action errors", async () => {
    running = await startConsoleServer({ port: 0 });
    expect((await call("api/issues/rpt_missing/status", { method: "POST", body: { status: "closed" } })).status).toBe(400);
    expect((await call("api/issues/rpt_missing/link", { method: "POST", body: { url: "not a URL" } })).status).toBe(400);
    const conflict = vi.spyOn(SecretStore.prototype, "recheckIssueReport").mockRejectedValueOnce(new Error("The issue changed while it was being re-checked. Try again."));
    const refused = vi.spyOn(SecretStore.prototype, "prepareIssueSubmission").mockRejectedValueOnce(new IssueSubmitRefused(["guard refused"]));
    try {
      expect((await call("api/issues/rpt_any/recheck", { method: "POST", body: {} })).status).toBe(409);
      expect(await call("api/issues/rpt_any/submission")).toMatchObject({ status: 422, body: { problems: ["guard refused"] } });
    } finally {
      conflict.mockRestore();
      refused.mockRestore();
    }
  });

  it.each(["deleted", "changed"])("preserves recheck behavior if an issue is %s during the guard", async (change) => {
    const store = new SecretStore(home);
    const { report } = await store.fileIssueReport({
      kind: "fix", title: "Approval request is missing", whatHappened: "The request did not appear.",
      stepsToReproduce: "Open the request list.", expected: "The request appears.", actual: "The list is empty."
    }, { agentName: "Codex" });
    type Mutable = { mutate: (fn: (data: { issueReports?: Array<{ id: string; actual: string }> }) => void) => Promise<void> };
    type Guard = { issueGuardOptions: () => Promise<unknown> };
    const target = SecretStore.prototype as unknown as Guard;
    const original = target.issueGuardOptions;
    const guard = vi.spyOn(target, "issueGuardOptions").mockImplementationOnce(async function (this: SecretStore) {
      await (store as unknown as Mutable).mutate((data) => {
        if (change === "deleted") data.issueReports = data.issueReports!.filter((item) => item.id !== report.id);
        else data.issueReports!.find((item) => item.id === report.id)!.actual = "The list changed.";
      });
      return original.call(this);
    });
    try {
      running = await startConsoleServer({ port: 0 });
      const result = await call(`api/issues/${report.id}/recheck`, { method: "POST", body: {} });
      expect(result.status).toBe(change === "deleted" ? 404 : 409);
      if (change === "changed") expect((await store.getIssueReport(report.id)).actual).toBe("The list changed.");
      else expect(await store.listIssueReports()).toEqual([]);
    } finally {
      guard.mockRestore();
    }
  });

  it("lists, shows, exports and sets status behind the console token", async () => {
    const store = new SecretStore(home);
    const { report } = await store.fileIssueReport({
      kind: "feature",
      title: "Show which policy approved a request",
      whatHappened: "The approval list does not say which rule allowed a request.",
      stepsToReproduce: "1. Add an allow policy. 2. Send a matching request.",
      expected: "The rule name is shown.",
      actual: "Only the decision is shown."
    }, { agentName: "Claude Code" });
    running = await startConsoleServer({ port: 0 });

    expect((await call("api/issues", { token: false })).status).toBe(403);

    const list = await call("api/issues");
    expect(list.status).toBe(200);
    expect(list.body.map((item: { id: string }) => item.id)).toEqual([report.id]);

    const one = await call(`api/issues/${report.id}`);
    expect(one.body.agentName).toBe("Claude");
    expect((await call("api/issues/rpt_missing")).status).toBe(404);

    const exported = await call(`api/issues/export?id=${report.id}`);
    expect(exported.body.count).toBe(1);
    expect(exported.body.markdown).toContain("## Feature request\n\n### Title\n\n```\nShow which policy approved a request\n```");

    const updated = await call(`api/issues/${report.id}/status`, { method: "POST", body: { status: "done" } });
    expect(updated.body.status).toBe("done");
    expect((await call(`api/issues/${report.id}/status`, { method: "POST", body: { status: "closed" } })).status).toBe(400);
    expect((await call("api/issues?status=open")).body).toEqual([]);
    expect((await call("api/issues/export?status=done")).body.count).toBe(1);
  }, 30_000);

  it("previews, marks submitted and links only behind the console token", async () => {
    const store = new SecretStore(home);
    const { report } = await store.fileIssueReport({
      kind: "fix",
      title: "Grant list misses expired grants",
      whatHappened: "Expired grants vanish from the list instead of showing as expired.",
      stepsToReproduce: "1. Approve for one minute. 2. Wait two minutes. 3. Open grants.",
      expected: "The grant shows as expired.",
      actual: "The grant is gone."
    }, { agentName: "Codex" });
    running = await startConsoleServer({ port: 0 });

    for (const [method, pathName] of [["GET", "submission"], ["POST", "submit"], ["POST", "link"], ["POST", "recheck"]]) {
      expect((await call(`api/issues/${report.id}/${pathName}`, { method, body: method === "POST" ? {} : undefined, token: false })).status).toBe(403);
    }

    const rechecked = await call(`api/issues/${report.id}/recheck`, { method: "POST", body: {} });
    expect(rechecked.status).toBe(200);
    expect(rechecked.body.report.id).toBe(report.id);

    const preview = await call(`api/issues/${report.id}/submission`);
    expect(preview.status).toBe(200);
    expect(preview.body.title).toBe("Fix: Grant list misses expired grants");
    expect(preview.body.url.startsWith("https://github.com/sgateway/s-gw/issues/new?title=")).toBe(true);
    expect(preview.body.warning).toMatch(/GitHub issues are public/);
    expect(preview.body.body).not.toContain("Codex");
    expect((await store.getIssueReport(report.id)).status).toBe("open");

    const opened = await call(`api/issues/${report.id}/submit`, { method: "POST", body: {} });
    expect(opened.body.status).toBe("opened");
    expect(opened.body.openedAt).toEqual(expect.any(String));
    expect(opened.body.submittedAt).toBeUndefined();

    const confirmed = await call(`api/issues/${report.id}/status`, { method: "POST", body: { status: "submitted" } });
    expect(confirmed.body.status).toBe("submitted");
    expect(confirmed.body.submittedAt).toEqual(expect.any(String));

    const summary = await call("api/issues/summary");
    expect(summary.body).toMatchObject({ total: 1, limit: 500, perAgentPerDay: 20, overflow: { refused: 0 } });

    expect((await call(`api/issues/${report.id}/link`, { method: "POST", body: { url: "http://github.com/sgateway/s-gw/issues/7" } })).status).toBe(400);
    const linked = await call(`api/issues/${report.id}/link`, { method: "POST", body: { url: "https://github.com/sgateway/s-gw/issues/7#issuecomment-1" } });
    expect(linked.body.issueUrl).toBe("https://github.com/sgateway/s-gw/issues/7");
  }, 30_000);
});
