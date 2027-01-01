#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { executeApprovedRequest, executeReusablePermit } from "./executor.js";
import { buildEnvCommandAction, buildSshSessionAction, scanLocalFile, scanLocalText } from "./gateway.js";
import { SecretStore } from "./store.js";
import { defaultSshInjectEnv } from "./ssh.js";
import { CURRENT_VERSION } from "./version.js";

import { prepareUpload } from "./ssh-upload.js";
import { buildHttpRequestAction } from "./http-action.js";
import { LongRuns } from "./mcp-long-run.js";
import { runSandboxMcpBridge } from "./sandbox-broker.js";
import { browserEnrollmentEnabled, BrowserEnrollmentError } from "./browser-enrollment.js";
import { intentReply } from "./browser-enrollment-cli.js";
import { ISSUE_REPORT_GUIDANCE, IssueReportRejected } from "./issue-report.js";

if (process.env.SGW_SANDBOX_BROKER_PORT) {
  await runSandboxMcpBridge();
} else {
const store = new SecretStore();
const operationsOnly = process.env.SGW_SANDBOX_OPERATIONS_ONLY === "1";
const server = new McpServer({
  name: "s-gw",
  version: CURRENT_VERSION
}, {
  instructions: ISSUE_REPORT_GUIDANCE
});

function mcpAgentContext() {
  return { mcpClientName: server.server.getClientVersion()?.name };
}

const longRuns = new LongRuns<unknown>();

// A command can outlive the MCP client's request timeout. Answer before that happens and let the
// agent collect the result with sgw_wait_execution, instead of finishing with nobody listening.
async function finishOrDefer(label: string, work: () => Promise<unknown>) {
  return longRunReply(await longRuns.start(label, work));
}

function longRunReply(outcome: Awaited<ReturnType<typeof longRuns.start>>) {
  if (outcome.done) return asText(outcome.value);
  return asText({
    running: true,
    runId: outcome.runId,
    operation: outcome.label,
    elapsedMs: outcome.elapsedMs,
    next: "The command is still running. Call sgw_wait_execution with this runId to get the result. Do not start it again."
  });
}

if (!operationsOnly) {
server.registerTool(
  "sgw_scan_file",
  {
    title: "Scan Local File",
    description: "Scan a local file for secrets and return tokenized text plus local handles. Raw values are not returned.",
    inputSchema: {
      path: z.string().min(1),
      persist: z.boolean().optional()
    }
  },
  async ({ path, persist }) => asText(await scanLocalFile(store, path, { persist: persist ?? true }))
);
}


if (!operationsOnly) {
server.registerTool(
  "sgw_scan_text",
  {
    title: "Scan Text",
    description: "Scan supplied text and return tokenized text. Persist=false previews handles without enrolling secrets.",
    inputSchema: {
      text: z.string(),
      persist: z.boolean().optional(),
      source: z.string().optional()
    }
  },
  async ({ text, persist, source }) => asText(await scanLocalText(store, text, { persist: persist === true, source }))
);
}


server.registerTool(
  "sgw_list_handles",
  {
    title: "List Handles",
    description: "List known local secret handles and non-secret metadata.",
    inputSchema: {}
  },
  async () => asText(await store.listHandles())
);

server.registerTool(
  "sgw_describe_handle",
  {
    title: "Describe Handle",
    description: "Show non-secret metadata for one local secret handle.",
    inputSchema: {
      handle: z.string().min(1)
    }
  },
  async ({ handle }) => asText(await store.getHandle(handle) ?? { error: "unknown_handle", handle })
);

if (!operationsOnly) {
server.registerTool(
  "sgw_request_execution",
  {
    title: "Request Secret-Backed Execution",
    description: "Create a pending local manifest for a command that needs one secret injected as an environment variable.",
    inputSchema: {
      handle: z.string().min(1),
      command: z.string().min(1),
      args: z.array(z.string()).optional(),
      injectEnv: z.string().min(1),
      env: z.array(z.object({
        handle: z.string().min(1),
        injectEnv: z.string().min(1)
      })).optional(),
      workingDir: z.string().optional(),
      timeoutMs: z.number().int().nonnegative().optional(),
      reason: z.string().optional()
    }
  },
  async ({ handle, command, args, injectEnv, env, workingDir, timeoutMs, reason }) => {
    const action = buildEnvCommandAction({ command, args, injectEnv, env, workingDir, timeoutMs });
    const request = await store.createRequest(
      handle,
      action,
      reason || "Agent requested local secret-backed execution.",
      mcpAgentContext()
    );
    return asText({
      approvalRequired: request.state !== "approved",
      localApprovalCommand: request.state === "approved" ? undefined : `s-gw approve ${request.id}`,
      request
    });
  }
);
}


if (!operationsOnly) {
server.registerTool(
  "sgw_run_execution",
  {
    title: "Run Secret-Backed Execution",
    description: "Run a command through reusable local approval without creating a ledger record for every invocation.",
    inputSchema: {
      handle: z.string().min(1),
      command: z.string().min(1),
      args: z.array(z.string()).optional(),
      injectEnv: z.string().min(1),
      env: z.array(z.object({
        handle: z.string().min(1),
        injectEnv: z.string().min(1)
      })).optional(),
      workingDir: z.string().optional(),
      timeoutMs: z.number().int().nonnegative().optional(),
      reason: z.string().optional()
    }
  },
  async ({ handle, command, args, injectEnv, env, workingDir, timeoutMs, reason }) => {
    const action = buildEnvCommandAction({ command, args, injectEnv, env, workingDir, timeoutMs });
    const admission = await store.prepareOneShotExecution(
      handle,
      action,
      reason || "Agent requested reusable local secret-backed execution.",
      mcpAgentContext()
    );
    if (admission.kind === "request") {
      return asText({
        approvalRequired: admission.request.state !== "approved",
        localApprovalCommand: admission.request.state === "approved" ? undefined : `s-gw approve ${admission.request.id}`,
        request: admission.request
      });
    }
    return finishOrDefer("sgw_run_execution", async () => ({
      approvalRequired: false,
      reusableAuthorization: admission.permit.authorization,
      summary: await executeReusablePermit(store, admission.permit)
    }));
  }
);
}


server.registerTool(
  "sgw_request_ssh_session",
  {
    title: "Request s-gw-Owned SSH Session",
    description: "Create a local approval request for an SSH command. Unix-like systems use an s-gw-owned ControlMaster; Windows uses a hardened one-shot ssh.exe command with an SSH private key.",
    inputSchema: {
      handle: z.string().min(1),
      target: z.string().min(1),
      port: z.number().int().positive().optional(),
      args: z.array(z.string()).optional(),
      injectEnv: z.string().optional(),
      workingDir: z.string().optional(),
      timeoutMs: z.number().int().nonnegative().optional(),
      reason: z.string().optional()
    }
  },
  async ({ handle, target, port, args, injectEnv, workingDir, timeoutMs, reason }) => {
    const secret = await store.getSecretRecord(handle);
    const action = buildSshSessionAction({
      target,
      port,
      args,
      injectEnv: injectEnv || defaultSshInjectEnv(secret),
      workingDir,
      timeoutMs
    });
    if (operationsOnly) action.owned = true;
    const request = await store.createRequest(
      handle,
      action,
      reason || "Agent requested s-gw-owned SSH access.",
      mcpAgentContext()
    );
    return asText({
      approvalRequired: request.state !== "approved",
      localApprovalCommand: request.state === "approved" ? undefined : `s-gw approve ${request.id}`,
      request
    });
  }
);

server.registerTool(
  "sgw_request_ssh_transfer",
  {
    title: "Request s-gw-Owned SSH Upload",
    description: "Request an SSH upload from the agent workspace. Approval binds the source contents and remote destination.",
    inputSchema: { handle: z.string(), target: z.string(), port: z.number().int().positive().optional(),
      sourcePath: z.string(), destinationPath: z.string(), timeoutMs: z.number().int().positive().optional(), reason: z.string().optional() }
  },
  async ({ handle, target, port, sourcePath, destinationPath, timeoutMs, reason }) => {
    const transfer = await prepareUpload(sourcePath, destinationPath, store.home);
    const secret = await store.getSecretRecord(handle);
    const action = buildSshSessionAction({ target, port, timeoutMs, injectEnv: defaultSshInjectEnv(secret) });
    action.owned = true;
    action.ssh!.transfer = transfer;
    const request = await store.createRequest(handle, action, reason || "Agent requested an SSH upload.", mcpAgentContext());
    return asText({ approvalRequired: request.state !== "approved", request });
  }
);

server.registerTool(
  "sgw_request_http",
  {
    title: "Request s-gw-Owned HTTPS Operation",
    description: "Request an approved HTTPS operation executed by s-gw. Credentials remain outside the agent.",
    inputSchema: {
      handle: z.string().min(1), url: z.string().url(),
      method: z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
      headers: z.record(z.string(), z.string()).optional(), body: z.string().optional(),
      auth: z.discriminatedUnion("kind", [z.object({ kind: z.literal("bearer") }),
        z.object({ kind: z.literal("header"), name: z.string() }),
        z.object({ kind: z.literal("basic"), username: z.string() })]),
      timeoutMs: z.number().int().positive().optional(), reason: z.string().optional()
    }
  },
  async ({ handle, url, method, headers, body, auth, timeoutMs, reason }) => {
    const secret = await store.getSecretRecord(handle);
    const action = buildHttpRequestAction({ url, method, headers: headers || {}, body, auth }, timeoutMs, secret.policy.injectEnv);
    const request = await store.createRequest(handle, action, reason || "Agent requested an owned HTTPS operation.", mcpAgentContext());
    return asText({ approvalRequired: request.state !== "approved", request });
  }
);

server.registerTool(
  "sgw_execute_request",
  {
    title: "Execute Approved Request",
    description: "Execute a previously approved local request and return sanitized output.",
    inputSchema: {
      requestId: z.string().min(1)
    }
  },
  async ({ requestId }) => finishOrDefer("sgw_execute_request", () => executeApprovedRequest(store, requestId, { operationsOnly }))
);

server.registerTool(
  "sgw_wait_execution",
  {
    title: "Wait For Running Execution",
    description: "Get the result of an execution that answered with running: true. Returns the same sanitized result, or running: true again if it needs more time.",
    inputSchema: {
      runId: z.string().min(1),
      waitMs: z.number().int().nonnegative().optional()
    }
  },
  async ({ runId, waitMs }) => longRunReply(await longRuns.wait(runId, waitMs))
);

server.registerTool(
  "sgw_report_issue",
  {
    title: "File an s-gw Issue",
    description: `${ISSUE_REPORT_GUIDANCE} The issue is saved in the local s-gw store and nothing is sent anywhere. This tool cannot submit it; submitting to the s-gw maintainers is the user's step, from the s-gw console. Returns the exact sanitized text that was saved, or the reasons it was refused so you can rewrite it.`,
    inputSchema: {
      kind: z.enum(["fix", "feature"]).describe("fix for a bug or blocking behaviour, feature for a missing capability"),
      title: z.string().min(1).max(4000).describe("One line summary"),
      whatHappened: z.string().min(1).max(20000).describe("What happened, or what is missing, in plain words"),
      stepsToReproduce: z.string().min(1).max(20000).describe("Numbered steps in plain words, no code or paths"),
      expected: z.string().min(1).max(20000),
      actual: z.string().min(1).max(20000),
      tried: z.string().max(20000).optional().describe("What you already tried, in plain words")
    }
  },
  async (input) => {
    try {
      const result = await store.fileIssueReport(input, mcpAgentContext());
      return asText({
        ok: true,
        merged: result.merged,
        replacedWithPlaceholders: result.replaced,
        saved: result.report,
        next: result.merged
          ? "An open issue with the same title already exists, so its repeat count went up. Nothing was sent anywhere."
          : "Saved locally. Nothing was sent anywhere. The user can review and submit it from the Issues tab in the s-gw console."
      });
    } catch (error) {
      if (error instanceof IssueReportRejected) {
        return asText({ ok: false, error: "report_rejected", problems: error.problems, refusals: error.issues, message: error.message });
      }
      throw error;
    }
  }
);

// Experimental and off by default: these tools only exist once an operator enabled the feature.
if (!operationsOnly && browserEnrollmentEnabled(store.home)) {
const enrollmentField = z.object({
  name: z.string().min(1),
  type: z.enum(["api-token", "ssh-key", "private-key", "password", "credential", "access-key", "unknown"]),
  selector: z.string().min(1),
  injectEnv: z.string().optional()
});

server.registerTool(
  "sgw_browser_enrollment_request",
  {
    title: "Request Protected Browser Enrollment (experimental)",
    description: "Ask s-gw to capture a credential the browser page shows (for example an OAuth client ID and secret) straight into the store through the s-gw browser extension. Returns an intent ID; poll sgw_browser_enrollment_status for typed handles. You never receive the values.",
    inputSchema: {
      origin: z.string().min(1),
      fields: z.array(enrollmentField).min(1).max(4),
      intendedUse: z.string().min(1),
      ttlMs: z.number().int().positive().optional()
    }
  },
  async ({ origin, fields, intendedUse, ttlMs }) => enrollmentReply(async () => intentReply(
    await store.createBrowserEnrollment({ origin, fields, intendedUse, ttlMs }, mcpAgentContext())
  ))
);

server.registerTool(
  "sgw_browser_enrollment_status",
  {
    title: "Browser Enrollment Status (experimental)",
    description: "Show the state of a browser enrollment intent and, once enrolled, its typed handles. Never returns credential values.",
    inputSchema: {
      intentId: z.string().min(1)
    }
  },
  async ({ intentId }) => enrollmentReply(async () => intentReply(await store.getBrowserEnrollment(intentId)))
);

server.registerTool(
  "sgw_browser_enrollment_cancel",
  {
    title: "Cancel Browser Enrollment (experimental)",
    description: "Cancel a pending or approved browser enrollment intent before capture.",
    inputSchema: {
      intentId: z.string().min(1)
    }
  },
  async ({ intentId }) => enrollmentReply(async () => intentReply(await store.decideBrowserEnrollment(intentId, "cancel")))
);
}

async function enrollmentReply(work: () => Promise<unknown>) {
  try {
    return asText(await work());
  } catch (error) {
    if (error instanceof BrowserEnrollmentError) {
      return asText({ ok: false, error: error.code, message: error.message });
    }
    throw error;
  }
}

function asText(value: unknown) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(value, null, 2)
      }
    ]
  };
}

await server.connect(new StdioServerTransport());

}
