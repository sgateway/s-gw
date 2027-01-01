import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

let tmpHome = "";
let testEnv: NodeJS.ProcessEnv;

const repoRoot = process.cwd();
const tsxCli = path.join(repoRoot, "node_modules", "tsx", "dist", "cli.mjs");

beforeEach(async () => {
  tmpHome = await mkdtemp(path.join(os.tmpdir(), "sgw-mcp-e2e-"));
  testEnv = {
    ...process.env,
    SGW_HOME: tmpHome,
    SGW_RECOVERY_HOME: `${tmpHome}-recovery`,
    SGW_MASTER_PASSPHRASE: "mcp e2e passphrase",
    SGW_DISABLE_KEYCHAIN: "1"
  };
});

afterEach(async () => {
  if (tmpHome) {
    await rm(tmpHome, { recursive: true, force: true });
    await rm(`${tmpHome}-recovery`, { recursive: true, force: true });
  }
});

describe("MCP end-to-end flow", () => {
  it("warns only for distinct overlapping values in both tools and persistence modes", async () => {
    runCli(["init"]);
    const a = "abcdefghijklmnopqrstuvwx";
    const b = "qrstuvwxyz0123456789ABCD";
    const repeated = "abcdefghabcdefghabcdefgh";
    const cases = [
      { text: `🔐 ${a}${b.slice(8)}\nTOKEN=${a}\nAuthorization: Bearer ${b}`, values: [a, b], warning: true },
      { text: `${repeated}abcdefgh\nTOKEN=${repeated}`, values: [repeated], warning: false },
      { text: `TOKEN=${a}\nAuthorization: Bearer ${b}`, values: [a, b], warning: false }
    ];
    const file = path.join(tmpHome, "synthetic-overlaps.txt");
    const client = await connect({});
    try {
      for (const item of cases) {
        await writeFile(file, item.text);
        for (const persist of [false, true]) {
          for (const name of ["sgw_scan_text", "sgw_scan_file"]) {
            const args = name === "sgw_scan_text" ? { text: item.text, persist } : { path: file, persist };
            const response = await client.callTool({ name, arguments: args });
            expect(response.isError).not.toBe(true);
            for (const value of item.values) expect(JSON.stringify(response).includes(value)).toBe(false);
            const result = JSON.parse(response.content[0].text);
            expect(result.findings).toHaveLength(item.values.length);
            expect(result.findings.map((f: { start: number; end: number }) => item.text.slice(f.start, f.end))).toEqual(item.values);
            expect(result.findings.every((f: { handle: string }) => persist ? !f.handle.startsWith("s-gw:preview:") : f.handle.startsWith("s-gw:preview:"))).toBe(true);
            expect(result.warnings?.map((w: { code: string }) => w.code)).toEqual(item.warning ? ["overlapping_distinct_values"] : undefined);
            if (item.text.startsWith("🔐") || item.text.startsWith(repeated)) {
              expect(result.overlapRecipes.length).toBeGreaterThan(0);
              const known = new Map<string, string>(result.findings.map((f: { handle: string; start: number; end: number }) => [f.handle, item.text.slice(f.start, f.end)]));
              for (const recipe of result.overlapRecipes) {
                const recovered = recipe.pieces.map((p: { handle: string; start: number; end: number }) => known.get(p.handle)!.slice(p.start, p.end)).join("");
                expect(recovered).toBe(item.text.slice(recipe.originalStart, recipe.originalEnd));
                expect(result.tokenizedText.slice(recipe.outputStart, recipe.outputEnd)).toMatch(/^<<SGW_SECRET:/);
              }
            } else expect(result.overlapRecipes).toBeUndefined();
          }
        }
      }
    } finally {
      await client.close();
    }
  }, 30_000);

  it("does not return repeated detected values from either preview scan tool", async () => {
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const text = `🔐 **Provider Token:** ${value}\nAuthorization: Bearer ${value}\n${value}`;
    const file = path.join(tmpHome, "synthetic-input.txt");
    await writeFile(file, text);
    const client = await connect();
    try {
      const tools = await client.listTools();
      const description = tools.tools.find(tool => tool.name === "sgw_scan_file")?.description;
      expect(description).toContain("Persist defaults to true");
      expect(description).toContain("persist=false previews handles without enrolling secrets");
      for (const [name, args] of [
        ["sgw_scan_text", { text, persist: false }],
        ["sgw_scan_file", { path: file, persist: false }]
      ] as const) {
        const response = await client.callTool({ name, arguments: args });
        expect(response.isError).not.toBe(true);
        expect(JSON.stringify(response).includes(value)).toBe(false);
        const result = JSON.parse(response.content[0].text);
        expect(result.findings).toHaveLength(1);
        expect(result.findings[0].start).toBe(text.indexOf(value, text.indexOf("Authorization")));
        expect(result.findings[0].end).toBe(result.findings[0].start + value.length);
        expect(result.findings[0].handle).toMatch(/^s-gw:preview:/);
      }
    } finally {
      await client.close();
    }
  }, 20_000);

  it("enrolls a file finding by default but not in preview", async () => {
    runCli(["init"]);
    const value = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    const file = path.join(tmpHome, "synthetic-input.txt");
    await writeFile(file, `TOKEN=${value}`);
    const client = await connect({});
    try {
      const preview = await client.callTool({ name: "sgw_scan_file", arguments: { path: file, persist: false } });
      expect(preview.isError).not.toBe(true);
      const previewResult = JSON.parse(preview.content[0].text);
      expect(previewResult.findings[0].handle).toMatch(/^s-gw:preview:/);
      let listed = await client.callTool({ name: "sgw_list_handles", arguments: {} });
      expect(JSON.parse(listed.content[0].text)).toHaveLength(0);
      const saved = await client.callTool({ name: "sgw_scan_file", arguments: { path: file } });
      expect(saved.isError).not.toBe(true);
      expect(JSON.stringify(saved).includes(value)).toBe(false);
      const savedResult = JSON.parse(saved.content[0].text);
      listed = await client.callTool({ name: "sgw_list_handles", arguments: {} });
      expect(JSON.parse(listed.content[0].text).map((item: { handle: string }) => item.handle)).toEqual([savedResult.findings[0].handle]);
    } finally {
      await client.close();
    }
  }, 20_000);
  it("starts through the primary CLI", async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [tsxCli, "src/cli.ts", "mcp"],
      cwd: repoRoot,
      env: testEnv as Record<string, string>,
      stderr: "pipe"
    });
    const client = new Client({ name: "codex-mcp-client", version: "0.0.1" });

    await client.connect(transport);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toContain("sgw_request_execution");
      expect(tools.tools.map((tool) => tool.name)).toContain("sgw_run_execution");
    } finally {
      await client.close();
    }
  }, 20_000);

  it("denies execution before approval and returns sanitized output after approval", async () => {
    runCli(["init"]);
    const addPayload = JSON.parse(
      runCli(
        [
          "secret",
          "add",
          "--name",
          "mcp-e2e",
          "--type",
          "api-token",
          "--value-stdin",
          "--inject-env",
          "SGW_E2E_TOKEN",
          "--allow-command",
          process.execPath
        ],
        "mcp-e2e-secret-value-1234567890"
      )
    );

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
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toEqual(
        expect.arrayContaining(["sgw_list_handles", "sgw_request_execution", "sgw_run_execution", "sgw_execute_request"])
      );

      const handlesRes = await client.callTool({ name: "sgw_list_handles", arguments: {} });
      const handles = JSON.parse(handlesRes.content[0].text);
      expect(handles.some((handle: { handle: string }) => handle.handle === addPayload.handle)).toBe(true);

      const requestRes = await client.callTool({
        name: "sgw_request_execution",
        arguments: {
          handle: addPayload.handle,
          command: process.execPath,
          args: ["-e", "console.log(process.env.SGW_E2E_TOKEN)"],
          injectEnv: "SGW_E2E_TOKEN",
          reason: "vitest mcp e2e"
        }
      });
      const requestPayload = JSON.parse(requestRes.content[0].text);
      expect(requestPayload.approvalRequired).toBe(true);
      expect(requestPayload.request.id).toMatch(/^req_/);
      expect(requestPayload.request.agentName).toBe("Codex");
      expect(requestPayload.request.agentSource).toBe("mcp-client");

      const early = await client.callTool({
        name: "sgw_execute_request",
        arguments: { requestId: requestPayload.request.id }
      });
      expect(early.isError).toBe(true);
      expect(early.content[0].text).toMatch(/approval|required|approved/i);

      runCli(["approve", requestPayload.request.id]);

      const executed = await client.callTool({
        name: "sgw_execute_request",
        arguments: { requestId: requestPayload.request.id }
      });
      expect(executed.isError).not.toBe(true);

      const summary = JSON.parse(executed.content[0].text);
      expect(summary.exitCode).toBe(0);
      expect(summary.stdout).not.toContain("mcp-e2e-secret-value");
      expect(summary.stdout).toContain(`<<SGW_SECRET:${addPayload.handle}>>`);
      expect(summary.proof).toMatch(/^s-gw-proof:/);
    } finally {
      await client.close();
    }
  }, 20_000);

  it("keeps the result of a command that outlives the client's request timeout", async () => {
    const { handle, requestId } = prepareSlowRequest(2_500);
    // the server answers after 400 ms; the client would give up after 1.5 s
    const client = await connect({ SGW_MCP_FOREGROUND_MS: "400" });
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toContain("sgw_wait_execution");

      const first = await client.callTool({ name: "sgw_execute_request", arguments: { requestId } }, undefined, { timeout: 1_500 });
      expect(first.isError).not.toBe(true);
      const pending = JSON.parse(first.content[0].text);
      expect(pending.running).toBe(true);
      expect(pending.runId).toMatch(/^run_/);
      expect(pending.operation).toBe("sgw_execute_request");

      let payload = pending;
      for (let i = 0; i < 20 && payload.running; i++) {
        const next = await client.callTool({ name: "sgw_wait_execution", arguments: { runId: pending.runId } }, undefined, { timeout: 1_500 });
        expect(next.isError).not.toBe(true);
        payload = JSON.parse(next.content[0].text);
      }
      expect(payload.running).toBeUndefined();
      expect(payload.exitCode).toBe(0);
      expect(payload.stdout).not.toContain("mcp-e2e-secret-value");
      expect(payload.stdout).toContain(`<<SGW_SECRET:${handle}>>`);
      expect(payload.proof).toMatch(/^s-gw-proof:/);

      const unknown = await client.callTool({ name: "sgw_wait_execution", arguments: { runId: "run_missing" } });
      expect(unknown.isError).toBe(true);
    } finally {
      await client.close();
    }
  }, 30_000);

  it("shows the failure this guards against when the budget is longer than the client waits", async () => {
    const { requestId } = prepareSlowRequest(2_500);
    const client = await connect({ SGW_MCP_FOREGROUND_MS: "600000" });
    try {
      await expect(
        client.callTool({ name: "sgw_execute_request", arguments: { requestId } }, undefined, { timeout: 1_000 })
      ).rejects.toThrow(/timed out/i);
    } finally {
      await client.close();
    }
  }, 30_000);
});

function prepareSlowRequest(delayMs: number): { handle: string; requestId: string } {
  runCli(["init"]);
  const added = JSON.parse(
    runCli(
      ["secret", "add", "--name", "mcp-e2e-slow", "--type", "api-token", "--value-stdin", "--inject-env", "SGW_E2E_TOKEN", "--allow-command", process.execPath],
      "mcp-e2e-secret-value-1234567890"
    )
  );
  const requested = JSON.parse(
    runCli([
      "request", "env-command", added.handle,
      "--command", process.execPath,
      "--inject-env", "SGW_E2E_TOKEN",
      "--arg", "-e",
      "--arg", `setTimeout(() => console.log(process.env.SGW_E2E_TOKEN), ${delayMs})`,
      "--reason", "vitest slow mcp e2e"
    ])
  );
  const requestId = requested.id ?? requested.request?.id;
  runCli(["approve", requestId]);
  return { handle: added.handle, requestId };
}

async function connect(extraEnv: Record<string, string>): Promise<Client> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [tsxCli, "src/mcp-server.ts"],
    cwd: repoRoot,
    env: { ...(testEnv as Record<string, string>), ...extraEnv },
    stderr: "pipe"
  });
  const client = new Client({ name: "codex-mcp-client", version: "0.0.1" });
  await client.connect(transport);
  return client;
}

function runCli(args: string[], input?: string): string {
  return execFileSync(process.execPath, [tsxCli, "src/cli.ts", ...args], {
    cwd: repoRoot,
    env: testEnv,
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"]
  });
}
