import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import path from "node:path";
import type { RequestListener } from "node:http";
import { describe, expect, it, vi } from "vitest";
import { startConsoleServer } from "../src/console-server.js";
import { getSgwHome } from "../src/paths.js";
import type { SecretStore } from "../src/store.js";

const http = vi.hoisted(() => ({ listener: undefined as RequestListener | undefined }));

vi.mock("node:http", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:http")>(),
  createServer(listener: RequestListener) {
    http.listener = listener;
    return {
      once() {},
      off() {},
      listen(_port: number, _host: string, ready: () => void) { ready(); },
      address() { return { port: 1 }; },
      close(done: () => void) { done(); },
      closeIdleConnections() {},
      closeAllConnections() {}
    };
  }
}));

let everyCodeUnit = "SYNTH";
for (let code = 0; code < 0x10000; code++) everyCodeUnit += String.fromCharCode(code);

describe("console credential creation diagnostic response", () => {
  const value = "  \tSYNTHETIC-INVALID-VALUE\r\n\r\nsynthetic café \t\r\n";
  const diagnostic = "Credential helper status 17. Unlock the user keyring.";
  const lf = value.replaceAll("\r\n", "\n");

  it.each([
    { label: "literal CRLF echo", type: "private-key", failure: `${diagnostic} Value: ${value}`, status: 400, shown: `${diagnostic} Value: [submitted value]` },
    { label: "JSON-escaped echo", type: "access-key", failure: `${diagnostic} Value: ${JSON.stringify(lf.trim())}`, status: 400, shown: `${diagnostic} Value: "[submitted value]"` },
    { label: "actionable provider code", type: "password", failure: diagnostic, status: 500 },
    { label: "opaque provider detail", type: "credential", failure: "Provider denied operation. Context: fixture status 17.", status: 409 },
    { label: "unrelated synthetic value", type: "api-token", failure: "Provider output: GENERATED-SEPARATE-VALUE.", status: 500 },
    { label: "malformed body", type: "api-token", failure: "", status: 400, malformed: true }
  ] as const)("returns the expected diagnostic and status for $label", async ({ type, failure, status, ...testCase }) => {
    const shown = "shown" in testCase ? testCase.shown : failure;
    const addKeychainSecret = vi.fn().mockRejectedValue(new Error(failure));
    const store = { init: vi.fn(), storePath: path.join(getSgwHome(), "synthetic-store.json"), addKeychainSecret };
    const token = "synthetic-console-fixture-token";
    const consoleServer = await startConsoleServer({
      token,
      store: store as unknown as SecretStore,
      updateChecker: { check: vi.fn(), current: vi.fn() }
    });
    try {
      const body = "malformed" in testCase
        ? "SYNTHETIC-MALFORMED-JSON"
        : JSON.stringify({ name: "synthetic credential", type, value, backend: "keychain" });
      const req = Object.assign(Readable.from([body]), {
        url: "/api/secrets", method: "POST", headers: { host: "127.0.0.1:1", "x-sgw-console-token": token }
      });
      const writeHead = vi.fn();
      const response = await new Promise<string>((end) => {
        http.listener!(req as Parameters<RequestListener>[0], { writeHead, end } as unknown as Parameters<RequestListener>[1]);
      });
      const malformedError = "malformed" in testCase ? "Malformed JSON request body." : null;
      expect(writeHead).toHaveBeenCalledWith(status, {
        "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"
      });
      expect(response === JSON.stringify({ error: malformedError ?? shown }, null, 2) + "\n").toBe(true);
      if ("malformed" in testCase) expect(addKeychainSecret).not.toHaveBeenCalled();
      else {
        expect(addKeychainSecret).toHaveBeenCalledOnce();
        const [input] = addKeychainSecret.mock.calls[0] as unknown as [{ value: string; type: string }];
        expect(input.value === value && input.type === type).toBe(true);
      }
      console.log("LEGACY_ENDPOINT", testCase.label, status, createHash("sha256").update(response).digest("hex"));
    } finally {
      await consoleServer.close();
    }
  });
  it.each([
    { label: "every repeat of the value", value: "SYNTHETIC-REPEAT-VALUE", failure: "Got SYNTHETIC-REPEAT-VALUE, then SYNTHETIC-REPEAT-VALUE.", shown: "Got [submitted value], then [submitted value].", status: 500 },
    { label: "a value shorter than four characters", value: "ab1", failure: "Helper rejected ab1 twice: ab1.", shown: "Helper rejected ab1 twice: ab1.", status: 500 },
    { label: "a value equal to the default marker", value: "[submitted value]", failure: "Invalid input [submitted value].", shown: "Invalid input [hidden].", status: 400 },
    { label: "a value inside the default marker", value: "submitted", failure: "Helper denied submitted, Value: submitted", shown: "Helper denied [hidden], Value: [hidden]", status: 409 },
    { label: "a value inside every marker", value: "hidden", failure: "Helper rejected hidden.", shown: "Helper rejected [submitted value].", status: 500 },
    { label: "overlapping matches", value: "XYXY", failure: "Unlock failed for XYXYXY then XYXYX.", shown: "Unlock failed for [submitted value] then [submitted value]X.", status: 409 },
    { label: "a value holding every UTF-16 code unit", value: everyCodeUnit, failure: `Invalid input ${everyCodeUnit}.`, shown: "Invalid input [submitted value].", status: 400 },
    { label: "a marker that would spell the value again", value: "e]ab", failure: "Helper echoed e]abab.", shown: "Helper echoed [hidden]ab.", status: 500 }
  ] as const)("masks $label", async ({ value: submitted, failure, shown, status }) => {
    const addKeychainSecret = vi.fn().mockRejectedValue(new Error(failure));
    const store = { init: vi.fn(), storePath: path.join(getSgwHome(), "synthetic-store.json"), addKeychainSecret };
    const token = "synthetic-console-fixture-token";
    const consoleServer = await startConsoleServer({
      token,
      store: store as unknown as SecretStore,
      updateChecker: { check: vi.fn(), current: vi.fn() }
    });
    try {
      const req = Object.assign(Readable.from([JSON.stringify({ name: "synthetic credential", type: "api-token", value: submitted, backend: "keychain" })]), {
        url: "/api/secrets", method: "POST", headers: { host: "127.0.0.1:1", "x-sgw-console-token": token }
      });
      const writeHead = vi.fn();
      const response = await new Promise<string>((end) => {
        http.listener!(req as Parameters<RequestListener>[0], { writeHead, end } as unknown as Parameters<RequestListener>[1]);
      });
      expect(writeHead).toHaveBeenCalledWith(status, {
        "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store"
      });
      expect(response === JSON.stringify({ error: shown }, null, 2) + "\n").toBe(true);
      if (submitted.length >= 4) {
        const decoded = (JSON.parse(response) as { error: string }).error;
        for (const raw of [submitted, submitted.replaceAll("\r\n", "\n")]) {
          for (const form of [raw, raw.trim(), JSON.stringify(raw.trim()).slice(1, -1)]) {
            if (form.length >= 4) expect(decoded.includes(form)).toBe(false);
          }
        }
      }
    } finally {
      await consoleServer.close();
    }
  });
});
