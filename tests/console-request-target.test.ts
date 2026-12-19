import { describe, expect, it } from "vitest";
import { requestTarget, requestTargetPreview } from "../src/console-ui/src/lib/format.js";
import type { RequestRecord } from "../src/console-ui/src/lib/types.js";

const request: RequestRecord = {
  id: "synthetic-fixture", handle: "fixture-handle", reason: "", state: "executing",
  createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z",
  action: { kind: "env_command", command: "/fixture/tool", args: [], injectEnv: "FIXTURE", timeoutMs: 1000 }
};

describe("read-only request target previews", () => {
  it("shows the HTTP origin and path while preserving the established full target", () => {
    const url = "https://user:synthetic@fixture.invalid:8443/route?trace=fixture-query#fixture-fragment";
    const http = {
      ...request, action: { ...request.action, kind: "http_request", http: {
        url, method: "GET", headers: {}, auth: { kind: "bearer" }
      } }
    };
    expect(requestTargetPreview(http)).toBe("https://fixture.invalid:8443/route");
    expect(requestTarget(http)).toBe(url);
    expect(requestTargetPreview({ ...http, action: { ...http.action, http: { ...http.action.http, url: "invalid?trace=fixture-query" } } })).toBe("HTTPS operation");
  });

  it("uses known command presentation fields and leaves the legacy operand lookup intact", () => {
    const command = { ...request, action: { ...request.action, args: ["--", "fixture-operand"] } };
    expect(requestTargetPreview(command)).toBe("FIXTURE");
    expect(requestTarget(command)).toBe("fixture-operand");
    expect(requestTargetPreview({ ...command, action: { ...command.action, workingDir: "/fixture/work" } })).toBe("/fixture/work");
    const inline = { ...request, action: { ...request.action, args: ["-e", "fixture-inline"] } };
    expect(requestTargetPreview(inline)).toBe("tool inline script");
    expect(requestTargetPreview({ ...command, action: { ...command.action, injectEnv: "" } })).toBe("local command");
  });

  it("preserves the established SSH host and port presentation", () => {
    const ssh = { ...request, action: { ...request.action, kind: "ssh_session", ssh: { target: "fixture.invalid", port: 2222 } } };
    expect(requestTargetPreview(ssh)).toBe("fixture.invalid:2222");
    expect(requestTargetPreview(ssh)).toBe(requestTarget(ssh));
  });
});
