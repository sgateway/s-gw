import { Readable } from "node:stream";
import path from "node:path";
import type { RequestListener } from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import { startConsoleServer } from "../src/console-server.js";
import { executeApprovedRequest } from "../src/executor.js";
import { getSgwHome } from "../src/paths.js";
import type { SecretStore } from "../src/store.js";

// Stand-in server so the guard can be checked for binds the test host cannot really make
// (a DNS name, port 80) without touching the network.
const http = vi.hoisted(() => ({
  listener: undefined as RequestListener | undefined,
  address: { address: "127.0.0.1", port: 8718 }
}));

vi.mock("node:http", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:http")>(),
  createServer(listener: RequestListener) {
    http.listener = listener;
    return {
      once() {},
      off() {},
      listen(_port: number, _host: string, ready: () => void) { ready(); },
      address() { return http.address; },
      close(done: () => void) { done(); },
      closeIdleConnections() {},
      closeAllConnections() {}
    };
  }
}));

vi.mock("../src/executor.js", () => ({ executeApprovedRequest: vi.fn() }));

const token = "synthetic-console-fixture-token";

async function startFake(host: string, address: { address: string; port: number }) {
  http.address = address;
  const store = { init: vi.fn(), storePath: path.join(getSgwHome(), "synthetic-store.json") };
  return startConsoleServer({
    host,
    port: address.port,
    token,
    store: store as unknown as SecretStore,
    updateChecker: { check: vi.fn(), current: vi.fn() }
  });
}

function send(
  host: string,
  url = "/api/health",
  method = "GET",
  headers: Record<string, string> = {}
): Promise<{ status: number; body: string }> {
  const req = Object.assign(Readable.from([]), { url, method, headers: { host, ...headers } });
  return new Promise((resolve) => {
    let status = 0;
    const res = {
      writeHead(code: number) { status = code; },
      end(body?: string) { resolve({ status, body: String(body ?? "") }); }
    };
    http.listener!(req as Parameters<RequestListener>[0], res as unknown as Parameters<RequestListener>[1]);
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("console host guard on non-default binds", () => {
  it("never trusts a configured bind hostname and warns once at startup", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const running = await startFake("console.example", { address: "192.0.2.10", port: 8718 });
    try {
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).toContain("http://192.0.2.10:8718/");
      // The returned URL is the one the guard answers, not the refused hostname.
      expect(running.url).toBe("http://192.0.2.10:8718/");

      // A later DNS answer for the configured name must not open the console to that origin.
      expect((await send("console.example:8718", "/")).status).toBe(421);
      expect((await send("console.example.:8718", "/")).status).toBe(421);

      expect((await send("192.0.2.10:8718")).status).toBe(200);
      expect((await send("127.0.0.1:8718")).status).toBe(200);
      expect((await send("localhost:8718")).status).toBe(200);
    } finally {
      await running.close();
    }
  });

  it("does not warn for loopback names or IP literal binds", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    for (const host of ["127.0.0.1", "localhost", "::1", "0.0.0.0"]) {
      const running = await startFake(host, { address: host === "localhost" ? "127.0.0.1" : host, port: 8718 });
      await running.close();
    }
    expect(warn).not.toHaveBeenCalled();
  });

  it("accepts an IPv6 bind address and prints a usable URL", async () => {
    const running = await startFake("::1", { address: "::1", port: 8718 });
    try {
      expect(running.url).toBe("http://[::1]:8718/");
      expect((await send("[::1]:8718")).status).toBe(200);
    } finally {
      await running.close();
    }
  });

  it("handles the default port the same way with or without :80", async () => {
    const running = await startFake("127.0.0.1", { address: "127.0.0.1", port: 80 });
    try {
      expect((await send("127.0.0.1")).status).toBe(200);
      expect((await send("127.0.0.1:80")).status).toBe(200);
      expect((await send("localhost")).status).toBe(200);
      expect((await send("127.0.0.1:8718")).status).toBe(421);
    } finally {
      await running.close();
    }
  });

  it("does not pass executor path details to the client", async () => {
    const coreHint = "/opt/s-gw/dist/native/test-platform/s-gw-core";
    vi.mocked(executeApprovedRequest).mockRejectedValueOnce(new Error(`Rust execution core is unavailable: ${coreHint}`));
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const running = await startFake("127.0.0.1", { address: "127.0.0.1", port: 8718 });
    try {
      const result = await send("127.0.0.1:8718", "/api/requests/req_synthetic/execute", "POST", { "x-sgw-console-token": token });
      expect(result.status).toBe(500);
      expect(result.body).not.toContain(coreHint);
      expect(result.body).not.toContain("Rust execution core");
      expect(JSON.parse(result.body).error).toMatch(/unexpected error/i);
      const line = String(logged.mock.calls[0]?.[0]);
      expect(line).not.toContain(coreHint);
      expect(line).toContain("POST requests execute");
      expect(line).toContain("Error");
    } finally {
      await running.close();
    }
  });
});
