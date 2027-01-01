// Pins how the regular console shuts down, so the same file can run against main and
// against a candidate. It never deletes files or changes permissions; fixtures stay
// under $TMPDIR/sgw-legacy-shutdown-*.
import { mkdtemp } from "node:fs/promises";
import { connect, type Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { startConsoleServer } from "../src/console-server.js";

let oldEnv: NodeJS.ProcessEnv;

beforeEach(async () => {
  oldEnv = { ...process.env };
  const root = await mkdtemp(path.join(os.tmpdir(), "sgw-legacy-shutdown-"));
  process.env.SGW_HOME = path.join(root, "state");
  process.env.SGW_RECOVERY_HOME = path.join(root, "recovery");
  process.env.SGW_MASTER_PASSPHRASE = "legacy shutdown synthetic passphrase";
  process.env.SGW_DISABLE_KEYCHAIN = "1";
  process.env.SGW_SECRET_BACKEND = "local";
  process.env.SGW_DISABLE_UPDATE_CHECK = "1";
});

afterEach(() => {
  process.env = oldEnv;
});

function openSocket(url: string): Promise<Socket> {
  const { port } = new URL(url);
  return new Promise((resolve, reject) => {
    const socket = connect(Number(port), "127.0.0.1", () => resolve(socket));
    socket.once("error", reject);
  });
}

function closedAt(socket: Socket, start: number): Promise<number> {
  return new Promise((resolve) => {
    socket.on("error", () => {});
    socket.once("close", () => resolve(Date.now() - start));
  });
}

describe("regular console shutdown", () => {
  it("ends an idle keep-alive connection at once and a request still in flight shortly after", async () => {
    const running = await startConsoleServer({ port: 0 });
    const host = new URL(running.url).host;

    // Idle: a finished keep-alive request.
    const idle = await openSocket(running.url);
    await new Promise<void>((resolve) => {
      idle.once("data", () => resolve());
      idle.write(`GET /api/health HTTP/1.1\r\nHost: ${host}\r\nConnection: keep-alive\r\n\r\n`);
    });

    // In flight: a request whose body never finishes arriving.
    const busy = await openSocket(running.url);
    busy.write(`POST /api/scan HTTP/1.1\r\nHost: ${host}\r\nContent-Type: application/json\r\nX-SGW-Console-Token: ${running.token}\r\nContent-Length: 1000\r\n\r\n{"text":`);
    await new Promise((resolve) => setTimeout(resolve, 100));

    const start = Date.now();
    const idleClosed = closedAt(idle, start);
    const busyClosed = closedAt(busy, start);
    await running.close();
    const closeDone = Date.now() - start;

    const idleMs = await idleClosed;
    const busyMs = await busyClosed;
    expect(idleMs).toBeLessThan(200);
    // Main gives in-flight requests about 250 ms, then closes them.
    expect(busyMs).toBeGreaterThanOrEqual(200);
    expect(busyMs).toBeLessThan(2000);
    expect(closeDone).toBeGreaterThanOrEqual(200);
    expect(closeDone).toBeLessThan(2000);
  });
});
