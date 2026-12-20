import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { chmod, mkdir, open, readFile } from "node:fs/promises";
import type { Socket } from "node:net";
import { browserEnrollmentDir, hostKeyPath } from "./browser-enrollment.js";

// Line-delimited JSON over a Unix socket in a 0700 directory, with a mutual HMAC
// handshake on a host key only the user's own s-gw files hold. Each side proves it
// knows the key before the host sends anything sensitive.

export const MAX_FRAME_BYTES = 256 * 1024;
const HOST_LABEL = "s-gw-browser-host-v1";
const BROKER_LABEL = "s-gw-browser-broker-v1";

export async function ensureEnrollmentDir(home?: string): Promise<string> {
  const dir = browserEnrollmentDir(home);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await chmod(dir, 0o700);
  return dir;
}

export async function ensureHostKey(home?: string): Promise<Buffer> {
  await ensureEnrollmentDir(home);
  const keyFile = hostKeyPath(home);
  try {
    const handle = await open(keyFile, "wx", 0o600);
    try {
      await handle.writeFile(`${randomBytes(32).toString("hex")}\n`);
    } finally {
      await handle.close();
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  return readHostKey(home);
}

export async function readHostKey(home?: string): Promise<Buffer> {
  const raw = (await readFile(hostKeyPath(home), "utf8")).trim();
  if (!/^[0-9a-f]{64}$/.test(raw)) {
    throw new Error("The browser enrollment host key is malformed.");
  }
  return Buffer.from(raw, "hex");
}

export function hostProof(key: Buffer, serverNonce: string, clientNonce: string): string {
  return createHmac("sha256", key).update(`${HOST_LABEL}|${serverNonce}|${clientNonce}`).digest("base64url");
}

export function brokerProof(key: Buffer, serverNonce: string, clientNonce: string): string {
  return createHmac("sha256", key).update(`${BROKER_LABEL}|${clientNonce}|${serverNonce}`).digest("base64url");
}

export function proofMatches(expected: string, actual: unknown): boolean {
  if (typeof actual !== "string") return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(actual);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function freshNonce(): string {
  return randomBytes(32).toString("base64url");
}

export function writeFrame(socket: Socket, value: unknown): void {
  socket.write(`${JSON.stringify(value)}\n`);
}

// Reads one JSON line at a time. Oversized or malformed frames end the connection.
export function frameReader(socket: Socket, onFrame: (frame: Record<string, unknown>) => void, onError: (error: Error) => void): void {
  let buffered = "";
  socket.setEncoding("utf8");
  socket.on("data", (chunk: string) => {
    buffered += chunk;
    if (buffered.length > MAX_FRAME_BYTES) {
      buffered = "";
      onError(new Error("frame_too_large"));
      return;
    }
    let newline = buffered.indexOf("\n");
    while (newline >= 0) {
      const line = buffered.slice(0, newline);
      buffered = buffered.slice(newline + 1);
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        onError(new Error("invalid_frame"));
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        onError(new Error("invalid_frame"));
        return;
      }
      onFrame(parsed as Record<string, unknown>);
      newline = buffered.indexOf("\n");
    }
  });
}
