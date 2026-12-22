import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync } from "node:fs";
import { chmod, mkdir, rename, unlink, writeFile } from "node:fs/promises";
import { createServer, request as httpRequest, type Server } from "node:http";
import path from "node:path";

// Opt-in console pairing. With it off nothing in this file runs and the console keeps
// handing its token to whoever loads the page, exactly as before.

const settingsFile = "console-settings.json";
const codeLifetimeMs = 2 * 60 * 1000;
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const maxOpenCodes = 32;
const maxSessions = 16;
const maxFailedRedeemsPerMinute = 10;
export const pairingCookieName = "sgw_console_session";

export interface ConsoleSettings {
  pairing: boolean;
}

export interface PairingSession {
  id: string;
  proof: string;
  expiresAt: number;
}

export function consolePairingSupported(platform: NodeJS.Platform = process.platform): boolean {
  // Native clients that can open a paired console exist on macOS only for now.
  return platform === "darwin";
}

export function readConsoleSettings(home: string): ConsoleSettings {
  const file = path.join(home, settingsFile);
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch {
    return { pairing: false };
  }
  try {
    const parsed = JSON.parse(raw) as Partial<ConsoleSettings>;
    return { pairing: parsed.pairing === true };
  } catch {
    // A damaged settings file must not silently drop protection someone turned on.
    throw new Error(`The console settings file ${file} is not valid JSON. Fix or remove it, then retry.`);
  }
}

export async function writeConsoleSettings(home: string, settings: ConsoleSettings): Promise<void> {
  await mkdir(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, settingsFile);
  const tmp = `${file}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  await writeFile(tmp, `${JSON.stringify({ pairing: settings.pairing }, null, 2)}\n`, { mode: 0o600 });
  await rename(tmp, file);
}

export function pairingSocketPath(home: string, port: number): string {
  return path.join(home, "run", `console-${port}.sock`);
}

export class PairingState {
  private codes = new Map<string, number>();
  private sessions = new Map<string, PairingSession>();
  private failed = 0;
  private failedWindowEndsAt = 0;

  mintCode(now = Date.now()): { code: string; expiresAt: number } {
    this.prune(now);
    if (this.codes.size >= maxOpenCodes) {
      const oldest = this.codes.keys().next().value;
      if (oldest !== undefined) this.codes.delete(oldest);
    }
    const code = randomBytes(24).toString("base64url");
    const expiresAt = now + codeLifetimeMs;
    this.codes.set(code, expiresAt);
    return { code, expiresAt };
  }

  redeem(code: string, now = Date.now()): PairingSession | undefined {
    if (now >= this.failedWindowEndsAt) {
      this.failed = 0;
      this.failedWindowEndsAt = now + 60_000;
    }
    if (this.failed >= maxFailedRedeemsPerMinute) return undefined;

    this.prune(now);
    let matched: string | undefined;
    for (const candidate of this.codes.keys()) {
      if (sameSecret(code, candidate)) matched = candidate;
    }
    if (!matched) {
      this.failed += 1;
      return undefined;
    }

    this.codes.delete(matched);
    if (this.sessions.size >= maxSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) this.sessions.delete(oldest);
    }
    const session: PairingSession = {
      id: randomBytes(32).toString("base64url"),
      proof: randomBytes(24).toString("base64url"),
      expiresAt: now + sessionLifetimeMs
    };
    this.sessions.set(session.id, session);
    return session;
  }

  sessionFromCookie(cookieHeader: string | undefined, now = Date.now()): PairingSession | undefined {
    const values = String(cookieHeader || "")
      .split(";")
      .map((part) => part.trim())
      .filter((part) => part.startsWith(`${pairingCookieName}=`))
      .map((part) => part.slice(pairingCookieName.length + 1));
    if (values.length !== 1) return undefined;

    this.prune(now);
    for (const session of this.sessions.values()) {
      if (sameSecret(values[0], session.id)) return session;
    }
    return undefined;
  }

  private prune(now: number): void {
    for (const [code, expiresAt] of this.codes) {
      if (now >= expiresAt) this.codes.delete(code);
    }
    for (const [id, session] of this.sessions) {
      if (now >= session.expiresAt) this.sessions.delete(id);
    }
  }
}

export function sessionCookie(session: PairingSession): string {
  const maxAge = Math.max(0, Math.floor((session.expiresAt - Date.now()) / 1000));
  return `${pairingCookieName}=${session.id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

export function sameSecret(value: string, expected: string): boolean {
  const actual = Buffer.from(value);
  const wanted = Buffer.from(expected);
  if (actual.length !== wanted.length) return false;
  return timingSafeEqual(actual, wanted);
}

// The socket lives in a directory only this user can enter, so anything that
// connects already runs as this user (or root). That keeps other OS users and
// network peers from minting codes; it does not tell this user's processes apart.
export async function startPairingSocket(home: string, port: number, state: PairingState): Promise<{ path: string; close: () => Promise<void> }> {
  const socketPath = pairingSocketPath(home, port);
  ensurePrivateRunDir(path.dirname(socketPath));
  if (existsSync(socketPath)) {
    const info = lstatSync(socketPath);
    if (!info.isSocket()) throw new Error(`Refusing to replace ${socketPath}: it is not a socket.`);
    await unlink(socketPath);
  }

  const server: Server = createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/pairing") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unknown pairing route." }));
      return;
    }
    const minted = state.mintCode();
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify({ code: minted.code, expiresAt: new Date(minted.expiresAt).toISOString() }));
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      resolve();
    });
  });
  await chmod(socketPath, 0o600);

  return {
    path: socketPath,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await unlink(socketPath).catch(() => undefined);
    }
  };
}

export async function requestPairingCode(home: string, port: number, timeoutMs = 3_000): Promise<string> {
  const socketPath = pairingSocketPath(home, port);
  if (!existsSync(socketPath)) {
    throw new Error(`Console pairing is on, but no paired console is listening for port ${port}. Start it with \`s-gw start\` or \`s-gw console\`.`);
  }

  return new Promise<string>((resolve, reject) => {
    const req = httpRequest({ socketPath, method: "POST", path: "/pairing", timeout: timeoutMs }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { code?: unknown };
          if (res.statusCode !== 200 || typeof body.code !== "string") {
            reject(new Error("The console did not return a pairing code."));
            return;
          }
          resolve(body.code);
        } catch {
          reject(new Error("The console returned an unreadable pairing response."));
        }
      });
    });
    req.on("timeout", () => req.destroy(new Error("Timed out asking the console for a pairing code.")));
    req.on("error", reject);
    req.end();
  });
}

export function pairedLaunchUrl(consoleUrl: string, code: string, pathname?: string): string {
  const url = new URL(consoleUrl);
  if (pathname) url.pathname = pathname.startsWith("/") ? pathname : `/${pathname}`;
  // Fragment, so the code never reaches server logs, Referer headers or history sync as a query.
  url.hash = `pair=${code}`;
  return url.toString();
}

function ensurePrivateRunDir(dir: string): void {
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const info = lstatSync(dir);
  if (!info.isDirectory() || info.isSymbolicLink()) {
    throw new Error(`Refusing to use ${dir} for the pairing socket: it is not a plain directory.`);
  }
  if (typeof process.getuid === "function" && info.uid !== process.getuid()) {
    throw new Error(`Refusing to use ${dir} for the pairing socket: it is owned by another user.`);
  }
  if ((info.mode & 0o077) !== 0) {
    throw new Error(`Refusing to use ${dir} for the pairing socket: it must be private (mode 700).`);
  }
}
