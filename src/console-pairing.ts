import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { mkdir, rename, writeFile } from "node:fs/promises";
import { createServer, request as httpRequest, type Server } from "node:http";
import { connect } from "node:net";
import path from "node:path";

// Opt-in console pairing. With it off nothing in this file runs and the console keeps
// handing its token to whoever loads the page, exactly as before.

const settingsFile = "console-settings.json";
const codeLifetimeMs = 2 * 60 * 1000;
const sessionLifetimeMs = 12 * 60 * 60 * 1000;
const maxOpenCodes = 32;
const maxSessions = 16;
const maxFailedRedeemsPerMinute = 10;
const socketClientTimeoutMs = 5_000;
export const pairingCookieName = "sgw_console_session";
export const pairingBootstrapPath = "/pair";
const resetHint = "Run `s-gw console pairing off` to reset it.";

export interface ConsoleSettings {
  pairing: boolean;
}

export interface PairingSession {
  id: string;
  proof: string;
  expiresAt: number;
}

export interface MintedCode {
  code: string;
  expiresAt: number;
  launchFile?: string;
}

export type RedeemResult =
  | { ok: true; session: PairingSession }
  | { ok: false; reason: "invalid" | "throttled" };

export function consolePairingSupported(platform: NodeJS.Platform = process.platform): boolean {
  // Native clients that can open a paired console exist on macOS only for now.
  return platform === "darwin";
}

// Only a missing file means "never turned on". Anything else we cannot read, or read
// but do not understand, stops the console rather than quietly dropping protection.
export function readConsoleSettings(home: string): ConsoleSettings {
  const file = path.join(home, settingsFile);
  let raw: string;
  try {
    raw = readFileSync(file, "utf8");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { pairing: false };
    throw new Error(`Could not read the console settings file ${file} (${code || "unknown error"}). ${resetHint}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`The console settings file ${file} is not valid JSON. ${resetHint}`);
  }
  const pairing = parsed && typeof parsed === "object" && !Array.isArray(parsed)
    ? (parsed as { pairing?: unknown }).pairing
    : undefined;
  if (typeof pairing !== "boolean") {
    throw new Error(`The console settings file ${file} has no true or false "pairing" value. ${resetHint}`);
  }
  return { pairing };
}

export async function writeConsoleSettings(home: string, settings: ConsoleSettings): Promise<void> {
  await mkdir(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, settingsFile);
  const tmp = `${file}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  await writeFile(tmp, `${JSON.stringify({ pairing: settings.pairing }, null, 2)}\n`, { mode: 0o600 });
  try {
    await rename(tmp, file);
  } catch (error) {
    rmSync(tmp, { force: true });
    throw new Error(`Could not write ${file}: ${(error as Error).message}. Remove whatever is at that path and retry.`);
  }
}

export function pairingSocketPath(home: string, port: number): string {
  return path.join(home, "run", `console-${port}.sock`);
}

export function launchUrlFor(consoleUrl: string, code: string, target?: string): string {
  const url = new URL(consoleUrl);
  url.pathname = pairingBootstrapPath;
  url.search = "";
  // Fragment, so the code never reaches server logs, Referer headers or history sync as a query.
  const to = target && isConsoleTarget(target) ? `&to=${encodeURIComponent(target)}` : "";
  url.hash = `code=${code}${to}`;
  return url.toString();
}

export function isConsoleTarget(value: string): boolean {
  return /^\/[A-Za-z0-9/_-]*(?:\?[A-Za-z0-9=&_.-]*)?$/u.test(value) && !value.startsWith("//");
}

// Errors and logs never get the one-time code.
export function redactLaunchUrl(url: string): string {
  const hash = url.indexOf("#");
  return hash < 0 ? url : `${url.slice(0, hash)}#…`;
}

export class PairingState {
  private codes = new Map<string, { expiresAt: number; launchFile?: string }>();
  private sessions = new Map<string, PairingSession>();
  private failed = 0;
  private failedWindowEndsAt = 0;

  mintCode(now = Date.now(), launch?: { dir: string; consoleUrl: string; target?: string }): MintedCode {
    this.prune(now);
    if (this.codes.size >= maxOpenCodes) {
      const oldest = this.codes.keys().next().value;
      if (oldest !== undefined) this.dropCode(oldest);
    }
    const code = randomBytes(24).toString("base64url");
    const expiresAt = now + codeLifetimeMs;
    const launchFile = launch ? writeLaunchFile(launch.dir, launchUrlFor(launch.consoleUrl, code, launch.target)) : undefined;
    this.codes.set(code, { expiresAt, launchFile });
    return { code, expiresAt, launchFile };
  }

  // A valid code always redeems. Only wrong guesses are throttled, so somebody spraying
  // bad codes cannot keep the real launch link from working.
  redeem(code: string, now = Date.now()): RedeemResult {
    this.prune(now);
    let matched: string | undefined;
    for (const candidate of this.codes.keys()) {
      if (sameSecret(code, candidate)) matched = candidate;
    }
    if (!matched) {
      if (now >= this.failedWindowEndsAt) {
        this.failed = 0;
        this.failedWindowEndsAt = now + 60_000;
      }
      this.failed += 1;
      return { ok: false, reason: this.failed > maxFailedRedeemsPerMinute ? "throttled" : "invalid" };
    }

    this.dropCode(matched);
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
    return { ok: true, session };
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

  prune(now = Date.now()): void {
    for (const [code, entry] of this.codes) {
      if (now >= entry.expiresAt) this.dropCode(code);
    }
    for (const [id, session] of this.sessions) {
      if (now >= session.expiresAt) this.sessions.delete(id);
    }
  }

  clear(): void {
    for (const code of [...this.codes.keys()]) this.dropCode(code);
    this.sessions.clear();
  }

  private dropCode(code: string): void {
    const entry = this.codes.get(code);
    this.codes.delete(code);
    if (entry?.launchFile) rmSync(entry.launchFile, { force: true });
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

// The browser opens this file instead of a URL, so the code never shows up in a
// launcher's process arguments, which other accounts can list on macOS.
function writeLaunchFile(dir: string, launchUrl: string): string {
  const file = path.join(dir, `launch-${randomBytes(12).toString("hex")}.html`);
  const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">` +
    `<meta http-equiv="refresh" content="0;url=${launchUrl}"><title>s-gw console</title></head>` +
    `<body><script>location.replace(${JSON.stringify(launchUrl)});</script></body></html>\n`;
  writeFileSync(file, html, { mode: 0o600, flag: "wx" });
  return file;
}

// The socket lives in a directory only this user can enter, under a home path nobody
// else can rewrite, so anything that connects already runs as this user (or root).
// That keeps other OS users and network peers from minting codes; it does not tell
// this user's processes apart.
export async function startPairingSocket(
  home: string,
  port: number,
  state: PairingState,
  consoleUrl: string
): Promise<{ path: string; close: () => Promise<void> }> {
  const socketPath = pairingSocketPath(home, port);
  const runDir = path.dirname(socketPath);
  assertTrustedHome(home);
  ensurePrivateRunDir(runDir);
  await clearStaleSocket(socketPath);

  const server: Server = createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/pairing") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unknown pairing route." }));
      return;
    }
    readSmallBody(req)
      .then((body) => {
        const launch = parseLaunchRequest(body);
        const minted = state.mintCode(Date.now(), launch ? { dir: runDir, consoleUrl, target: launch.target } : undefined);
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify({
          code: minted.code,
          expiresAt: new Date(minted.expiresAt).toISOString(),
          ...(minted.launchFile ? { launchFile: minted.launchFile } : {})
        }));
      })
      .catch(() => {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid pairing request." }));
      });
  });
  server.requestTimeout = socketClientTimeoutMs;
  server.headersTimeout = socketClientTimeoutMs;
  server.setTimeout(socketClientTimeoutMs, (socket) => socket.destroy());

  let bound: { dev: number; ino: number };
  try {
    bound = await bindPrivately(server, runDir, socketPath);
  } catch (error) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw error;
  }

  const sweeper = setInterval(() => state.prune(), 15_000);
  sweeper.unref();

  return {
    path: socketPath,
    close: async () => {
      clearInterval(sweeper);
      state.clear();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      removeIfSame(socketPath, bound);
    }
  };
}

// Bind inside a fresh private directory, tighten the mode, then move the socket into
// place, so there is never a moment where the final path holds a wider socket.
async function bindPrivately(server: Server, runDir: string, socketPath: string): Promise<{ dev: number; ino: number }> {
  const staging = mkdtempSync(path.join(runDir, ".bind-"));
  const stagedPath = path.join(staging, "s");
  try {
    await listenWithTightUmask(server, stagedPath);
    chmodSync(stagedPath, 0o600);
    renameSync(stagedPath, socketPath);
    const info = lstatSync(socketPath);
    return { dev: info.dev, ino: info.ino };
  } finally {
    rmSync(stagedPath, { force: true });
    rmdirSync(staging);
  }
}

async function listenWithTightUmask(server: Server, socketPath: string): Promise<void> {
  let previous: number | undefined;
  try {
    previous = process.umask(0o177);
  } catch {
    // Worker threads cannot change the umask; the private staging directory still covers it.
  }
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, () => {
        server.off("error", reject);
        resolve();
      });
      // The bind itself happens synchronously inside listen(), so the umask can go back now.
      if (previous !== undefined) {
        process.umask(previous);
        previous = undefined;
      }
    });
  } finally {
    if (previous !== undefined) process.umask(previous);
  }
}

async function clearStaleSocket(socketPath: string): Promise<void> {
  let info;
  try {
    info = lstatSync(socketPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  if (!info.isSocket()) {
    throw new Error(`Refusing to replace ${socketPath}: it is not a socket.`);
  }
  if (await socketAnswers(socketPath)) {
    throw new Error(`Another console already serves pairing at ${socketPath}. Stop it before starting a new one.`);
  }
  removeIfSame(socketPath, { dev: info.dev, ino: info.ino });
}

function socketAnswers(socketPath: string): Promise<boolean> {
  return new Promise((resolve) => {
    const client = connect(socketPath);
    const done = (answer: boolean) => {
      client.destroy();
      resolve(answer);
    };
    client.setTimeout(1_000, () => done(false));
    client.once("connect", () => done(true));
    client.once("error", () => done(false));
  });
}

function removeIfSame(file: string, identity: { dev: number; ino: number }): void {
  try {
    const info = lstatSync(file);
    if (info.dev === identity.dev && info.ino === identity.ino) unlinkSync(file);
  } catch {
    // Already gone.
  }
}

function readSmallBody(req: import("node:http").IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1024) {
        reject(new Error("too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseLaunchRequest(body: string): { target?: string } | undefined {
  if (!body.trim()) return undefined;
  const parsed = JSON.parse(body) as { launch?: { target?: unknown } };
  if (!parsed?.launch) return undefined;
  const target = parsed.launch.target;
  if (target !== undefined && (typeof target !== "string" || !isConsoleTarget(target))) {
    throw new Error("bad target");
  }
  return { target: target as string | undefined };
}

export class PairingSocketMissingError extends Error {}

export async function requestPairingCode(
  home: string,
  port: number,
  options: { launch?: { target?: string }; timeoutMs?: number } = {}
): Promise<MintedCode> {
  const socketPath = pairingSocketPath(home, port);
  try {
    lstatSync(socketPath);
  } catch {
    throw new PairingSocketMissingError(
      `Console pairing is on, but the console on port ${port} is not running with it. Restart it: run \`s-gw stop\`, then \`s-gw start\`.`
    );
  }

  const body = options.launch ? JSON.stringify({ launch: options.launch }) : "";
  return new Promise<MintedCode>((resolve, reject) => {
    const req = httpRequest({
      socketPath,
      method: "POST",
      path: "/pairing",
      timeout: options.timeoutMs ?? 3_000,
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) }
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { code?: unknown; expiresAt?: unknown; launchFile?: unknown };
          if (res.statusCode !== 200 || typeof parsed.code !== "string") {
            reject(new Error("The console did not return a pairing code."));
            return;
          }
          resolve({
            code: parsed.code,
            expiresAt: Date.parse(String(parsed.expiresAt)),
            ...(typeof parsed.launchFile === "string" ? { launchFile: parsed.launchFile } : {})
          });
        } catch {
          reject(new Error("The console returned an unreadable pairing response."));
        }
      });
    });
    req.on("timeout", () => req.destroy(new Error("Timed out asking the console for a pairing code.")));
    req.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "ECONNREFUSED" || error.code === "ENOENT") {
        reject(new PairingSocketMissingError(
          `The console on port ${port} is not answering pairing requests. Restart it: run \`s-gw stop\`, then \`s-gw start\`.`
        ));
        return;
      }
      reject(error);
    });
    req.end(body);
  });
}

// Every directory from the filesystem root down to the s-gw home must be one that only
// this user or root can rewrite (a root-owned sticky directory such as /tmp is fine).
// Both the path as given and the path with symlinks resolved are checked.
export function assertTrustedHome(home: string): void {
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (uid === undefined) return;
  const absolute = path.resolve(home);
  const checked = new Set<string>();
  for (const candidate of [absolute, realpathSync(absolute)]) {
    for (const dir of ancestors(candidate)) {
      if (checked.has(dir)) continue;
      checked.add(dir);
      const info = statSync(dir);
      const trustedOwner = info.uid === uid || info.uid === 0;
      const othersCanWrite = (info.mode & 0o022) !== 0;
      const stickyRoot = info.uid === 0 && (info.mode & 0o1000) !== 0;
      if (!trustedOwner || (othersCanWrite && !stickyRoot)) {
        throw new Error(`Refusing to use console pairing under ${dir}: other accounts could change it. Use an s-gw home under a private directory.`);
      }
    }
  }
  const own = statSync(absolute);
  if (own.uid !== uid || (own.mode & 0o022) !== 0) {
    throw new Error(`Refusing to use console pairing: ${absolute} must be owned by you and not writable by others.`);
  }
}

function ancestors(target: string): string[] {
  const out: string[] = [];
  let current = target;
  for (;;) {
    out.push(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return out;
}

function ensurePrivateRunDir(dir: string): void {
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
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
