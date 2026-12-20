import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync
} from "node:fs";
import path from "node:path";

// Pinned helpers are copied into s-gw's private directory and run from the copy, so the bytes that
// run are the bytes that were hashed even if the approved path is replaced before the spawn.
export const MAX_PINNED_HELPER_BYTES = 16 * 1024 * 1024;

export function normalizeSha256(input: string): string {
  const value = input.trim().toLowerCase().replace(/^sha256:/, "");
  if (!/^[0-9a-f]{64}$/.test(value)) {
    throw new Error("A SHA-256 digest must be 64 hexadecimal characters.");
  }
  return value;
}

export function assertPinnedHelperSupported(platform: NodeJS.Platform = process.platform): void {
  if (platform === "win32") {
    throw new Error(
      "Helper SHA-256 pinning is not supported on Windows yet because s-gw cannot prove the executed bytes there. " +
      "Remove the pin to use the existing unpinned behaviour."
    );
  }
}

// Reads the file through one descriptor so the size check, the bytes and the digest all describe the same file.
// O_NOFOLLOW refuses a final symlink and O_NONBLOCK keeps a FIFO swapped in at the path from hanging the open
// (the fstat below then refuses it); both are 0 where the platform lacks them, and pinning is refused on Windows anyway.
export function readHelperBytes(file: string): { bytes: Buffer; sha256: string } {
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error("A pinned helper must be a regular file.");
    }
    if (stat.size > MAX_PINNED_HELPER_BYTES) {
      throw new Error(`A pinned helper can be at most ${MAX_PINNED_HELPER_BYTES} bytes; this one is ${stat.size}.`);
    }
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const n = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (n === 0) {
        throw new Error("The helper changed size while it was being read.");
      }
      offset += n;
    }
    return { bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
  } finally {
    closeSync(fd);
  }
}

export function sha256OfHelper(file: string): string {
  assertPinnedHelperSupported();
  return readHelperBytes(file).sha256;
}

export function pinnedHelperDir(home: string): string {
  return path.join(home, "pinned-helpers");
}

function ownedByUs(stat: { uid: number }): boolean {
  return typeof process.getuid !== "function" || stat.uid === process.getuid();
}

function assertPrivateDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || !ownedByUs(stat) || (stat.mode & 0o077) !== 0) {
    throw new Error(`Pinned helper directory ${dir} must be a private directory owned by the current user.`);
  }
}

// Returns the private copy to execute. Throws unless the bytes read from `approvedPath` hash to `expected`.
export function stagePinnedHelper(home: string, approvedPath: string, expected: string): string {
  assertPinnedHelperSupported();
  const digest = normalizeSha256(expected);
  const { bytes, sha256 } = readHelperBytes(approvedPath);
  if (sha256 !== digest) {
    throw new Error(
      `Helper ${approvedPath} no longer matches its approved SHA-256 (approved ${digest}, found ${sha256}). Create a new request for the changed file.`
    );
  }

  const dir = pinnedHelperDir(home);
  assertPrivateDir(dir);
  const target = path.join(dir, digest);
  if (cachedCopyMatches(target, digest)) {
    return target;
  }

  const temp = path.join(dir, `.tmp-${randomBytes(8).toString("hex")}`);
  const fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o700);
  try {
    let written = 0;
    while (written < bytes.length) {
      written += writeSync(fd, bytes, written, bytes.length - written);
    }
    fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    unlinkSync(temp);
    throw error;
  }
  closeSync(fd);
  renameSync(temp, target);
  if (!cachedCopyMatches(target, digest)) {
    throw new Error("The staged helper copy could not be verified.");
  }
  return target;
}

// Type, owner, mode and content all come from one descriptor, so the cached copy cannot be swapped between the check and the read.
// O_NOFOLLOW refuses a symlink planted at the cache path; any failure means "not a usable copy" and the caller restages.
function cachedCopyMatches(target: string, digest: string): boolean {
  let fd: number;
  try {
    fd = openSync(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch {
    return false;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || !ownedByUs(stat) || (stat.mode & 0o022) !== 0 || (stat.mode & 0o100) === 0 || stat.size > MAX_PINNED_HELPER_BYTES) {
      return false;
    }
    const hash = createHash("sha256");
    const chunk = Buffer.alloc(64 * 1024);
    let seen = 0;
    for (;;) {
      const count = readSync(fd, chunk, 0, chunk.length, null);
      if (count === 0) break;
      seen += count;
      if (seen > stat.size) return false;
      hash.update(chunk.subarray(0, count));
    }
    return seen === stat.size && hash.digest("hex") === digest;
  } catch {
    return false;
  } finally {
    closeSync(fd);
  }
}

const interpreterNames = /^(python[\d.]*|pypy[\d.]*|node(js)?|deno|bun|ruby|perl|php|lua[\d.]*|Rscript|bash|sh|zsh|dash|ksh|fish|pwsh|env)$/i;

export function isInterpreterCommand(file: string): boolean {
  return interpreterNames.test(path.basename(file));
}

// Interpreter options that only tune the run and never change which file executes.
function harmlessInterpreterFlag(name: string, flag: string): boolean {
  if (/^(python[\d.]*|pypy[\d.]*)$/i.test(name)) return /^-[uBsSEIOqdvbRP]+$/.test(flag);
  if (/^(bash|sh|zsh|dash|ksh)$/i.test(name)) return /^-[eux]+$/.test(flag);
  return false;
}

// Position of the script an interpreter will actually execute. Forms that run inline code, a module,
// standard input or another program have no single file to bind, so pinned mode refuses them.
export function scriptArgumentIndex(file: string, args: string[]): number {
  const name = path.basename(file);
  const refuse = (what: string): never => {
    throw new Error(
      `Pinned mode cannot bind ${what} for ${name}. Run a script file as the first non-option argument, ` +
      "without -c, -m, -e, standard input or other interpreter options, or remove the pin."
    );
  };
  if (/^(deno|bun|fish|pwsh|env)$/i.test(name)) return refuse("the program it runs");
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (typeof arg !== "string" || arg === "") return refuse("an empty argument");
    if (arg === "--") {
      const next = args[index + 1];
      return typeof next === "string" && next !== "" ? index + 1 : refuse("a missing script");
    }
    if (arg === "-" || arg.startsWith("-")) {
      if (harmlessInterpreterFlag(name, arg)) continue;
      return refuse(`option ${arg}`);
    }
    return index;
  }
  return refuse("a missing script");
}
