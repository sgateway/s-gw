import { validateHeaderName, validateHeaderValue } from "node:http";
import type { CommandAction, HttpRequestSpec, SecretPolicy } from "./types.js";
import { PublicError } from "./public-error.js";

export const SGW_HTTP_COMMAND = "s-gw:https-request";
export const MAX_HTTP_BODY_BYTES = 1_048_576;
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
const RESERVED_HEADERS = new Set(["host", "authorization", "proxy-authorization", "connection", "transfer-encoding", "content-length", "upgrade", "cookie", "accept-encoding"]);

export function normalizePinSha256(value: unknown): string {
  const hex = typeof value === "string" ? value.trim().replace(/^sha256[:=]/i, "").replace(/:/g, "") : "";
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error("A certificate pin must be a SHA-256 fingerprint of 64 hex digits.");
  return hex.toLowerCase();
}

// Policy path rules are plain absolute prefixes; anything a server might decode differently is refused.
export function normalizePathRule(value: string): string {
  const rule = String(value || "").trim();
  if (!rule.startsWith("/") || /[%?#\\\s\x00-\x1f\x7f]/.test(rule) || rule.split("/").some(part => part === "." || part === "..")) {
    throw new Error("Allowed paths must be absolute, without dot segments, percent-encoding, query or fragment (for example /api/v1).");
  }
  return rule.length > 1 ? rule.replace(/\/+$/, "") || "/" : rule;
}

export function normalizeHttpRequest(input: HttpRequestSpec): HttpRequestSpec {
  if (!input || typeof input.url !== "string" || input.url.length > 8192) throw new PublicError("An HTTPS URL is required.");
  const url = new URL(input.url);
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new PublicError("HTTPS operations require a URL without credentials or a fragment.");
  if (!METHODS.has(input.method)) throw new PublicError("Unsupported HTTPS method.");
  const auth = input.auth;
  if (!auth || !["bearer", "header", "basic"].includes(auth.kind)) throw new PublicError("Unsupported HTTPS authentication.");
  if (auth.kind === "header") {
    validateHeaderName(auth.name);
    if (RESERVED_HEADERS.has(auth.name.toLowerCase())) throw new PublicError("Use bearer or basic authentication for Authorization; transport headers cannot carry credentials.");
  }
  if (auth.kind === "basic" && (!auth.username || /[:\x00-\x1f\x7f]/.test(auth.username))) throw new PublicError("Invalid HTTP basic authentication username.");
  const headers: Record<string, string> = Object.create(null);
  const entries = Object.entries(input.headers || {});
  if (entries.length > 32) throw new PublicError("HTTPS operations allow at most 32 headers.");
  for (const [name, value] of entries.sort(([a], [b]) => a.localeCompare(b))) {
    validateHeaderName(name);
    if (typeof value !== "string") throw new PublicError("HTTPS header values must be strings.");
    validateHeaderValue(name, value);
    const lower = name.toLowerCase();
    if (RESERVED_HEADERS.has(lower) || (auth.kind === "header" && lower === auth.name.toLowerCase())) throw new PublicError("Authentication and transport headers are owned by s-gw.");
    if (Object.hasOwn(headers, lower)) throw new PublicError("Duplicate HTTPS header.");
    headers[lower] = value;
  }
  if (Buffer.byteLength(JSON.stringify(headers)) > 16_384) throw new PublicError("HTTPS headers are too large.");
  if (input.body !== undefined && (typeof input.body !== "string" || Buffer.byteLength(input.body) > MAX_HTTP_BODY_BYTES)) throw new PublicError("HTTPS request body exceeds 1 MiB.");
  if (["GET", "HEAD"].includes(input.method) && input.body !== undefined) throw new PublicError("GET and HEAD operations cannot have a body.");
  const normalizedAuth: HttpRequestSpec["auth"] = auth.kind === "header" ? { kind: "header", name: auth.name.toLowerCase() }
    : auth.kind === "basic" ? { kind: "basic", username: auth.username } : { kind: "bearer" };
  return {
    url: url.href, method: input.method, headers, ...(input.body !== undefined ? { body: input.body } : {}),
    ...(input.pinSha256 !== undefined ? { pinSha256: normalizePinSha256(input.pinSha256) } : {}), auth: normalizedAuth
  };
}

export function buildHttpRequestAction(http: HttpRequestSpec, timeoutMs = 30_000, injectEnv = "SGW_HTTP_CREDENTIAL"): CommandAction {
  const normalized = normalizeHttpRequest(http);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300_000) throw new PublicError("HTTPS timeout must be between 1 and 300000 ms.");
  return { kind: "http_request", command: SGW_HTTP_COMMAND, args: [normalized.method, normalized.url], injectEnv, env: [], timeoutMs, http: normalized };
}

export function assertHttpDestination(policy: SecretPolicy, http: HttpRequestSpec): void {
  const url = new URL(http.url);
  const host = url.hostname.toLowerCase();
  const destination = `${host}:${url.port || "443"}`;
  if (!(policy.allowedDestinations || []).some(rule => rule.toLowerCase() === destination)) {
    throw new PublicError(`HTTPS operations require an exact ${destination} destination in the handle policy.`);
  }
  const paths = policy.allowedPaths || [];
  if (paths.length) {
    // url.href is already dot-segment resolved, so this is the path that will actually be sent.
    if (/%(2f|5c|2e|25|00)/i.test(url.pathname)) throw new Error("HTTPS paths with encoded separators, dots or percent signs are refused when the handle limits paths.");
    const inScope = paths.some(rule => rule === "/" || url.pathname === rule || url.pathname.startsWith(`${rule}/`));
    if (!inScope) throw new Error(`HTTPS path ${url.pathname} is outside the paths allowed by the handle policy.`);
  }
  if (http.pinSha256 && policy.allowedPins?.length && !policy.allowedPins.includes(http.pinSha256)) {
    throw new Error("HTTPS certificate pin is not allowed by the handle policy.");
  }
}
