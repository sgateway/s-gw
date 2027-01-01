import { existsSync } from "node:fs";
import { canUseAgentForApproval } from "./agent-context.js";
import path from "node:path";
import { getSgwHome } from "./paths.js";
import type { AgentIdentitySource, ApprovalPolicyDecision, SecretType } from "./types.js";

// Experimental: protected browser-to-s-gw credential enrollment. Everything here is
// additive and stays inert unless an operator turns the feature on.

export type BrowserEnrollmentState =
  | "pending"
  | "approved"
  | "denied"
  | "enrolled"
  | "failed"
  | "expired"
  | "cancelled";

export interface BrowserEnrollmentField {
  name: string;
  type: SecretType;
  selector: string;
  injectEnv?: string;
}

export interface BrowserEnrollmentHandle {
  field: string;
  handle: string;
  type: SecretType;
}

export interface BrowserEnrollmentCapture {
  tabId: number;
  frameId: number;
  documentId?: string;
}

export interface BrowserEnrollmentIntent {
  id: string;
  origin: string;
  fields: BrowserEnrollmentField[];
  intendedUse: string;
  agentName: string;
  agentSource: AgentIdentitySource;
  loginSessionId?: string;
  state: BrowserEnrollmentState;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
  approvalSource?: "manual" | "policy";
  approvalRuleId?: string;
  approvedAt?: string;
  decidedAt?: string;
  enrolledAt?: string;
  handles?: BrowserEnrollmentHandle[];
  capture?: BrowserEnrollmentCapture;
  lastError?: string;
  error?: string;
}

export interface BrowserEnrollmentRule {
  id: string;
  name: string;
  enabled: boolean;
  decision: ApprovalPolicyDecision;
  origins: string[];
  agents?: string[];
  secretTypes?: SecretType[];
  createdAt: string;
  updatedAt: string;
  expiresAt?: string;
}

export interface CreateBrowserEnrollmentInput {
  origin: string;
  fields: BrowserEnrollmentField[];
  intendedUse: string;
  ttlMs?: number;
}

export interface AddBrowserEnrollmentRuleInput {
  name?: string;
  decision: ApprovalPolicyDecision;
  origins: string[];
  agents?: string[];
  secretTypes?: SecretType[];
  durationMs?: number;
}

// Error codes the agent, extension and docs can rely on. Messages that go with them
// never carry a captured value.
export type BrowserEnrollmentErrorCode =
  | "feature_disabled"
  | "invalid_request"
  | "broker_unavailable"
  | "unauthenticated"
  | "unsupported_frame"
  | "invalid_nonce"
  | "binding_mismatch"
  | "origin_mismatch"
  | "intent_not_found"
  | "intent_not_approved"
  | "intent_expired"
  | "intent_already_used"
  | "missing_field"
  | "unexpected_field"
  | "invalid_value"
  | "duplicate_value"
  | "duplicate_credential"
  | "store_write_failed";

export class BrowserEnrollmentError extends Error {
  readonly code: BrowserEnrollmentErrorCode;

  constructor(code: BrowserEnrollmentErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export const BROWSER_ENROLLMENT_ENV = "SGW_EXPERIMENTAL_BROWSER_ENROLLMENT";
export const NATIVE_HOST_NAME = "com.s_gw.browser_enrollment";
export const DEFAULT_INTENT_TTL_MS = 10 * 60 * 1000;
export const MIN_INTENT_TTL_MS = 60 * 1000;
export const MAX_INTENT_TTL_MS = 60 * 60 * 1000;
export const MAX_FIELDS = 4;
export const MAX_VALUE_LENGTH = 8192;
const TERMINAL_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_RETAINED_INTENTS = 200;

const SECRET_TYPES: SecretType[] = ["api-token", "ssh-key", "private-key", "password", "credential", "access-key", "unknown"];

export function browserEnrollmentDir(home = getSgwHome()): string {
  return path.join(home, "browser-enrollment");
}

export function brokerSocketPath(home = getSgwHome()): string {
  return path.join(browserEnrollmentDir(home), "broker.sock");
}

export function hostKeyPath(home = getSgwHome()): string {
  return path.join(browserEnrollmentDir(home), "host.key");
}

export function hostConfigPath(home = getSgwHome()): string {
  return path.join(browserEnrollmentDir(home), "host-config.json");
}

function enabledMarkerPath(home = getSgwHome()): string {
  return path.join(browserEnrollmentDir(home), "enabled");
}

export function browserEnrollmentEnabled(home = getSgwHome(), env: NodeJS.ProcessEnv = process.env): boolean {
  if (env[BROWSER_ENROLLMENT_ENV] === "1") return true;
  return existsSync(enabledMarkerPath(home));
}

export function browserEnrollmentMarker(home = getSgwHome()): string {
  return enabledMarkerPath(home);
}

export function assertBrowserEnrollmentEnabled(home = getSgwHome()): void {
  if (browserEnrollmentEnabled(home)) return;
  throw new BrowserEnrollmentError(
    "feature_disabled",
    `Browser enrollment is experimental and off. An operator can run \`s-gw browser-enrollment enable\` or set ${BROWSER_ENROLLMENT_ENV}=1.`
  );
}

// Origins are compared exactly. Plain http is only accepted for loopback so the
// synthetic test page works without a certificate.
export function normalizeEnrollmentOrigin(input: string): string {
  const raw = String(input || "").trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new BrowserEnrollmentError("invalid_request", "Origin must be an absolute URL like https://console.example.com.");
  }

  if (url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== "/")) {
    throw new BrowserEnrollmentError("invalid_request", "Origin must be scheme, host and optional port only, with no path, query or credentials.");
  }

  const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new BrowserEnrollmentError("invalid_request", "Origin must use https (plain http is only allowed for loopback test pages).");
  }

  return url.origin;
}

// Like normalizeEnrollmentOrigin, but for a URL the browser reports. Paths are fine here.
export function originOfUrl(input: string): string | undefined {
  try {
    const url = new URL(input);
    if (url.origin === "null") return undefined;
    return url.origin;
  } catch {
    return undefined;
  }
}

export function normalizeEnrollmentFields(fields: unknown): BrowserEnrollmentField[] {
  if (!Array.isArray(fields) || fields.length === 0) {
    throw new BrowserEnrollmentError("invalid_request", "At least one field is required.");
  }
  if (fields.length > MAX_FIELDS) {
    throw new BrowserEnrollmentError("invalid_request", `At most ${MAX_FIELDS} fields can be enrolled together.`);
  }

  const seen = new Set<string>();
  const out: BrowserEnrollmentField[] = [];
  for (const raw of fields) {
    const item = (raw || {}) as Partial<BrowserEnrollmentField>;
    const name = String(item.name || "").trim();
    if (!/^[a-z][a-z0-9_]{0,39}$/.test(name)) {
      throw new BrowserEnrollmentError("invalid_request", "Field names use lowercase letters, digits and underscores, like client_id.");
    }
    if (seen.has(name)) {
      throw new BrowserEnrollmentError("invalid_request", `Field ${name} is listed twice.`);
    }
    seen.add(name);

    const type = String(item.type || "").trim() as SecretType;
    if (!SECRET_TYPES.includes(type)) {
      throw new BrowserEnrollmentError("invalid_request", `Field ${name} has an unknown credential type.`);
    }

    const selector = String(item.selector || "").trim();
    if (!selector || selector.length > 300) {
      throw new BrowserEnrollmentError("invalid_request", `Field ${name} needs a CSS selector (up to 300 characters).`);
    }

    const field: BrowserEnrollmentField = { name, type, selector };
    if (item.injectEnv !== undefined && item.injectEnv !== "") {
      const injectEnv = String(item.injectEnv).trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(injectEnv)) {
        throw new BrowserEnrollmentError("invalid_request", `Field ${name} has an invalid environment variable name.`);
      }
      field.injectEnv = injectEnv;
    }
    out.push(field);
  }
  return out;
}

export function normalizeIntendedUse(input: unknown): string {
  const text = String(input || "").trim();
  if (!text) {
    throw new BrowserEnrollmentError("invalid_request", "Say what the credential is for (intended use).");
  }
  if (text.length > 300) {
    throw new BrowserEnrollmentError("invalid_request", "Intended use is limited to 300 characters.");
  }
  return text;
}

export function clampIntentTtl(ttlMs?: number): number {
  if (ttlMs === undefined || !Number.isFinite(ttlMs)) return DEFAULT_INTENT_TTL_MS;
  return Math.min(MAX_INTENT_TTL_MS, Math.max(MIN_INTENT_TTL_MS, Math.floor(ttlMs)));
}

export function parseFieldSpec(spec: string): BrowserEnrollmentField {
  // NAME:TYPE:SELECTOR. Selectors may contain colons, so only the first two split.
  const first = spec.indexOf(":");
  const second = first < 0 ? -1 : spec.indexOf(":", first + 1);
  if (first < 0 || second < 0) {
    throw new BrowserEnrollmentError("invalid_request", "--field must look like NAME:TYPE:SELECTOR, for example client_secret:api-token:#client-secret");
  }
  return {
    name: spec.slice(0, first),
    type: spec.slice(first + 1, second) as SecretType,
    selector: spec.slice(second + 1)
  };
}

export function isTerminalEnrollmentState(state: BrowserEnrollmentState): boolean {
  return state !== "pending" && state !== "approved";
}

export function expireBrowserEnrollments(intents: BrowserEnrollmentIntent[], nowIso: string): BrowserEnrollmentIntent[] {
  const expired: BrowserEnrollmentIntent[] = [];
  for (const intent of intents) {
    if (isTerminalEnrollmentState(intent.state)) continue;
    if (intent.expiresAt > nowIso) continue;
    intent.state = "expired";
    intent.updatedAt = nowIso;
    intent.error = "The enrollment intent expired before a capture completed.";
    expired.push(intent);
  }
  return expired;
}

export function pruneBrowserEnrollments(intents: BrowserEnrollmentIntent[], nowMs: number): BrowserEnrollmentIntent[] {
  let kept = intents.filter((intent) => {
    if (!isTerminalEnrollmentState(intent.state)) return true;
    return nowMs - Date.parse(intent.updatedAt) < TERMINAL_RETENTION_MS;
  });
  if (kept.length > MAX_RETAINED_INTENTS) {
    const active = kept.filter((intent) => !isTerminalEnrollmentState(intent.state));
    const terminal = kept.filter((intent) => isTerminalEnrollmentState(intent.state))
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, Math.max(0, MAX_RETAINED_INTENTS - active.length));
    kept = [...active, ...terminal];
  }
  return kept;
}

// Deny wins over allow, allow over ask. No match means ask.
export function matchingBrowserEnrollmentRule(
  rules: BrowserEnrollmentRule[],
  intent: Pick<BrowserEnrollmentIntent, "origin" | "agentName" | "fields"> & Partial<Pick<BrowserEnrollmentIntent, "agentSource">>,
  nowIso: string
): BrowserEnrollmentRule | undefined {
  const matches: BrowserEnrollmentRule[] = [];
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.expiresAt && rule.expiresAt <= nowIso) continue;
    if (!rule.origins.includes(intent.origin)) continue;
    if (rule.decision === "allow" && rule.agents?.length && !canUseAgentForApproval(intent.agentSource)) continue;
    if (rule.agents?.length && !rule.agents.some((agent) => agent.toLowerCase() === intent.agentName.toLowerCase())) continue;
    if (rule.secretTypes?.length && !intent.fields.every((field) => rule.secretTypes!.includes(field.type))) continue;
    matches.push(rule);
  }

  return matches.find((rule) => rule.decision === "deny")
    || matches.find((rule) => rule.decision === "allow")
    || matches.find((rule) => rule.decision === "ask");
}

export function normalizeBrowserEnrollmentRuleInput(input: AddBrowserEnrollmentRuleInput): Omit<BrowserEnrollmentRule, "id" | "createdAt" | "updatedAt"> {
  if (input.decision !== "allow" && input.decision !== "deny" && input.decision !== "ask") {
    throw new BrowserEnrollmentError("invalid_request", "Decision must be allow, ask or deny.");
  }
  const origins = [...new Set((input.origins || []).map((origin) => normalizeEnrollmentOrigin(origin)))];
  if (!origins.length) {
    throw new BrowserEnrollmentError("invalid_request", "A browser enrollment rule needs at least one exact origin.");
  }
  const agents = [...new Set((input.agents || []).map((agent) => agent.trim()).filter(Boolean))];
  const secretTypes = [...new Set(input.secretTypes || [])];
  for (const type of secretTypes) {
    if (!SECRET_TYPES.includes(type)) {
      throw new BrowserEnrollmentError("invalid_request", `Unknown credential type ${type}.`);
    }
  }
  const name = (input.name || "").trim() || `${input.decision} browser enrollment for ${origins.join(", ")}`;
  const rule: Omit<BrowserEnrollmentRule, "id" | "createdAt" | "updatedAt"> = {
    name: name.slice(0, 120),
    enabled: true,
    decision: input.decision,
    origins
  };
  if (agents.length) rule.agents = agents;
  if (secretTypes.length) rule.secretTypes = secretTypes;
  if (input.durationMs !== undefined) {
    if (!Number.isFinite(input.durationMs) || input.durationMs <= 0) {
      throw new BrowserEnrollmentError("invalid_request", "Rule duration must be positive.");
    }
    rule.expiresAt = new Date(Date.now() + input.durationMs).toISOString();
  }
  return rule;
}

export function isValidStoredIntent(value: unknown): value is BrowserEnrollmentIntent {
  const intent = value as BrowserEnrollmentIntent;
  return Boolean(intent)
    && typeof intent.id === "string"
    && typeof intent.origin === "string"
    && Array.isArray(intent.fields)
    && typeof intent.state === "string"
    && typeof intent.expiresAt === "string";
}

export function isValidStoredRule(value: unknown): value is BrowserEnrollmentRule {
  const rule = value as BrowserEnrollmentRule;
  return Boolean(rule)
    && typeof rule.id === "string"
    && Array.isArray(rule.origins)
    && rule.origins.length > 0
    && (rule.decision === "allow" || rule.decision === "deny" || rule.decision === "ask");
}

// Values are cleaned the same way on every path so a fingerprint check sees what is stored.
export function cleanCapturedValue(value: unknown): string {
  if (typeof value !== "string") {
    throw new BrowserEnrollmentError("invalid_value", "A captured value was not text.");
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new BrowserEnrollmentError("missing_field", "A captured field was empty.");
  }
  if (trimmed.length > MAX_VALUE_LENGTH) {
    throw new BrowserEnrollmentError("invalid_value", "A captured value is longer than the enrollment limit.");
  }
  return trimmed;
}

export function publicIntentView(intent: BrowserEnrollmentIntent) {
  const handles: Record<string, string> = {};
  for (const item of intent.handles || []) handles[item.field] = item.handle;
  return {
    intentId: intent.id,
    state: intent.state,
    origin: intent.origin,
    fields: intent.fields.map((field) => ({ name: field.name, type: field.type, selector: field.selector })),
    intendedUse: intent.intendedUse,
    agentName: intent.agentName,
    createdAt: intent.createdAt,
    expiresAt: intent.expiresAt,
    approvalSource: intent.approvalSource,
    approvalRuleId: intent.approvalRuleId,
    enrolledAt: intent.enrolledAt,
    handles: intent.handles?.length ? handles : undefined,
    pairedHandles: intent.handles?.length ? intent.handles : undefined,
    lastError: intent.lastError,
    error: intent.error
  };
}
