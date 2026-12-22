import type { BrowserEnrollmentIntent, BrowserEnrollmentRule } from "./browser-enrollment.js";

export type SecretType =
  | "api-token"
  | "ssh-key"
  | "private-key"
  | "password"
  | "credential"
  | "access-key"
  | "unknown";

export type SecretSeverity = "low" | "medium" | "high" | "critical";

export type RequestState = "pending" | "approved" | "executing" | "denied" | "executed" | "failed";
export type RequestApprovalSource = "manual" | "grant" | "policy";

export type ApprovalMode = "per-transaction" | "timed-session" | "login-session" | "always";
export type ApprovalAgentScope = "same-agent" | "any-agent";
export type ApprovalPolicyDecision = "ask" | "allow" | "deny";
export type ApprovalPolicyActionKind = "env_command" | "ssh_session" | "http_request";
export type AgentIdentitySource = "configured" | "mcp-client" | "runtime" | "process" | "reason" | "manual" | "unknown";

export interface ApprovalSettings {
  mode: ApprovalMode;
  durationMs: number;
}

export interface ApprovalGrant {
  id: string;
  handle: string;
  actionKey: string;
  mode: Exclude<ApprovalMode, "per-transaction">;
  agentScope?: ApprovalAgentScope;
  agentName?: string;
  loginSessionId: string;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string;
  lastRequestId?: string;
}

export interface ApprovalPolicyConditions {
  handles?: string[];
  envBindings?: CommandEnvBinding[];
  secretTypes?: SecretType[];
  providers?: string[];
  minSeverity?: SecretSeverity;
  agents?: string[];
  actionKinds?: ApprovalPolicyActionKind[];
  commands?: string[];
  resolvedCommands?: string[];
  injectEnvs?: string[];
  workingDirs?: string[];
  sshTargets?: string[];
  sshPorts?: number[];
  actionKeys?: string[];
}

export interface ApprovalPolicyRule {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  decision: ApprovalPolicyDecision;
  conditions: ApprovalPolicyConditions;
  expiresAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface EncryptedBox {
  alg: "aes-256-gcm";
  kdf: "scrypt";
  salt: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface SecretPolicy {
  injectEnv?: string;
  allowedCommands: string[];
  allowedDestinations?: string[];
  maxOutputBytes: number;
}

export type SecretBackend = "local" | "onepassword" | "keychain";

export interface SecretValueCache {
  backend: "onepassword";
  encrypted: EncryptedBox;
  fingerprint: string;
  approvalGrantId?: string;
  approvalPolicyRuleId?: string;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string;
  loginSessionId?: string;
}

export interface SecretRecord {
  handle: string;
  name: string;
  type: SecretType;
  backend?: SecretBackend;
  provider?: string;
  ruleId?: string;
  severity?: SecretSeverity;
  confidence?: number;
  createdAt: string;
  updatedAt: string;
  source?: string;
  fingerprint: string;
  encrypted: EncryptedBox;
  cache?: SecretValueCache;
  policy: SecretPolicy;
  details?: SecretDetails;
}

export type SecretDetailKind = "text" | "username" | "url" | "email" | "date";

// Non-secret metadata saved next to a handle. Agents can read it, so it never
// holds a credential value; secret fields become their own linked handles.
export interface SecretDetailField {
  label: string;
  kind: SecretDetailKind;
  value: string;
  env?: string;
}

export interface SecretDetails {
  item?: string;
  field?: string;
  linkedTo?: string;
  fields?: SecretDetailField[];
  expiresAt?: string;
  notes?: string;
  tags?: string[];
}

export interface HandleSummary {
  handle: string;
  name: string;
  type: SecretType;
  backend?: SecretBackend;
  provider?: string;
  ruleId?: string;
  severity?: SecretSeverity;
  confidence?: number;
  createdAt: string;
  updatedAt: string;
  source?: string;
  fingerprint: string;
  policy: SecretPolicy;
  details?: SecretDetails;
}

export interface SshSessionSpec {
  target: string;
  port: number;
  transfer?: SshTransferSpec;
}

export interface SshTransferSpec {
  direction: "upload";
  sourcePath: string;
  destinationPath: string;
  sha256?: string;
}

export interface CommandEnvBinding {
  handle: string;
  injectEnv: string;
}

export interface CommandAction {
  kind: ApprovalPolicyActionKind;
  command: string;
  resolvedCommand?: string;
  args: string[];
  injectEnv: string;
  env?: CommandEnvBinding[];
  workingDir?: string;
  timeoutMs: number;
  ssh?: SshSessionSpec;
  http?: HttpRequestSpec;
  owned?: boolean;
}

export interface HttpRequestSpec {
  url: string;
  method: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers: Record<string, string>;
  body?: string;
  auth: { kind: "bearer" } | { kind: "header"; name: string } | { kind: "basic"; username: string };
}

export interface ExecutionSummary {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  proof: string;
  durationMs: number;
  timeoutMs: number;
  timedOut: boolean;
  sanitized: boolean;
}

export interface RequestRecord {
  id: string;
  handle: string;
  reason: string;
  agentName?: string;
  agentSource?: AgentIdentitySource;
  loginSessionId?: string;
  action: CommandAction;
  state: RequestState;
  createdAt: string;
  updatedAt: string;
  approvedAt?: string;
  approvalSource?: RequestApprovalSource;
  approvalGrantId?: string;
  approvalPolicyRuleId?: string;
  /** Set when the request is approved or denied; absent on records written before this field existed. */
  decidedBy?: DecisionActor;
  deniedAt?: string;
  executedAt?: string;
  resultSummary?: ExecutionSummary;
  error?: string;
}

// Who made an approval or policy decision, as far as s-gw can tell without
// authenticating the caller. Self-reported and best effort: evidence, not proof.
export type DecisionChannel = "console-api" | "cli" | "native-app" | "policy" | "grant" | "library";

export interface DecisionActor {
  channel: DecisionChannel;
  /** Native surface that ran the CLI, or the kind of HTTP client for the console API. */
  client?: string;
  /** Agent detected in the deciding process's environment or ancestors. */
  agent?: string;
  uid?: number;
  pid?: number;
  remoteAddress?: string;
  userAgent?: string;
}

export interface AuditEvent {
  id: string;
  ts: string;
  type: string;
  handle?: string;
  requestId?: string;
  message: string;
  actor?: DecisionActor;
}

export interface StoreFile {
  version: 1;
  secrets: SecretRecord[];
  requests: RequestRecord[];
  audit: AuditEvent[];
  approvalSettings: ApprovalSettings;
  approvalGrants: ApprovalGrant[];
  approvalPolicyRules: ApprovalPolicyRule[];
  // Experimental browser enrollment. Absent unless the feature was used, so older
  // stores serialize exactly as before.
  browserEnrollments?: BrowserEnrollmentIntent[];
  browserEnrollmentRules?: BrowserEnrollmentRule[];
}

export interface ScanCandidate {
  type: SecretType;
  label: string;
  provider?: string;
  ruleId?: string;
  severity?: SecretSeverity;
  confidence?: number;
  value: string;
  start: number;
  end: number;
}

export interface ScanFinding {
  type: SecretType;
  label: string;
  provider?: string;
  ruleId?: string;
  severity?: SecretSeverity;
  confidence?: number;
  handle: string;
  token: string;
  start: number;
  end: number;
}

export interface ScanResult {
  tokenizedText: string;
  findings: ScanFinding[];
}
