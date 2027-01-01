export type SecretSeverity = "low" | "medium" | "high" | "critical";
export type RequestState = "pending" | "approved" | "executing" | "denied" | "executed" | "failed";
export type ApprovalMode = "per-transaction" | "timed-session" | "login-session" | "always";
export type ApprovalAgentScope = "same-agent" | "any-agent";
export type ApprovalPolicyDecision = "ask" | "allow" | "deny";

export interface Readiness {
  ok: boolean;
  summary: string;
  blockers: string[];
}

export interface UnlockStatus {
  activeSource: string;
  envConfigured?: boolean;
  keychain?: {
    supported: boolean;
    service: string;
    account: string;
    provider: string;
    helperPath: string;
    configured: boolean;
  };
}

export interface ConsoleState {
  version: string;
  update: UpdateCheckResult | null;
  ready: boolean;
  readiness: Readiness;
  status: {
    daemonRunning: boolean;
    storePath: string;
    unlock: UnlockStatus;
  };
  metrics: {
    localSecrets: number;
    pendingApprovals: number;
    activeAgents: number;
    highRiskFindings: number;
  };
  handles: HandleSummary[];
  approvalSettings: ApprovalSettings;
  approvalGrants: ApprovalGrantRecord[];
  approvalPolicyRules: ApprovalPolicyRuleRecord[];
  usageFlow: UsageFlow;
  // Older daemons and sample data do not send this.
  credentialUsage?: CredentialUsageReport;
  credentials: ProviderSummary[];
  requests: RequestRecord[];
  pendingRequests: RequestRecord[];
  audit: AuditEvent[];
  agents: AgentSummary[];
}

export interface UpdateCheckResult {
  checked: boolean;
  currentVersion: string;
  latestVersion: string | null;
  available: boolean;
  installerReady: boolean;
  installerName: string | null;
  installerUrl: string | null;
  checksumName: string | null;
  checksumUrl: string | null;
  releaseUrl: string | null;
  prerelease: boolean;
  publishedAt: string | null;
  checkedAt: string | null;
  error?: string;
}

export interface SecretPolicy {
  injectEnv?: string;
  allowedCommands: string[];
  maxOutputBytes: number;
}

export interface HandleSummary {
  demo?: boolean;
  handle: string;
  name: string;
  type: string;
  backend?: string;
  provider?: string;
  ruleId?: string;
  severity?: SecretSeverity;
  confidence?: number;
  createdAt: string;
  updatedAt: string;
  source?: string;
  fingerprint: string;
  policy: SecretPolicy;
  details?: HandleDetails;
}

// Non-secret metadata saved by the Add credential templates. Agents can read it.
export interface HandleDetails {
  item?: string;
  field?: string;
  linkedTo?: string;
  fields?: Array<{ label: string; kind: string; value: string; env?: string }>;
  expiresAt?: string;
  notes?: string;
  tags?: string[];
}

export interface ProviderSummary {
  demo?: boolean;
  provider: string;
  label: string;
  prefix: string;
  secrets: number;
  severity: SecretSeverity;
  lastUsed?: string;
}

export interface RequestRecord {
  demo?: boolean;
  id: string;
  handle: string;
  reason: string;
  agentName?: string;
  action: {
    kind: "env_command" | "ssh_session" | "http_request" | string;
    owned?: boolean;
    http?: { url: string; method: string; headers: Record<string, string>; body?: string; auth: { kind: string; username?: string; name?: string } };
    command: string;
    resolvedCommand?: string;
    args: string[];
    injectEnv: string;
    workingDir?: string;
    timeoutMs: number;
    ssh?: {
      target: string;
      port?: number;
      transfer?: { direction: string; sourcePath: string; destinationPath: string; sha256?: string };
    };
  };
  state: RequestState;
  createdAt: string;
  updatedAt: string;
  approvedAt?: string;
  approvalSource?: "manual" | "policy";
  deniedAt?: string;
  executedAt?: string;
  error?: string;
  approvalSummary?: ApprovalSummary;
}

export interface ApprovalScopePreview {
  available: boolean;
  reason?: string;
  exact: boolean;
  summary: string;
  rows: Array<{ label: string; value: string }>;
}

export interface ApprovalSummary {
  headline: string;
  agent: string;
  action: string;
  interpreted: boolean;
  note?: string;
  details: string;
  hiddenValues: number;
  credentials: Array<{ handle: string; name: string; type: string; injectEnv?: string; known: boolean }>;
  destination: string;
  destinationKnown: boolean;
  storedSecretCheck: "checked" | "unavailable";
  decisions: {
    approveOnce: string;
    allowFor: string;
    alwaysAllow: ApprovalScopePreview;
  };
}

export interface AuditEvent {
  demo?: boolean;
  id?: string;
  ts: string;
  type: string;
  handle?: string;
  requestId?: string;
  message: string;
}

export interface AgentSummary {
  id: string;
  name: string;
  status: string;
  aliases: string[];
  integration: AgentIntegrationStatus;
  mcp: {
    supported: boolean;
    format: string;
    writeMode: string;
    configPaths: string[];
    notes: string[];
    snippet: string | null;
  };
  skills: AgentSurfaceSummary;
  plugins: AgentSurfaceSummary;
  hooks: AgentSurfaceSummary & {
    kind: string;
    events: string[];
  };
  limitations: string[];
  codeGuard: {
    supported: boolean;
    route: string;
    sourceRepo: string;
    releaseArtifact?: string;
    installPaths: string[];
    commands: string[];
    notes: string[];
  };
  snippetCommand: string;
  guardCommand: string;
}

export interface AgentIntegrationStatus {
  agentId: string;
  displayName: string;
  detected: boolean;
  eligible: boolean;
  state: "not-detected" | "manual" | "available" | "partial" | "installed" | "conflict";
  mcp: AgentIntegrationResource;
  skill: AgentIntegrationResource;
  reason?: string;
  plannedChanges: Array<"mcp" | "skill">;
}

export interface AgentIntegrationResource {
  state: "unsupported" | "missing" | "installed" | "existing" | "conflict";
  path?: string;
  owned: boolean;
  message?: string;
}

export interface AgentIntegrationMutation {
  ok: boolean;
  result: AgentIntegrationStatus & {
    action: "install" | "uninstall";
    changed: boolean;
    dryRun: boolean;
    backups: string[];
  };
}

export interface AgentSurfaceSummary {
  supported: boolean;
  configPaths: string[];
  notes: string[];
}

export interface ApprovalSettings {
  mode: ApprovalMode;
  durationMs: number;
}

export interface ApprovalGrantRecord {
  id: string;
  handle: string;
  actionKey: string;
  mode: ApprovalMode;
  agentScope?: ApprovalAgentScope;
  agentName?: string;
  loginSessionId: string;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string;
  lastRequestId?: string;
}

export interface ApprovalPolicyRuleRecord {
  demo?: boolean;
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  decision: ApprovalPolicyDecision;
  conditions: {
    handles?: string[];
    envBindings?: Array<{ handle: string; injectEnv: string }>;
    secretTypes?: string[];
    providers?: string[];
    minSeverity?: SecretSeverity;
    agents?: string[];
    actionKinds?: string[];
    actionKeys?: string[];
    commands?: string[];
    resolvedCommands?: string[];
    injectEnvs?: string[];
    workingDirs?: string[];
    sshTargets?: string[];
    sshPorts?: number[];
  };
  durationMs?: number;
  expiresAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface UsageFlowNode {
  demo?: boolean;
  id: string;
  kind: "agent" | "auth" | "target";
  label: string;
  detail?: string;
  count: number;
}

export interface UsageFlowLink {
  demo?: boolean;
  source: string;
  target: string;
  value: number;
}

export interface UsageFlowRow {
  demo?: boolean;
  agentId: string;
  agent: string;
  authTypeId: string;
  authType: string;
  targetTypeId: string;
  targetType: string;
  handle: string;
  credential: string;
  action: string;
  command: string;
  target: string;
  handles: string[];
  credentials: string[];
  actions: string[];
  targets: string[];
  count: number;
  lastSeen: string;
  states: Record<RequestState, number>;
}

export interface UsageFlowEntry {
  demo?: boolean;
  requestId: string;
  agentId: string;
  agent: string;
  authTypeId: string;
  authType: string;
  targetTypeId: string;
  targetType: string;
  credential: string;
  action: string;
  command: string;
  target: string;
  state: RequestState;
  lastSeen: string;
}

export interface UsageFlow {
  demo?: boolean;
  generatedAt: string;
  totalRequests: number;
  nodes: UsageFlowNode[];
  links: UsageFlowLink[];
  rows: UsageFlowRow[];
  entries: UsageFlowEntry[];
}

declare global {
  interface Window {
    SGW_CONSOLE_TOKEN?: string;
    SGW_CONSOLE_LIVE?: boolean;
  }
}

export interface UsageTally {
  name: string;
  count: number;
}

export interface CredentialUsageRecord {
  handle: string;
  useCount: number;
  lastUsedAt: string | null;
  firstUsedAt: string | null;
  requestCount: number;
  lastRequestedAt: string | null;
  agents: UsageTally[];
  commands: UsageTally[];
  recordedSince: string | null;
  historyCoversLifetime: boolean;
}

export interface CredentialUsageReport {
  generatedAt: string;
  historyStartsAt: string | null;
  recordedUses: number;
  credentials: CredentialUsageRecord[];
}

export type IssueReportKind = "fix" | "feature";
export type IssueReportStatus = "open" | "opened" | "submitted" | "done" | "dismissed";

export interface IssueReportRecord {
  id: string;
  kind: IssueReportKind;
  title: string;
  whatHappened: string;
  stepsToReproduce: string;
  expected: string;
  actual: string;
  tried?: string;
  status: IssueReportStatus;
  agentName: string;
  sgwVersion: string;
  osFamily: string;
  createdAt: string;
  updatedAt: string;
  lastReportedAt: string;
  repeatCount: number;
  credentialCheck?: "pending";
  openedAt?: string;
  submittedAt?: string;
  issueUrl?: string;
}

export interface IssueSummary {
  total: number;
  limit: number;
  perAgentPerDay: number;
  overflow: { refused: number; lastRefusedAt?: string };
}

export interface IssueSubmissionPreview {
  title: string;
  body: string;
  fullBody: string;
  url: string;
  trimmed: boolean;
  warning: string;
}
