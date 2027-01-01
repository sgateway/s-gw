import path from "node:path";
import { extractActionDestinations, destinationKey } from "./destinations.js";
import { scanText, tokenForHandle } from "./scanner.js";
import type { ApprovalPolicyConditions, HandleSummary, RequestRecord } from "./types.js";

// Plain-language projection of a pending request for approvers. It is display text only:
// the request record (and its action key) stays the thing that is actually approved.

export const UNKNOWN_PROGRAM_NOTE = "custom script; arguments not interpreted";

export interface ApprovalSummaryCredential {
  handle: string;
  name: string;
  type: string;
  injectEnv?: string;
  known: boolean;
}

export interface ApprovalScopeRow {
  label: string;
  value: string;
}

export interface ApprovalScopePreview {
  available: boolean;
  reason?: string;
  exact: boolean;
  summary: string;
  rows: ApprovalScopeRow[];
}

export interface ApprovalSummary {
  headline: string;
  agent: string;
  action: string;
  interpreted: boolean;
  note?: string;
  details: string;
  hiddenValues: number;
  credentials: ApprovalSummaryCredential[];
  destination: string;
  destinationKnown: boolean;
  storedSecretCheck: "checked" | "unavailable";
  decisions: {
    approveOnce: string;
    allowFor: string;
    alwaysAllow: ApprovalScopePreview;
  };
}

export type StoredSecretMatcher = (value: string) => string | undefined;

export type ScopedPolicyPreview =
  | { ok: true; agent: string; conditions: ApprovalPolicyConditions }
  | { ok: false; reason: string };

export interface ApprovalSummaryContext {
  handles: HandleSummary[];
  matchStoredSecret?: StoredSecretMatcher | null;
  scopedPolicy?: (request: RequestRecord) => ScopedPolicyPreview;
}

const SENSITIVE_FLAGS = new Set([
  "-p",
  "--password",
  "--passwd",
  "--pass",
  "--token",
  "--api-key",
  "--apikey",
  "--access-token",
  "--auth-token",
  "--secret",
  "--client-secret",
  "--private-key",
  "--passphrase",
  "--credential",
  "--credentials"
]);

const SENSITIVE_QUERY = /(token|secret|password|passwd|key|signature|sig|auth|credential)/i;

// Tools whose first plain word after global flags is the verb people care about.
const ONE_WORD_TOOLS = new Set(["git", "npm", "pnpm", "yarn", "docker", "podman", "kubectl", "terraform", "cargo", "go", "helm", "brew", "pip", "pip3", "s-gw", "sgw"]);
const TWO_WORD_TOOLS = new Set(["gh", "aws", "gcloud", "az"]);
const SCRIPT_RUNNERS = new Set(["node", "python", "python3", "bun", "deno", "ruby", "perl", "bash", "sh", "zsh", "tsx", "ts-node"]);
const HTTP_TOOLS = new Set(["curl", "wget", "http", "xh"]);

const GLOBAL_VALUE_FLAGS: Record<string, Set<string>> = {
  git: new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"]),
  gh: new Set(["-R", "--repo", "--hostname"]),
  aws: new Set(["--profile", "--region", "--endpoint-url", "--output"]),
  gcloud: new Set(["--project", "--account", "--configuration"]),
  az: new Set(["--subscription", "--output"]),
  docker: new Set(["--context", "-H", "--host", "--config"]),
  podman: new Set(["--connection", "--url"]),
  kubectl: new Set(["--context", "-n", "--namespace", "--kubeconfig", "--cluster", "--user", "-s", "--server"]),
  helm: new Set(["--kube-context", "-n", "--namespace"]),
  terraform: new Set(["-chdir"]),
  npm: new Set(["--prefix", "-w", "--workspace"]),
  pnpm: new Set(["-C", "--dir", "--filter", "-F"]),
  yarn: new Set(["--cwd"]),
  cargo: new Set(["--manifest-path", "-Z"]),
  s_gw: new Set(["--home"])
};

const GIT_REMOTE_VERBS = new Set(["push", "pull", "fetch", "clone", "ls-remote", "remote"]);

interface MaskResult {
  args: string[];
  hidden: number;
}

export async function maskArguments(args: string[], matchStoredSecret?: StoredSecretMatcher | null, mainBehavior = false): Promise<MaskResult> {
  const out: string[] = [];
  const cache = new Map<string, string | undefined>();
  const matcher = matchStoredSecret ? (value: string) => {
    if (!cache.has(value)) cache.set(value, safeMatch(matchStoredSecret, value));
    return cache.get(value);
  } : undefined;
  let hidden = 0;
  let hideNext = false;
  for (const raw of args) {
    const arg = typeof raw === "string" ? raw : String(raw ?? "");
    if (hideNext) {
      hideNext = false;
      out.push(placeholder("value after sensitive flag"));
      hidden += 1;
      continue;
    }

    const eq = arg.indexOf("=");
    if (arg.startsWith("-") && eq > 0 && SENSITIVE_FLAGS.has(arg.slice(0, eq).toLowerCase())) {
      out.push(`${arg.slice(0, eq)}=${placeholder("value after sensitive flag")}`);
      hidden += 1;
      continue;
    }
    if (SENSITIVE_FLAGS.has(arg.toLowerCase()) || SENSITIVE_FLAGS.has(arg)) {
      out.push(arg);
      hideNext = true;
      continue;
    }

    const masked = await (mainBehavior ? maskMainText(arg, matcher) : maskText(arg, matcher));
    hidden += masked.hidden;
    out.push(masked.text);
  }
  return { args: out, hidden };
}

export async function maskText(text: string, matchStoredSecret?: StoredSecretMatcher | null): Promise<{ text: string; hidden: number }> {
  if (!text) return { text, hidden: 0 };

  const storedHandle = matchStoredSecret ? safeMatch(matchStoredSecret, text) : undefined;
  if (storedHandle) {
    return { text: placeholder("matches stored secret"), hidden: 1 };
  }

  let working = text;
  let hidden = 0;
  if (matchStoredSecret) {
    // Secrets often hide inside key=value, user:pass or header-like strings, so check the pieces too.
    const pieces = uniquePieces(text);
    for (const piece of pieces) {
      if (!piece || piece === text) continue;
      if (safeMatch(matchStoredSecret, piece)) {
        const parts = working.split(piece);
        working = parts.join(placeholder("matches stored secret"));
        hidden += parts.length - 1;
      }
    }
  }

  const labels = new Map<string, string>();
  const detected = new Set<string>();
  let nextHandle = 0;
  const scan = await scanText(working, (candidate) => {
    detected.add(candidate.value);
    let token: string;
    let handle: string;
    do {
      handle = `a${nextHandle++}`;
      token = tokenForHandle(handle);
    } while (working.includes(token));
    labels.set(token, placeholder(`${candidate.type} hidden`));
    return handle;
  }, { includeOverlapRecipes: true });
  if (scan.findings.length === 0) {
    return { text: working, hidden };
  }

  let rebuilt = scan.tokenizedText;
  for (const value of detected) {
    let index = working.indexOf(value);
    while (index !== -1) {
      hidden += 1;
      index = working.indexOf(value, index + 1);
    }
  }
  for (const [token, label] of labels) {
    const parts = rebuilt.split(token);
    rebuilt = parts.join(label);
  }
  return { text: rebuilt, hidden };
}

async function maskMainText(text: string, matchStoredSecret?: StoredSecretMatcher | null): Promise<{ text: string; hidden: number }> {
  if (!text) return { text, hidden: 0 };

  const storedHandle = matchStoredSecret ? safeMatch(matchStoredSecret, text) : undefined;
  if (storedHandle) {
    return { text: placeholder("matches stored secret"), hidden: 1 };
  }

  let working = text;
  let hidden = 0;
  if (matchStoredSecret) {
    // Secrets often hide inside key=value, user:pass or header-like strings, so check the pieces too.
    const pieces = uniquePieces(text);
    for (const piece of pieces) {
      if (!piece || piece === text) continue;
      if (safeMatch(matchStoredSecret, piece)) {
        working = working.split(piece).join(placeholder("matches stored secret"));
        hidden += 1;
      }
    }
  }

  const scan = await scanText(working, (candidate) => candidate.type);
  if (scan.findings.length === 0) {
    return { text: working, hidden };
  }

  let rebuilt = "";
  let cursor = 0;
  for (const finding of scan.findings) {
    rebuilt += working.slice(cursor, finding.start) + placeholder(`${finding.type} hidden`);
    cursor = finding.end;
  }
  rebuilt += working.slice(cursor);
  return { text: rebuilt, hidden: hidden + scan.findings.length };
}


function safeMatch(matcher: StoredSecretMatcher, value: string): string | undefined {
  try {
    return matcher(value);
  } catch {
    return undefined;
  }
}

function uniquePieces(text: string): string[] {
  const seen = new Set<string>();
  for (const piece of text.split(/[\s=:,;&?/@"']+/)) {
    if (piece) seen.add(piece);
  }
  return [...seen];
}

function placeholder(label: string): string {
  return `[${label}]`;
}

function programName(command: string): string {
  const base = path.basename(command.replace(/\\/g, "/"));
  return base.replace(/\.(exe|cmd|bat)$/i, "");
}

function plainWords(tool: string, args: string[], count: number): { words: string[]; rest: string[] } {
  const valueFlags = GLOBAL_VALUE_FLAGS[tool === "s-gw" || tool === "sgw" ? "s_gw" : tool] || new Set<string>();
  const words: string[] = [];
  let index = 0;
  while (index < args.length && words.length < count) {
    const arg = args[index];
    if (arg.startsWith("-")) {
      index += valueFlags.has(arg) ? 2 : 1;
      continue;
    }
    words.push(arg);
    index += 1;
  }
  return { words, rest: args.slice(index) };
}

function flagValue(args: string[], names: string[]): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    for (const name of names) {
      if (arg === name) return args[index + 1];
      if (arg.startsWith(`${name}=`)) return arg.slice(name.length + 1);
    }
  }
  return undefined;
}

// git@github.com:org/repo.git, ssh://git@host/org/repo, https://host/org/repo.git
export function remoteLocation(value: string): string | undefined {
  const scpLike = value.match(/^[\w.-]+@([\w.-]+):(?!\/)(.+)$/);
  if (scpLike) return `${scpLike[1].toLowerCase()}/${scpLike[2].replace(/\.git$/, "")}`;
  try {
    const url = new URL(value);
    if (!url.hostname) return undefined;
    const tail = url.pathname.replace(/\/+$/, "").replace(/\.git$/, "");
    return `${url.hostname.toLowerCase()}${tail}`;
  } catch {
    return undefined;
  }
}

function urlLocation(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (!/^https?:$/.test(url.protocol)) return undefined;
    return `${url.host.toLowerCase()}${url.pathname === "/" ? "" : url.pathname}`;
  } catch {
    return undefined;
  }
}

interface Described {
  action: string;
  interpreted: boolean;
  note?: string;
  destination?: string;
}

function describeEnvCommand(command: string, maskedArgs: string[]): Described {
  const tool = programName(command);
  if (!tool) {
    return { action: `run an unnamed program (${UNKNOWN_PROGRAM_NOTE})`, interpreted: false, note: UNKNOWN_PROGRAM_NOTE };
  }

  if (tool === "git") return describeGit(maskedArgs);

  if (TWO_WORD_TOOLS.has(tool)) {
    const { words } = plainWords(tool, maskedArgs, 2);
    const repo = tool === "gh" ? flagValue(maskedArgs, ["-R", "--repo"]) : undefined;
    const verb = words.length ? `${tool} ${words.join(" ")}` : tool;
    // gh can target GitHub Enterprise through GH_HOST, so report the repo as given rather than guessing a host.
    return { action: repo ? `${verb} on ${repo}` : verb, interpreted: words.length > 0, ...(repo ? { destination: repo } : {}) };
  }

  if (ONE_WORD_TOOLS.has(tool)) {
    const { words, rest } = plainWords(tool, maskedArgs, 1);
    if (!words.length) return { action: `run ${tool} with no subcommand`, interpreted: true };
    const verb = words[0];
    // "npm run build" reads better with the script name attached.
    if ((tool === "npm" || tool === "pnpm" || tool === "yarn") && verb === "run" && rest[0] && !rest[0].startsWith("-")) {
      return { action: `${tool} run ${rest[0]}`, interpreted: true };
    }
    return { action: `${tool} ${verb}`, interpreted: true };
  }

  if (SCRIPT_RUNNERS.has(tool)) {
    const script = maskedArgs.find((arg) => !arg.startsWith("-"));
    const inline = maskedArgs.some((arg) => arg === "-e" || arg === "-c" || arg === "--eval");
    if (inline) {
      return { action: `run inline ${tool} code (${UNKNOWN_PROGRAM_NOTE})`, interpreted: false, note: UNKNOWN_PROGRAM_NOTE };
    }
    if (!script) {
      return { action: `run ${tool} (${UNKNOWN_PROGRAM_NOTE})`, interpreted: false, note: UNKNOWN_PROGRAM_NOTE };
    }
    return {
      action: `run the ${tool} script ${path.basename(script)} (script arguments not interpreted)`,
      interpreted: false,
      note: "script arguments not interpreted"
    };
  }

  if (HTTP_TOOLS.has(tool)) {
    const url = maskedArgs.map(urlLocation).find(Boolean);
    const method = (flagValue(maskedArgs, ["-X", "--request"]) || "").toUpperCase();
    if (!url) return { action: `${tool} request (destination not stated in the arguments)`, interpreted: true };
    return { action: `${tool} ${method ? `${method} ` : ""}${url}`, interpreted: true, destination: url };
  }

  return { action: `run ${tool} (${UNKNOWN_PROGRAM_NOTE})`, interpreted: false, note: UNKNOWN_PROGRAM_NOTE };
}

function describeGit(maskedArgs: string[]): Described {
  const { words, rest } = plainWords("git", maskedArgs, 1);
  if (!words.length) return { action: "run git with no subcommand", interpreted: true };
  const verb = words[0];
  if (!GIT_REMOTE_VERBS.has(verb)) return { action: `git ${verb}`, interpreted: true };

  const positional = rest.filter((arg) => !arg.startsWith("-"));
  const target = positional[0];
  const location = target ? remoteLocation(target) : undefined;
  if (location) {
    const preposition = verb === "push" ? "to" : "from";
    return { action: `git ${verb} ${preposition} ${location}`, interpreted: true, destination: location };
  }
  if (target && verb !== "remote") {
    // A remote name like "origin": the URL lives in git config, not in the request.
    const preposition = verb === "push" ? "to" : "from";
    return { action: `git ${verb} ${preposition} remote "${target}" (URL not stated in the request)`, interpreted: true };
  }
  return { action: `git ${verb}`, interpreted: true };
}

function describeHttp(request: RequestRecord): Described {
  const http = request.action.http!;
  let location = http.url;
  try {
    const url = new URL(http.url);
    location = `${url.host}${url.pathname}`;
  } catch {
    // keep the raw string; normalizeHttpRequest already validated it on create
  }
  return { action: `send ${http.method} to ${location}`, interpreted: true, destination: location };
}

async function maskUrl(raw: string, matcher?: StoredSecretMatcher | null): Promise<{ text: string; hidden: number }> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return maskMainText(raw, matcher);
  }
  let hidden = 0;
  for (const [name] of [...url.searchParams]) {
    if (SENSITIVE_QUERY.test(name)) {
      url.searchParams.set(name, "hidden");
      hidden += 1;
    }
  }
  const masked = await maskMainText(url.toString(), matcher);
  return { text: masked.text, hidden: hidden + masked.hidden };
}

function credentialsFor(request: RequestRecord, handles: HandleSummary[]): ApprovalSummaryCredential[] {
  const byHandle = new Map(handles.map((item) => [item.handle, item]));
  const bindings = [{ handle: request.handle, injectEnv: request.action.injectEnv }, ...(request.action.env || [])];
  const out: ApprovalSummaryCredential[] = [];
  const seen = new Set<string>();
  for (const binding of bindings) {
    const key = `${binding.handle}\u0000${binding.injectEnv || ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const record = byHandle.get(binding.handle);
    out.push({
      handle: binding.handle,
      name: record?.name || "unknown credential",
      type: record?.type || "unknown",
      ...(request.action.kind === "env_command" && binding.injectEnv ? { injectEnv: binding.injectEnv } : {}),
      known: Boolean(record)
    });
  }
  return out;
}

function credentialPhrase(credentials: ApprovalSummaryCredential[]): string {
  if (!credentials.length) return "no credential";
  const parts = credentials.map((item) => `${item.name} (${item.type})`);
  return parts.join(", ");
}

function scopePreview(request: RequestRecord, context: ApprovalSummaryContext, credentials: ApprovalSummaryCredential[], handle?: HandleSummary): ApprovalScopePreview {
  const preview = context.scopedPolicy ? context.scopedPolicy(request) : { ok: false as const, reason: "Scope preview is not available for this request." };
  if (!preview.ok) {
    return {
      available: false,
      reason: preview.reason,
      exact: false,
      summary: `Always allow is not available: ${preview.reason}`,
      rows: []
    };
  }

  const conditions = preview.conditions;
  const action = request.action;
  const exact = Boolean(conditions.actionKeys?.length);
  const rows: ApprovalScopeRow[] = [
    { label: "Agent", value: (conditions.agents || []).join(", ") || "any agent" },
    { label: "Action type", value: actionKindLabel(action.kind) }
  ];

  if (action.kind === "env_command") {
    rows.push({ label: "Command path", value: (conditions.commands || []).join(", ") || "any command" });
    rows.push({ label: "Executable", value: (conditions.resolvedCommands || []).join(", ") || "not pinned" });
  }
  if (action.kind === "ssh_session") {
    const port = conditions.sshPorts?.[0];
    rows.push({ label: "SSH target", value: `${(conditions.sshTargets || []).join(", ") || "any target"}${port ? ` port ${port}` : ""}` });
  }

  rows.push({
    label: "Credential",
    value: credentials.map((item) => `${item.name} (${item.type})${item.injectEnv ? ` as ${item.injectEnv}` : ""}`).join(", ") || "none"
  });
  if (conditions.workingDirs?.length) {
    rows.push({ label: "Working dir", value: conditions.workingDirs.join(", ") });
  }

  if (exact) {
    rows.push({
      label: "Request",
      value: action.kind === "http_request"
        ? "only this exact method, URL, headers and body"
        : "only this exact command, arguments and timeout"
    });
  } else {
    rows.push({ label: "Arguments", value: action.kind === "ssh_session" ? "any remote command" : "any arguments" });
  }

  const allowed = handle?.policy.allowedDestinations || [];
  if (action.kind === "http_request") {
    rows.push({ label: "Destination", value: extractDestinations(request).join(", ") || "unknown" });
  } else if (action.kind === "ssh_session") {
    rows.push({ label: "Destination", value: extractDestinations(request).join(", ") || "unknown" });
  } else {
    rows.push({
      label: "Destination",
      value: allowed.length ? `any destination the handle policy allows (${allowed.join(", ")})` : "not limited by this rule"
    });
  }
  rows.push({ label: "Lasts", value: "until you edit or delete the policy" });

  const summary = exact
    ? "Creates a durable allow policy that matches only this exact request again."
    : action.kind === "ssh_session"
      ? "Creates a durable allow policy for any remote command on this SSH target with this credential."
      : "Creates a durable allow policy for this agent, command path and credential with any arguments.";

  return { available: true, exact, summary, rows };
}

// Timed grants match the approval action key, which leaves out the remote command for plain SSH sessions.
function allowForText(request: RequestRecord): string {
  const until = "until the chosen time or login session ends";
  if (request.action.kind === "ssh_session" && !request.action.owned) {
    return `Lets this agent run any remote command on this SSH target with this credential ${until}.`;
  }
  return `Lets this agent repeat this exact request with this credential ${until}.`;
}

function actionKindLabel(kind: string): string {
  if (kind === "env_command") return "Run a command with the credential in its environment";
  if (kind === "http_request") return "HTTPS request made by s-gw";
  if (kind === "ssh_session") return "SSH session made by s-gw";
  return "unknown";
}

function extractDestinations(request: RequestRecord): string[] {
  try {
    return extractActionDestinations(request.action).map(destinationKey);
  } catch {
    return [];
  }
}

export async function buildApprovalSummary(request: RequestRecord, context: ApprovalSummaryContext): Promise<ApprovalSummary> {
  const cache = new Map<string, string | undefined>();
  const originalMatcher = context.matchStoredSecret;
  const matcher = originalMatcher ? (value: string) => {
    if (!cache.has(value)) cache.set(value, safeMatch(originalMatcher, value));
    return cache.get(value);
  } : undefined;
  const agent = request.agentName?.trim() || "Unknown agent";
  const action = request.action;
  const rawArgs = Array.isArray(action.args) ? action.args.map((arg) => (typeof arg === "string" ? arg : String(arg ?? ""))) : [];
  const handle = context.handles.find((item) => item.handle === request.handle);
  const credentials = credentialsFor(request, context.handles);

  let described: Described;
  let details: string;
  let hidden = 0;

  if (action.kind === "http_request" && action.http) {
    const http = describeHttp(request);
    const maskedUrl = await maskUrl(action.http.url, matcher);
    const maskedAction = await maskMainText(http.action, matcher);
    hidden += maskedUrl.hidden;
    described = { ...http, action: maskedAction.text, destination: http.destination ? (await maskMainText(http.destination, matcher)).text : undefined };
    details = `${action.http.method} ${maskedUrl.text}`;
  } else if (action.kind === "ssh_session") {
    const masked = await maskArguments(rawArgs, matcher);
    const mainArgs = await maskArguments(rawArgs, matcher, true);
    hidden += masked.hidden;
    const target = action.ssh?.target || "unknown host";
    const port = action.ssh?.port && action.ssh.port !== 22 ? `:${action.ssh.port}` : "";
    const remote = masked.args.join(" ");
    const mainRemote = mainArgs.args.join(" ");
    const transfer = action.ssh?.transfer;
    if (transfer) {
      described = {
        action: `upload ${path.basename(transfer.sourcePath)} over SSH to ${target}${port}:${transfer.destinationPath}`,
        interpreted: true,
        destination: `${target}${port}`
      };
    } else {
      described = {
        action: mainRemote ? `run "${mainRemote}" over SSH on ${target}${port}` : `open an SSH session on ${target}${port} (no command given)`,
        interpreted: true,
        destination: `${target}${port}`
      };
    }
    details = remote ? `ssh ${target}${port} ${remote}` : `ssh ${target}${port}`;
  } else {
    const masked = await maskArguments(rawArgs, matcher);
    const mainArgs = await maskArguments(rawArgs, matcher, true);
    hidden += masked.hidden;
    described = describeEnvCommand(action.command || "", mainArgs.args);
    if (!described.destination) {
      const found = extractDestinations(request);
      if (found.length) {
        const maskedFound = await maskMainText(found.join(", "), matcher);
        described.destination = maskedFound.text;
      }
    }
    const shownCommand = (await maskMainText(programName(action.command || "") || "(unnamed)", matcher)).text;
    details = [shownCommand, ...masked.args].join(" ").trim();
  }

  const destinationKnown = Boolean(described.destination);
  const destination = described.destination || "unknown (not stated in the request)";
  const headline = `${agent} wants to ${described.action}`;

  const summary: ApprovalSummary = {
    headline,
    agent,
    action: described.action,
    interpreted: described.interpreted,
    ...(described.note ? { note: described.note } : {}),
    details,
    hiddenValues: hidden,
    credentials,
    destination,
    destinationKnown,
    storedSecretCheck: matcher ? "checked" : "unavailable",
    decisions: {
      approveOnce: `Runs this exact request one time using ${credentialPhrase(credentials)}. Nothing is remembered.`,
      allowFor: allowForText(request),
      alwaysAllow: scopePreview(request, context, credentials, handle)
    }
  };
  return summary;
}
