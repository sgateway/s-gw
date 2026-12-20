// Templates for the Add credential dialog. They are presets over the existing
// handle model: every secret field becomes its own handle (linked the same way the
// 1Password companion import links fields), and non-secret fields ride along as
// handle details. Nothing here talks to the network.

export type FieldKind = "text" | "secret" | "username" | "url" | "email" | "date" | "multiline" | "otp";
export type HandleType = "api-token" | "ssh-key" | "private-key" | "password" | "credential" | "access-key";
export type TemplateId = "github" | "aws" | "ai" | "ssh" | "database" | "login" | "api-token" | "password" | "custom";

export const fieldKinds: Array<{ kind: FieldKind; label: string }> = [
  { kind: "text", label: "Text" },
  { kind: "secret", label: "Secret" },
  { kind: "username", label: "Username" },
  { kind: "url", label: "URL" },
  { kind: "email", label: "Email" },
  { kind: "date", label: "Date" },
  { kind: "multiline", label: "Multi-line / key" },
  { kind: "otp", label: "One-time code" }
];

export const handleTypes: Array<{ value: HandleType; label: string }> = [
  { value: "api-token", label: "API token" },
  { value: "private-key", label: "Private key" },
  { value: "password", label: "Password" },
  { value: "credential", label: "Credential pair" },
  { value: "access-key", label: "Access key" },
  { value: "ssh-key", label: "SSH key" }
];

export function isSecretKind(kind: FieldKind): boolean {
  return kind === "secret" || kind === "multiline" || kind === "otp";
}

export function fieldKindLabel(kind: FieldKind): string {
  return fieldKinds.find((item) => item.kind === kind)?.label ?? kind;
}

function defaultHandleType(kind: FieldKind): HandleType {
  if (kind === "multiline") return "private-key";
  if (kind === "otp") return "credential";
  return "api-token";
}

export interface DraftField {
  id: string;
  key?: string;
  kind: FieldKind;
  label: string;
  value: string;
  env: string;
  optional?: boolean;
  fromTemplate?: boolean;
  handleType?: HandleType;
  // Show the value by default; used for identifiers like an AWS access key ID.
  plain?: boolean;
}

type FieldPreset = Omit<DraftField, "id" | "value" | "fromTemplate">;

export interface CredentialTemplate {
  id: TemplateId;
  label: string;
  hint: string;
  badge: string;
  title: string;
  provider: string;
  commands: string[];
  fields: FieldPreset[];
}

export const credentialTemplates: CredentialTemplate[] = [
  {
    id: "github", label: "GitHub token", hint: "gh, git", badge: "GH", title: "GitHub token", provider: "github",
    commands: ["gh", "git"],
    fields: [{ key: "token", kind: "secret", label: "Token", env: "GITHUB_TOKEN", handleType: "api-token" }]
  },
  {
    id: "aws", label: "AWS access key", hint: "key ID + secret", badge: "AWS", title: "AWS access key", provider: "aws",
    commands: ["aws"],
    fields: [
      { key: "accessKeyId", kind: "secret", label: "Access key ID", env: "AWS_ACCESS_KEY_ID", handleType: "access-key", plain: true },
      { key: "secretAccessKey", kind: "secret", label: "Secret access key", env: "AWS_SECRET_ACCESS_KEY", handleType: "access-key" },
      { key: "region", kind: "text", label: "Region", env: "AWS_REGION", optional: true }
    ]
  },
  {
    id: "ai", label: "AI API key", hint: "OpenAI, Anthropic, Gemini", badge: "AI", title: "AI API key", provider: "openai",
    commands: [],
    fields: [{ key: "apiKey", kind: "secret", label: "API key", env: "OPENAI_API_KEY", handleType: "api-token" }]
  },
  {
    id: "ssh", label: "SSH key", hint: "key + passphrase", badge: "SSH", title: "SSH key", provider: "ssh",
    commands: [],
    fields: [
      { key: "privateKey", kind: "multiline", label: "Private key", env: "", handleType: "ssh-key" },
      { key: "passphrase", kind: "secret", label: "Passphrase", env: "", handleType: "password", optional: true }
    ]
  },
  {
    id: "database", label: "Database", hint: "host, user, password", badge: "DB", title: "Database", provider: "",
    commands: [],
    fields: [
      { key: "host", kind: "text", label: "Host", env: "DB_HOST" },
      { key: "port", kind: "text", label: "Port", env: "DB_PORT", optional: true },
      { key: "database", kind: "text", label: "Database name", env: "DB_NAME", optional: true },
      { key: "user", kind: "username", label: "User", env: "DB_USER" },
      { key: "password", kind: "secret", label: "Password", env: "DB_PASSWORD", handleType: "password" }
    ]
  },
  {
    id: "login", label: "Login", hint: "HTTPS basic", badge: "LOG", title: "Login", provider: "",
    commands: [],
    fields: [
      { key: "url", kind: "url", label: "Website", env: "", optional: true },
      { key: "username", kind: "username", label: "Username", env: "" },
      { key: "password", kind: "secret", label: "Password", env: "", handleType: "password" }
    ]
  },
  {
    id: "api-token", label: "Other API token", hint: "any service", badge: "API", title: "API token", provider: "",
    commands: [],
    fields: [{ key: "token", kind: "secret", label: "Token", env: "API_TOKEN", handleType: "api-token" }]
  },
  {
    id: "password", label: "Password", hint: "single secret", badge: "PW", title: "Password", provider: "",
    commands: [],
    fields: [{ key: "password", kind: "secret", label: "Password", env: "", handleType: "password" }]
  },
  {
    id: "custom", label: "Custom", hint: "build your own fields", badge: "{ }", title: "", provider: "",
    commands: [],
    fields: [{ kind: "secret", label: "Secret", env: "", handleType: "api-token" }]
  }
];

export function templateById(id: TemplateId): CredentialTemplate {
  const found = credentialTemplates.find((template) => template.id === id);
  if (!found) throw new Error(`Unknown credential template: ${id}`);
  return found;
}

export interface CredentialDraft {
  templateId: TemplateId;
  title: string;
  provider: string;
  fields: DraftField[];
  commands: string[];
  expiresAt: string;
  notes: string;
  tags: string[];
  detected?: string;
}

let fieldCounter = 0;
function nextFieldId(): string {
  fieldCounter += 1;
  return `field-${fieldCounter}`;
}

export function draftFromTemplate(id: TemplateId): CredentialDraft {
  const template = templateById(id);
  return {
    templateId: id,
    title: template.title,
    provider: template.provider,
    fields: template.fields.map((preset) => ({ ...preset, id: nextFieldId(), value: "", fromTemplate: true })),
    commands: [...template.commands],
    expiresAt: "",
    notes: "",
    tags: []
  };
}

// --- field editing -------------------------------------------------------

export function addField(draft: CredentialDraft, kind: FieldKind): CredentialDraft {
  const field: DraftField = {
    id: nextFieldId(),
    kind,
    label: fieldKindLabel(kind),
    value: "",
    env: "",
    optional: true,
    ...(isSecretKind(kind) ? { handleType: defaultHandleType(kind) } : {})
  };
  return { ...draft, fields: [...draft.fields, field] };
}

export function removeField(draft: CredentialDraft, id: string): CredentialDraft {
  return { ...draft, fields: draft.fields.filter((field) => field.id !== id) };
}

export function moveField(draft: CredentialDraft, id: string, delta: -1 | 1): CredentialDraft {
  const index = draft.fields.findIndex((field) => field.id === id);
  const target = index + delta;
  if (index < 0 || target < 0 || target >= draft.fields.length) return draft;
  const fields = [...draft.fields];
  const [moved] = fields.splice(index, 1);
  fields.splice(target, 0, moved!);
  return { ...draft, fields };
}

export function updateField(draft: CredentialDraft, id: string, patch: Partial<Omit<DraftField, "id">>): CredentialDraft {
  return { ...draft, fields: draft.fields.map((field) => field.id === id ? { ...field, ...patch } : field) };
}

export function changeFieldKind(draft: CredentialDraft, id: string, kind: FieldKind): CredentialDraft {
  return {
    ...draft,
    fields: draft.fields.map((field) => {
      if (field.id !== id) return field;
      const next: DraftField = { ...field, kind };
      if (isSecretKind(kind)) next.handleType = field.handleType ?? defaultHandleType(kind);
      else delete next.handleType;
      return next;
    })
  };
}

export function splitFields(draft: CredentialDraft): { secrets: DraftField[]; metadata: DraftField[] } {
  const secrets: DraftField[] = [];
  const metadata: DraftField[] = [];
  for (const field of draft.fields) {
    if (isSecretKind(field.kind)) secrets.push(field);
    else metadata.push(field);
  }
  return { secrets, metadata };
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function envIsValid(env: string): boolean {
  return env.trim() === "" || ENV_NAME.test(env.trim());
}

export function draftProblems(draft: CredentialDraft): string[] {
  const problems: string[] = [];
  if (!draft.title.trim()) problems.push("Add a name.");
  const { secrets } = splitFields(draft);
  const filled = secrets.filter((field) => field.value !== "");
  if (!filled.length) problems.push("Fill in at least one secret field.");
  for (const field of draft.fields) {
    if (!field.optional && field.value === "") problems.push(`${field.label || "A field"} is required.`);
    if (!field.label.trim()) problems.push("Every field needs a label.");
    if (!envIsValid(field.env)) problems.push(`${field.env} is not a valid environment variable name.`);
  }
  const envs = draft.fields.map((field) => field.env.trim()).filter(Boolean);
  const dupe = envs.find((env, index) => envs.indexOf(env) !== index);
  if (dupe) problems.push(`${dupe} is used by more than one field.`);
  return [...new Set(problems)];
}

// --- save payloads ------------------------------------------------------

export interface SecretDetailsPayload {
  item?: string;
  field?: string;
  linkedTo?: string;
  fields?: Array<{ label: string; kind: "text" | "username" | "url" | "email" | "date"; value: string; env?: string }>;
  expiresAt?: string;
  notes?: string;
  tags?: string[];
}

export interface SecretPayload {
  name: string;
  type: HandleType;
  provider?: string;
  injectEnv?: string;
  allowedCommands: string[];
  value: string;
  backend: "keychain";
  details?: SecretDetailsPayload;
}

export interface SavePlan {
  fieldId: string;
  label: string;
  payload: SecretPayload;
}

export function handleNameFor(title: string, label: string, many: boolean): string {
  return many ? `${title} ${label}`.trim() : title.trim();
}

// One payload per filled secret field. The first carries the item's metadata,
// notes and tags; the rest point back to it with linkedTo at save time.
export function buildSavePlan(draft: CredentialDraft): SavePlan[] {
  const title = draft.title.trim();
  const { secrets, metadata } = splitFields(draft);
  const filled = secrets.filter((field) => field.value !== "");
  const many = filled.length > 1;
  const provider = draft.provider.trim();
  const commands = [...new Set(draft.commands.map((command) => command.trim()).filter(Boolean))];
  const metaFields = metadata
    .filter((field) => field.value.trim() !== "")
    .map((field) => ({
      label: field.label.trim(),
      kind: field.kind as "text" | "username" | "url" | "email" | "date",
      value: field.value.trim(),
      ...(field.env.trim() ? { env: field.env.trim() } : {})
    }));
  const tags = [...new Set(draft.tags.map((tag) => tag.trim()).filter(Boolean))];

  return filled.map((field, index) => {
    const details: SecretDetailsPayload = { item: title, field: field.label.trim() };
    if (index === 0 && metaFields.length) details.fields = metaFields;
    if (draft.expiresAt) details.expiresAt = draft.expiresAt;
    if (index === 0 && draft.notes.trim()) details.notes = draft.notes;
    if (tags.length) details.tags = tags;
    const payload: SecretPayload = {
      name: handleNameFor(title, field.label.trim(), many),
      type: field.handleType ?? defaultHandleType(field.kind),
      ...(provider ? { provider } : {}),
      ...(field.env.trim() ? { injectEnv: field.env.trim() } : {}),
      allowedCommands: commands,
      value: field.value,
      backend: "keychain",
      details
    };
    return { fieldId: field.id, label: field.label.trim(), payload };
  });
}

export function withLink(payload: SecretPayload, primaryHandle: string | undefined): SecretPayload {
  if (!primaryHandle) return payload;
  return { ...payload, details: { ...payload.details, linkedTo: primaryHandle } };
}

// --- paste detection ----------------------------------------------------

export interface Detection {
  templateId: TemplateId;
  label: string;
  title: string;
  provider?: string;
  commands?: string[];
  values: Record<string, string>;
  env?: Record<string, string>;
}

interface Rule {
  pattern: RegExp;
  detect: (match: RegExpMatchArray, value: string) => Detection | null;
}

const PEM_KEY = /^-----BEGIN ((?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----\r?\n[\s\S]+\r?\n-----END \1?PRIVATE KEY-----$/;

function tokenDetection(templateId: TemplateId, label: string, provider: string, field: string, env: string, commands: string[] = []): Rule["detect"] {
  return (_match, value) => ({
    templateId, label, title: label, provider, commands, values: { [field]: value }, env: { [field]: env }
  });
}

const rules: Rule[] = [
  {
    pattern: PEM_KEY,
    detect: (match, value) => ({
      templateId: "ssh",
      label: match[1]?.trim() === "OPENSSH" ? "OpenSSH private key" : "PEM private key",
      title: "SSH key",
      provider: "ssh",
      values: { privateKey: value }
    })
  },
  { pattern: /^gh[pousr]_[A-Za-z0-9]{36,251}$/, detect: tokenDetection("github", "GitHub token", "github", "token", "GITHUB_TOKEN", ["gh", "git"]) },
  { pattern: /^github_pat_[A-Za-z0-9_]{22,251}$/, detect: tokenDetection("github", "GitHub token", "github", "token", "GITHUB_TOKEN", ["gh", "git"]) },
  { pattern: /^sk-ant-[A-Za-z0-9_-]{20,}$/, detect: tokenDetection("ai", "Anthropic API key", "anthropic", "apiKey", "ANTHROPIC_API_KEY") },
  { pattern: /^sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}$/, detect: tokenDetection("ai", "OpenAI API key", "openai", "apiKey", "OPENAI_API_KEY") },
  { pattern: /^AIza[0-9A-Za-z_-]{35}$/, detect: tokenDetection("ai", "Google API key", "google", "apiKey", "GEMINI_API_KEY") },
  {
    pattern: /^(xox[bpaer]|xapp)-[A-Za-z0-9-]{10,}$/,
    detect: (match, value) => {
      const kind = match[1];
      const label = kind === "xoxb" ? "Slack bot token" : kind === "xoxp" ? "Slack user token" : kind === "xapp" ? "Slack app token" : "Slack token";
      const env = kind === "xoxb" ? "SLACK_BOT_TOKEN" : kind === "xoxp" ? "SLACK_USER_TOKEN" : kind === "xapp" ? "SLACK_APP_TOKEN" : "SLACK_TOKEN";
      return { templateId: "api-token", label, title: label, provider: "slack", values: { token: value }, env: { token: env } };
    }
  },
  { pattern: /^glpat-[A-Za-z0-9_-]{20,}$/, detect: tokenDetection("api-token", "GitLab token", "gitlab", "token", "GITLAB_TOKEN", ["glab", "git"]) },
  { pattern: /^npm_[A-Za-z0-9]{36}$/, detect: tokenDetection("api-token", "npm token", "npm", "token", "NPM_TOKEN", ["npm"]) },
  { pattern: /^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}$/, detect: tokenDetection("api-token", "Stripe key", "stripe", "token", "STRIPE_API_KEY") },
  {
    pattern: /^(?:AKIA|ASIA)[A-Z0-9]{16}$/,
    detect: (_match, value) => ({ templateId: "aws", label: "AWS access key", title: "AWS access key", provider: "aws", commands: ["aws"], values: { accessKeyId: value } })
  },
  {
    // a key ID and secret pasted together, as in the CSV AWS offers on download
    pattern: /^((?:AKIA|ASIA)[A-Z0-9]{16})[\s,:;]+([A-Za-z0-9/+=]{40})$/,
    detect: (match) => ({
      templateId: "aws", label: "AWS access key", title: "AWS access key", provider: "aws", commands: ["aws"],
      values: { accessKeyId: match[1]!, secretAccessKey: match[2]! }
    })
  },
  {
    pattern: /^(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?):\/\/\S+$/i,
    detect: (match, value) => databaseDetection(match[1]!.toLowerCase(), value)
  }
];

function databaseDetection(scheme: string, value: string): Detection | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (!url.hostname) return null;
  const engine = scheme.startsWith("postgres") ? "postgres" : scheme.startsWith("mongodb") ? "mongodb" : scheme.startsWith("redis") ? "redis" : "mysql";
  const names: Record<string, string> = { postgres: "Postgres", mysql: "MySQL", mongodb: "MongoDB", redis: "Redis" };
  const env: Record<string, Record<string, string>> = {
    postgres: { host: "PGHOST", port: "PGPORT", database: "PGDATABASE", user: "PGUSER", password: "PGPASSWORD" },
    mysql: { host: "MYSQL_HOST", port: "MYSQL_TCP_PORT", database: "MYSQL_DATABASE", user: "MYSQL_USER", password: "MYSQL_PWD" }
  };
  const commands: Record<string, string[]> = { postgres: ["psql"], mysql: ["mysql"], mongodb: ["mongosh"], redis: ["redis-cli"] };
  const decode = (text: string) => {
    try {
      return decodeURIComponent(text);
    } catch {
      return text;
    }
  };
  const values: Record<string, string> = { host: url.hostname, connectionUrl: value };
  if (url.port) values.port = url.port;
  const database = decode(url.pathname.replace(/^\//, ""));
  if (database) values.database = database;
  if (url.username) values.user = decode(url.username);
  if (url.password) values.password = decode(url.password);
  return {
    templateId: "database",
    label: `${names[engine]} connection string`,
    title: `${names[engine]} database`,
    provider: engine,
    commands: commands[engine],
    values,
    env: env[engine]
  };
}

export function detectCredential(raw: string): Detection | null {
  const value = raw.trim();
  if (!value || value.length > 16_384) return null;
  for (const rule of rules) {
    const match = value.match(rule.pattern);
    if (!match) continue;
    const found = rule.detect(match, value);
    if (found) return found;
  }
  return null;
}

// Builds the step 2 draft for a pasted value. Unknown shapes land in the Other API
// token template so the value is never dropped.
export function draftFromPaste(raw: string): { draft: CredentialDraft; detection: Detection | null } {
  const detection = detectCredential(raw);
  if (!detection) {
    const draft = draftFromTemplate("api-token");
    draft.fields = draft.fields.map((field) => field.key === "token" ? { ...field, value: raw.trim() } : field);
    return { draft, detection: null };
  }

  let draft = draftFromTemplate(detection.templateId);
  draft = { ...draft, title: detection.title, detected: detection.label };
  if (detection.provider !== undefined) draft.provider = detection.provider;
  if (detection.commands) draft.commands = [...detection.commands];
  draft.fields = draft.fields.map((field) => {
    if (!field.key) return field;
    const next = { ...field };
    if (detection.values[field.key] !== undefined) next.value = detection.values[field.key]!;
    if (detection.env?.[field.key] !== undefined) next.env = detection.env[field.key]!;
    return next;
  });
  if (detection.values.connectionUrl) {
    // keep the whole URL too; plenty of tools only read DATABASE_URL
    draft.fields = [...draft.fields, {
      id: nextFieldId(),
      key: "connectionUrl",
      kind: "secret",
      label: "Connection URL",
      value: detection.values.connectionUrl,
      env: "DATABASE_URL",
      optional: true,
      fromTemplate: true,
      handleType: "credential"
    }];
  }
  return { draft, detection };
}

export function agentHint(title: string, commands: string[]): string {
  const name = title.trim() || "this credential";
  if (!commands.length) return `Use the s-gw handle "${name}" when a command needs it.`;
  return `Use the s-gw handle "${name}" to run ${commands.join(", ")} commands.`;
}
