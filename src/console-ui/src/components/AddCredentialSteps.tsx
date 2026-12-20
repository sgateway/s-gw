import * as React from "react";
import { ArrowDown, ArrowUp, Check, ChevronRight, ClipboardPaste, Copy, Eye, EyeOff, Loader2, Plus, X } from "lucide-react";
import { toast } from "sonner";

import { ProviderIdentity } from "@/components/ProviderIdentity";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  credentialTemplates,
  fieldKindLabel,
  fieldKinds,
  handleTypes,
  isSecretKind,
  templateById,
  type CredentialDraft,
  type DraftField,
  type FieldKind,
  type HandleType,
  type TemplateId
} from "@/lib/credential-templates";
import { importOnePasswordItem, previewOnePasswordItem, type OnePasswordImportResult, type OnePasswordPreview } from "@/lib/api";
import { cn } from "@/lib/utils";

const badgeTone: Record<TemplateId, string> = {
  github: "bg-zinc-200 text-zinc-900",
  aws: "bg-amber-400 text-zinc-950",
  ai: "bg-orange-300 text-zinc-950",
  ssh: "bg-sky-300 text-zinc-950",
  database: "bg-violet-300 text-zinc-950",
  login: "bg-teal-300 text-zinc-950",
  "api-token": "bg-yellow-200 text-zinc-950",
  password: "bg-slate-300 text-zinc-950",
  custom: "bg-slate-600 text-white"
};

export function TemplateBadge({ templateId, className }: { templateId: TemplateId; className?: string }) {
  return (
    <span aria-hidden="true" className={cn("inline-flex h-7 min-w-7 shrink-0 items-center justify-center rounded-md px-1 text-[11px] font-bold", badgeTone[templateId], className)}>
      {templateById(templateId).badge}
    </span>
  );
}

// Masks a textarea the way a password input is masked, so a pasted key is not shown.
const maskedStyle = { WebkitTextSecurity: "disc" } as React.CSSProperties;

export function TemplatePicker({
  onPick,
  onPaste,
  onLinkOnePassword,
  onClassic
}: {
  onPick: (id: TemplateId) => void;
  onPaste: (value: string) => void;
  onLinkOnePassword: () => void;
  onClassic: () => void;
}) {
  const [typed, setTyped] = React.useState("");
  const pasteId = React.useId();
  const pasteHelpId = React.useId();

  function finish(text: string) {
    if (!text.trim()) return;
    setTyped("");
    onPaste(text);
  }

  return (
    <div className="grid gap-4" data-add-credential-step="pick">
      <p className="text-sm text-muted-foreground">Pick what you're adding, or paste it and s-gw works it out.</p>
      <div className="grid gap-1 rounded-lg border border-dashed border-primary/40 bg-primary/5 p-3">
        <label htmlFor={pasteId} className="flex items-center gap-2 font-medium">
          <ClipboardPaste className="h-4 w-4" aria-hidden="true" />
          Paste a key, token or private key
        </label>
        <Textarea
          id={pasteId}
          data-add-credential-paste
          aria-describedby={pasteHelpId}
          autoComplete="off"
          spellCheck={false}
          rows={2}
          style={maskedStyle}
          className="max-h-24 min-h-10 resize-none font-mono"
          placeholder="Paste here"
          value={typed}
          onPaste={(event) => {
            const text = event.clipboardData.getData("text");
            if (!text.trim()) return;
            event.preventDefault();
            finish(text);
          }}
          onChange={(event) => setTyped(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.shiftKey && typed.trim()) {
              event.preventDefault();
              finish(typed);
            }
          }}
        />
        <p id={pasteHelpId} className="text-xs text-muted-foreground">
          Detects GitHub, AWS, OpenAI, Anthropic, Slack, SSH keys and more. Detection runs in this page; the value is sent only when you save.
        </p>
        {typed.trim() ? <Button type="button" size="sm" className="justify-self-start" onClick={() => finish(typed)}>Continue</Button> : null}
      </div>
      <div role="group" aria-label="Templates" className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        {credentialTemplates.map((template) => (
          <button
            key={template.id}
            type="button"
            data-add-credential-template={template.id}
            aria-label={`${template.label}: ${template.hint}`}
            className="flex min-h-24 flex-col items-center justify-center gap-1 rounded-lg border bg-card p-2 text-center outline-none transition-colors hover:border-primary/60 hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
            onClick={() => onPick(template.id)}
          >
            <TemplateBadge templateId={template.id} />
            <span className="text-sm font-medium leading-tight">{template.label}</span>
            <span className="text-xs leading-tight text-muted-foreground">{template.hint}</span>
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card p-3">
        <span aria-hidden="true" className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-blue-600 text-xs font-bold text-white">1</span>
        <div className="min-w-0 flex-1">
          <p className="font-medium">Already in 1Password?</p>
          <p className="text-xs text-muted-foreground">Link the item instead of copying it. s-gw keeps only a reference.</p>
        </div>
        <Button type="button" variant="ghost" size="sm" data-add-credential-onepassword onClick={onLinkOnePassword}>
          Link the item instead <ChevronRight className="h-4 w-4" />
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span>Prefer one value with every option on one page?</span>
        <Button type="button" variant="link" size="sm" className="h-auto p-0 text-xs" data-add-credential-classic onClick={onClassic}>
          Use the single-value form
        </Button>
      </div>
    </div>
  );
}

function SecretValue({
  field,
  inputId,
  describedBy,
  onChange,
  focusTarget
}: {
  field: DraftField;
  inputId: string;
  describedBy?: string;
  onChange: (value: string) => void;
  focusTarget?: string;
}) {
  const [shown, setShown] = React.useState(Boolean(field.plain));
  const common = {
    id: inputId,
    "data-field-value": field.id,
    "data-focus-target": focusTarget,
    "aria-describedby": describedBy,
    "aria-required": field.optional ? undefined : ("true" as const),
    autoComplete: "off",
    spellCheck: false,
    value: field.value
  };
  return (
    <div className="flex min-w-0 items-start gap-1">
      {field.kind === "multiline" ? (
        <Textarea
          {...common}
          rows={4}
          style={shown ? undefined : maskedStyle}
          className="max-h-40 min-w-0 flex-1 font-mono text-xs"
          placeholder={field.optional ? "Optional" : "Paste the key"}
          onChange={(event) => onChange(event.target.value)}
        />
      ) : (
        <Input
          {...common}
          type={shown ? "text" : "password"}
          inputMode={field.kind === "otp" ? "text" : undefined}
          className="min-w-0 flex-1 font-mono"
          placeholder={field.optional ? "Optional" : ""}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
      <Button
        type="button"
        variant="outline"
        size="sm"
        aria-pressed={shown}
        aria-label={`${shown ? "Hide" : "Show"} ${field.label || "value"}`}
        onClick={() => setShown((value) => !value)}
      >
        {shown ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        <span className="sr-only sm:not-sr-only">{shown ? "Hide" : "Show"}</span>
      </Button>
    </div>
  );
}

const plainInputType: Partial<Record<FieldKind, string>> = { url: "url", email: "email", date: "date" };

function FieldRow({
  field,
  index,
  count,
  onChange,
  onLabel,
  onRemove,
  onMove
}: {
  field: DraftField;
  index: number;
  count: number;
  onChange: (value: string) => void;
  onLabel: (label: string) => void;
  onRemove: () => void;
  onMove: (delta: -1 | 1) => void;
}) {
  const valueId = React.useId();
  const labelId = React.useId();
  const name = field.label || `Field ${index + 1}`;
  const secret = isSecretKind(field.kind);
  return (
    <div className="grid gap-1.5 rounded-lg border bg-card/60 p-2" data-add-credential-field={field.kind}>
      <div className="flex min-w-0 items-center gap-1.5">
        {field.fromTemplate ? (
          <label htmlFor={valueId} className="min-w-0 flex-1 truncate text-sm">
            {field.label}{field.optional ? <span className="text-muted-foreground"> (optional)</span> : null}
          </label>
        ) : (
          <>
            <label htmlFor={labelId} className="sr-only">Label for field {index + 1}</label>
            <Input id={labelId} data-field-label={field.id} className="h-7 min-w-0 flex-1 text-sm" placeholder="Label" value={field.label} onChange={(event) => onLabel(event.target.value)} />
          </>
        )}
        <span className={cn("shrink-0 rounded-full border px-2 py-0.5 text-[11px]", secret ? "border-primary/50 text-primary" : "text-muted-foreground")}>
          {fieldKindLabel(field.kind)}
        </span>
        <Button type="button" variant="ghost" size="icon" className="h-7 w-7" aria-label={`Move ${name} up`} disabled={index === 0} onClick={() => onMove(-1)}>
          <ArrowUp className="h-3.5 w-3.5" />
        </Button>
        <Button type="button" variant="ghost" size="icon" className="h-7 w-7" aria-label={`Move ${name} down`} disabled={index === count - 1} onClick={() => onMove(1)}>
          <ArrowDown className="h-3.5 w-3.5" />
        </Button>
        <Button type="button" variant="ghost" size="icon" className="h-7 w-7" aria-label={`Remove ${name}`} data-field-remove={field.id} onClick={onRemove}>
          <X className="h-3.5 w-3.5" />
        </Button>
      </div>
      {!field.fromTemplate ? <label htmlFor={valueId} className="sr-only">{name} value</label> : null}
      {secret ? (
        <SecretValue field={field} inputId={valueId} onChange={onChange} />
      ) : (
        <Input
          id={valueId}
          data-field-value={field.id}
          type={plainInputType[field.kind] ?? "text"}
          autoComplete="off"
          aria-required={field.optional ? undefined : "true"}
          placeholder={field.optional ? "Optional" : ""}
          value={field.value}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </div>
  );
}

function CommandChips({ commands, onChange }: { commands: string[]; onChange: (commands: string[]) => void }) {
  const [next, setNext] = React.useState("");
  const inputId = React.useId();
  function add() {
    const value = next.trim();
    if (!value) return;
    if (!commands.includes(value)) onChange([...commands, value]);
    setNext("");
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5" data-add-credential-commands>
      {commands.map((command) => (
        <span key={command} className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-xs">
          {command}
          <button type="button" className="rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring" aria-label={`Remove allowed command ${command}`} onClick={() => onChange(commands.filter((item) => item !== command))}>
            <X className="h-3 w-3" />
          </button>
        </span>
      ))}
      <label htmlFor={inputId} className="sr-only">Add allowed command</label>
      <Input
        id={inputId}
        data-add-credential-command-input
        className="h-7 w-36 text-xs"
        placeholder="+ add command"
        value={next}
        onChange={(event) => setNext(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Enter" || event.key === ",") {
            event.preventDefault();
            add();
          }
        }}
        onBlur={add}
      />
    </div>
  );
}

export function TemplateForm({
  draft,
  problems,
  titleRef,
  onDraft,
  onAddField,
  onRemoveField,
  onMoveField,
  onFieldChange,
  onClassic
}: {
  draft: CredentialDraft;
  problems: string[];
  titleRef: React.RefObject<HTMLInputElement | null>;
  onDraft: (patch: Partial<CredentialDraft>) => void;
  onAddField: (kind: FieldKind) => void;
  onRemoveField: (id: string) => void;
  onMoveField: (id: string, delta: -1 | 1) => void;
  onFieldChange: (id: string, patch: Partial<DraftField>) => void;
  onClassic: () => void;
}) {
  const titleId = React.useId();
  const providerId = React.useId();
  const expiresId = React.useId();
  const notesId = React.useId();
  const tagsId = React.useId();
  const [tagText, setTagText] = React.useState(draft.tags.join(", "));
  const secretFields = draft.fields.filter((field) => isSecretKind(field.kind));
  const hasMetadataEnv = draft.fields.some((field) => !isSecretKind(field.kind) && field.env.trim());

  return (
    <div className="grid gap-4" data-add-credential-step="template">
      <div className="flex min-w-0 items-center gap-2">
        <TemplateBadge templateId={draft.templateId} className="h-9 min-w-9 text-xs" />
        <div className="grid min-w-0 flex-1 gap-1">
          <label htmlFor={titleId} className="sr-only">Credential name (required)</label>
          <Input id={titleId} ref={titleRef} data-focus-target="title" aria-required="true" className="font-medium" placeholder="Credential name" value={draft.title} onChange={(event) => onDraft({ title: event.target.value })} />
        </div>
        {draft.provider.trim() ? <span className="hidden shrink-0 text-xs sm:inline-flex"><ProviderIdentity provider={draft.provider} /></span> : null}
      </div>
      {draft.detected ? (
        <p role="status" className="flex items-start gap-2 rounded-lg border border-primary/40 bg-primary/10 px-3 py-2 text-xs">
          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Detected {draft.detected} from paste. Name, provider, environment variables and commands were filled in; check them before saving.</span>
        </p>
      ) : null}
      <div className="grid gap-1">
        <label htmlFor={providerId} className="text-xs text-muted-foreground">Provider (optional)</label>
        <Input id={providerId} placeholder="Provider, e.g. aws" value={draft.provider} onChange={(event) => onDraft({ provider: event.target.value })} />
      </div>
      <div className="grid gap-2" role="group" aria-label="Fields">
        {draft.fields.map((field, index) => (
          <FieldRow
            key={field.id}
            field={field}
            index={index}
            count={draft.fields.length}
            onChange={(value) => onFieldChange(field.id, { value })}
            onLabel={(label) => onFieldChange(field.id, { label })}
            onRemove={() => onRemoveField(field.id)}
            onMove={(delta) => onMoveField(field.id, delta)}
          />
        ))}
        <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-dashed p-2" role="group" aria-label="Add field">
          <span className="flex items-center gap-1 text-xs font-medium text-primary"><Plus className="h-3.5 w-3.5" aria-hidden="true" />Add field</span>
          {fieldKinds.map((item) => (
            <Button key={item.kind} type="button" variant="outline" size="sm" className="h-7 px-2 text-xs" data-add-field={item.kind} aria-label={`Add ${item.label} field`} onClick={() => onAddField(item.kind)}>
              {item.label}
            </Button>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">Secret, Multi-line / key and One-time code values are stored as secrets, one linked handle each. Text, Username, URL, Email and Date are plain details that agents can read.</p>
      </div>
      <div className="grid gap-1">
        <label htmlFor={expiresId} className="text-xs text-muted-foreground">Expires (optional)</label>
        <Input id={expiresId} type="date" className="w-44" value={draft.expiresAt} onChange={(event) => onDraft({ expiresAt: event.target.value })} />
      </div>
      <section className="grid gap-2 border-t pt-3" aria-label="How agents use it">
        <h3 className="text-sm font-medium">How agents use it <span className="font-normal text-muted-foreground">· filled from the template, edit if needed</span></h3>
        <div className="grid gap-1.5">
          {draft.fields.map((field, index) => (
            <EnvRow key={field.id} field={field} index={index} onEnv={(env) => onFieldChange(field.id, { env })} />
          ))}
        </div>
        {hasMetadataEnv ? <p className="text-xs text-muted-foreground">Only secret fields are injected. Plain fields show their variable as a hint in the handle details.</p> : null}
        <div className="grid gap-1">
          <span className="text-xs text-muted-foreground">Allowed commands (empty means any command you approve)</span>
          <CommandChips commands={draft.commands} onChange={(commands) => onDraft({ commands })} />
        </div>
      </section>
      <details className="rounded-lg border px-3 py-2">
        <summary className="cursor-pointer text-sm">Notes and tags</summary>
        <div className="mt-2 grid gap-2">
          <label htmlFor={notesId} className="text-xs text-muted-foreground">Notes (not secret, agents can read them)</label>
          <Textarea id={notesId} className="max-h-32" value={draft.notes} onChange={(event) => onDraft({ notes: event.target.value })} />
          <label htmlFor={tagsId} className="text-xs text-muted-foreground">Tags, comma separated</label>
          <Input
            id={tagsId}
            value={tagText}
            onChange={(event) => {
              setTagText(event.target.value);
              onDraft({ tags: event.target.value.split(",").map((tag) => tag.trim()).filter(Boolean) });
            }}
          />
        </div>
      </details>
      <details className="rounded-lg border px-3 py-2">
        <summary className="cursor-pointer text-sm">Advanced</summary>
        <div className="mt-2 grid gap-2">
          {secretFields.map((field) => (
            <HandleTypeRow key={field.id} field={field} onType={(handleType) => onFieldChange(field.id, { handleType })} />
          ))}
          <p className="text-xs text-muted-foreground">The single-value form keeps the first secret field and the first command.</p>
          <Button type="button" variant="outline" size="sm" className="justify-self-start" onClick={onClassic}>Use the single-value form</Button>
        </div>
      </details>
      {problems.length ? <p data-add-credential-problems className="text-xs text-muted-foreground">{problems[0]}</p> : null}
    </div>
  );
}

function EnvRow({ field, index, onEnv }: { field: DraftField; index: number; onEnv: (env: string) => void }) {
  const envId = React.useId();
  const name = field.label || `Field ${index + 1}`;
  return (
    <div className="flex min-w-0 items-center gap-2">
      <label htmlFor={envId} className="w-32 shrink-0 truncate text-xs text-muted-foreground" title={name}>{name}</label>
      <Input
        id={envId}
        data-field-env={field.id}
        className="h-8 min-w-0 flex-1 font-mono text-xs"
        placeholder="ENV_NAME (optional)"
        value={field.env}
        onChange={(event) => onEnv(event.target.value)}
      />
    </div>
  );
}

function HandleTypeRow({ field, onType }: { field: DraftField; onType: (type: HandleType) => void }) {
  const id = React.useId();
  return (
    <div className="flex min-w-0 items-center gap-2">
      <label htmlFor={id} className="w-32 shrink-0 truncate text-xs text-muted-foreground">{field.label || "Secret"} type</label>
      <Select value={field.handleType ?? "api-token"} onValueChange={(value) => onType(value as HandleType)}>
        <SelectTrigger id={id} className="h-8 min-w-0 flex-1"><SelectValue /></SelectTrigger>
        <SelectContent>
          {handleTypes.map((type) => <SelectItem key={type.value} value={type.value}>{type.label}</SelectItem>)}
        </SelectContent>
      </Select>
    </div>
  );
}

export interface SavedCredential {
  title: string;
  templateId: TemplateId | "onepassword";
  backendLabel: string;
  handles: Array<{ handle: string; name: string; label: string; env?: string }>;
  commands: string[];
  expiresAt?: string;
}

export function SavedSummary({
  saved,
  approval,
  hint,
  onAddAnother,
  onSetRule
}: {
  saved: SavedCredential;
  approval: string;
  hint: string;
  onAddAnother: () => void;
  onSetRule?: () => void;
}) {
  const headingRef = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => headingRef.current?.focus(), []);
  return (
    <div className="grid gap-4" data-add-credential-step="saved">
      <div className="flex items-center gap-3">
        <span aria-hidden="true" className="inline-flex h-10 w-10 items-center justify-center rounded-full border border-primary/60 bg-primary/10 text-primary"><Check className="h-5 w-5" /></span>
        <div className="min-w-0">
          <h3 ref={headingRef} tabIndex={-1} className="truncate text-base font-semibold outline-none">{saved.title} is saved</h3>
          <p className="text-xs text-muted-foreground">Stored in {saved.backendLabel}. Agents get a handle, never the value.</p>
        </div>
      </div>
      <dl className="grid gap-2 text-sm">
        <div className="grid gap-1 border-b pb-2">
          <dt className="text-muted-foreground">{saved.handles.length === 1 ? "Handle" : "Handles"}</dt>
          <dd className="grid gap-1">
            {saved.handles.map((item) => (
              <span key={item.handle} className="flex min-w-0 flex-wrap items-center justify-between gap-x-3">
                {saved.handles.length > 1 ? <span className="text-xs text-muted-foreground">{item.label}{item.env ? ` · ${item.env}` : ""}</span> : null}
                <code data-saved-handle className="min-w-0 break-all font-mono text-xs">{item.handle}</code>
              </span>
            ))}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-3 border-b pb-2"><dt className="text-muted-foreground">Agents may run</dt><dd>{saved.commands.length ? saved.commands.join(", ") : "Any command you approve"}</dd></div>
        <div className="flex flex-wrap justify-between gap-x-3 border-b pb-2"><dt className="text-muted-foreground">Approval</dt><dd>{approval}</dd></div>
        <div className="flex flex-wrap justify-between gap-x-3 border-b pb-2"><dt className="text-muted-foreground">Expires</dt><dd>{saved.expiresAt ? formatDay(saved.expiresAt) : "No expiry set"}</dd></div>
      </dl>
      <div className="grid gap-1">
        <span className="text-sm text-muted-foreground">Tell your agent</span>
        <div className="flex items-start gap-2 rounded-lg border bg-muted/40 p-2">
          <p data-add-credential-hint className="min-w-0 flex-1 font-mono text-xs">{hint}</p>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-7 w-7"
            aria-label="Copy agent instructions"
            onClick={() => {
              void navigator.clipboard?.writeText(hint).then(() => toast.success("Copied"), () => toast.error("Could not copy"));
            }}
          >
            <Copy className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>
      <div className="flex flex-wrap justify-between gap-2">
        <Button type="button" variant="outline" data-add-credential-another onClick={onAddAnother}>Add another</Button>
        {onSetRule ? <Button type="button" data-add-credential-rule onClick={onSetRule}>Set approval rule <ChevronRight className="h-4 w-4" /></Button> : null}
      </div>
    </div>
  );
}

function formatDay(day: string): string {
  const date = new Date(`${day}T00:00:00`);
  if (Number.isNaN(date.getTime())) return day;
  return date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function OnePasswordLink({
  allowedCommands,
  onLinked,
  onBack
}: {
  allowedCommands: string[];
  onLinked: (result: OnePasswordImportResult, item: string) => void;
  onBack: () => void;
}) {
  const [vault, setVault] = React.useState("Dev");
  const [item, setItem] = React.useState("");
  const [commands, setCommands] = React.useState<string[]>(allowedCommands);
  const [preview, setPreview] = React.useState<OnePasswordPreview | null>(null);
  const [busy, setBusy] = React.useState<"find" | "link" | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const vaultId = React.useId();
  const itemId = React.useId();

  async function find() {
    if (!item.trim() || busy) return;
    setBusy("find");
    setError(null);
    setPreview(null);
    try {
      setPreview(await previewOnePasswordItem({ vault: vault.trim() || "Dev", item: item.trim() }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function link() {
    if (!item.trim() || busy) return;
    setBusy("link");
    setError(null);
    try {
      const result = await importOnePasswordItem({ vault: vault.trim() || "Dev", item: item.trim(), allowedCommands: commands });
      onLinked(result, item.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  const fields = preview?.candidates.flatMap((candidate) => [candidate, ...(candidate.companionFields ?? [])]) ?? [];
  return (
    <div className="grid gap-3" data-add-credential-step="onepassword">
      <p className="text-sm text-muted-foreground">s-gw links each field of one 1Password item as a reference (op://). The values stay in 1Password and are read only when an approved request runs.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="grid gap-1">
          <label htmlFor={vaultId} className="text-xs text-muted-foreground">Vault</label>
          <Input id={vaultId} value={vault} onChange={(event) => { setVault(event.target.value); setPreview(null); }} />
        </div>
        <div className="grid gap-1">
          <label htmlFor={itemId} className="text-xs text-muted-foreground">Item title or ID (required)</label>
          <Input
            id={itemId}
            data-focus-target="onepassword-item"
            aria-required="true"
            value={item}
            onChange={(event) => { setItem(event.target.value); setPreview(null); }}
            onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); void find(); } }}
          />
        </div>
      </div>
      <div className="grid gap-1">
        <span className="text-xs text-muted-foreground">Allowed commands for new handles (optional)</span>
        <CommandChips commands={commands} onChange={setCommands} />
      </div>
      {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : null}
      {preview ? (
        <div className="grid gap-1 rounded-lg border p-2" role="status">
          {fields.length ? fields.map((field) => (
            <div key={`${field.name}:${field.fieldLabel}`} className="flex flex-wrap items-center justify-between gap-2 text-sm">
              <span className="min-w-0 truncate">{field.fieldLabel}</span>
              <span className="text-xs text-muted-foreground">{field.suggestedEnv || field.type} · {field.status === "existing" ? "already linked" : "new"}</span>
            </div>
          )) : <p className="text-sm text-muted-foreground">No secret fields found in this item.</p>}
        </div>
      ) : null}
      <div className="flex flex-wrap justify-between gap-2">
        <Button type="button" variant="outline" onClick={onBack}>Back</Button>
        <div className="flex gap-2">
          <Button type="button" variant="outline" disabled={!item.trim() || Boolean(busy)} onClick={() => void find()}>
            {busy === "find" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
            Find item
          </Button>
          <Button type="button" data-add-credential-link disabled={!item.trim() || Boolean(busy) || (preview !== null && fields.length === 0)} onClick={() => void link()}>
            {busy === "link" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
            Link item
          </Button>
        </div>
      </div>
    </div>
  );
}
