import type { SecretDetailField, SecretDetailKind, SecretDetails } from "./types.js";
import { PublicError } from "./public-error.js";

const DETAIL_KINDS: SecretDetailKind[] = ["text", "username", "url", "email", "date"];
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

function text(value: unknown, label: string, max: number): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw new PublicError(`details.${label} must be a string.`);
  if (value.length > max) throw new PublicError(`details.${label} is longer than ${max} characters.`);
  if (value.includes("\0")) throw new PublicError(`details.${label} contains a NUL character.`);
  return value;
}

function detailField(raw: unknown, index: number): SecretDetailField {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new PublicError(`details.fields[${index}] must be an object.`);
  }
  const item = raw as Record<string, unknown>;
  const kind = item.kind;
  if (typeof kind !== "string" || !DETAIL_KINDS.includes(kind as SecretDetailKind)) {
    throw new PublicError(`details.fields[${index}].kind must be one of ${DETAIL_KINDS.join(", ")}.`);
  }
  const label = text(item.label, `fields[${index}].label`, 80)?.trim();
  if (!label) throw new PublicError(`details.fields[${index}].label is required.`);
  const field: SecretDetailField = {
    label,
    kind: kind as SecretDetailKind,
    value: text(item.value, `fields[${index}].value`, 2048) ?? ""
  };
  const env = text(item.env, `fields[${index}].env`, 128)?.trim();
  if (env) {
    if (!ENV_NAME.test(env)) throw new PublicError(`Invalid environment variable name: ${env}`);
    field.env = env;
  }
  return field;
}

// Returns undefined when nothing was sent so existing records and responses keep
// their old shape.
export function normalizeSecretDetails(raw: unknown): SecretDetails | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) throw new PublicError("details must be an object.");
  const input = raw as Record<string, unknown>;
  const details: SecretDetails = {};

  const item = text(input.item, "item", 200)?.trim();
  if (item) details.item = item;
  const field = text(input.field, "field", 80)?.trim();
  if (field) details.field = field;
  const linkedTo = text(input.linkedTo, "linkedTo", 200)?.trim();
  if (linkedTo) details.linkedTo = linkedTo;

  if (input.fields !== undefined) {
    if (!Array.isArray(input.fields)) throw new PublicError("details.fields must be an array.");
    if (input.fields.length > 32) throw new PublicError("details.fields has more than 32 entries.");
    const fields = input.fields.map(detailField);
    if (fields.length) details.fields = fields;
  }

  const expiresAt = text(input.expiresAt, "expiresAt", 10);
  if (expiresAt) {
    if (!ISO_DAY.test(expiresAt) || Number.isNaN(Date.parse(`${expiresAt}T00:00:00Z`))) {
      throw new PublicError("details.expiresAt must be a date like 2027-03-31.");
    }
    details.expiresAt = expiresAt;
  }

  const notes = text(input.notes, "notes", 4000);
  if (notes?.trim()) details.notes = notes;

  if (input.tags !== undefined) {
    if (!Array.isArray(input.tags)) throw new PublicError("details.tags must be an array.");
    if (input.tags.length > 16) throw new PublicError("details.tags has more than 16 entries.");
    const tags: string[] = [];
    input.tags.forEach((tag, index) => {
      const value = text(tag, `tags[${index}]`, 40)?.trim();
      if (value && !tags.includes(value)) tags.push(value);
    });
    if (tags.length) details.tags = tags;
  }

  return Object.keys(details).length ? details : undefined;
}
