import { listOnePasswordSecretReferences, type OnePasswordSecretReference } from "./onepassword.js";
import type { SecretStore } from "./store.js";
import type { HandleSummary, SecretPolicy } from "./types.js";

// Shared by `s-gw onepassword import` and the local console's "Link a 1Password item",
// so both paths keep only op:// references and never read a value.

export interface OnePasswordImportOptions {
  vault: string;
  items: string[];
  includeCompanions: boolean;
  injectEnv?: string;
  allowCommands: string[];
  maxOutputBytes: number;
  maxOutputBytesSet?: boolean;
}

export function onePasswordHandleName(itemTitle: string, fieldLabel: string): string {
  return `${itemTitle} ${fieldLabel}`.trim();
}

export async function previewOnePasswordImport(store: SecretStore, vault: string, items: string[]) {
  const candidates = await listOnePasswordSecretReferences(vault, items);
  const known = await knownOnePasswordHandles(store, candidates);
  return {
    vault,
    ...(items.length ? { items } : {}),
    newCount: known.newCount,
    existingCount: known.existingCount,
    candidates: candidates.map((candidate) => ({
      ...known.statusFor(candidate.reference),
      name: onePasswordHandleName(candidate.itemTitle, candidate.fieldLabel),
      type: candidate.secretType,
      itemTitle: candidate.itemTitle,
      itemId: candidate.itemId,
      itemCategory: candidate.itemCategory,
      fieldLabel: candidate.fieldLabel,
      fieldId: candidate.fieldId,
      fieldType: candidate.fieldType,
      fieldPurpose: candidate.fieldPurpose,
      suggestedEnv: candidate.suggestedEnv,
      companionFields: (candidate.companionFields || []).map((field) => ({
        ...known.statusFor(field.reference),
        name: onePasswordHandleName(field.itemTitle, field.fieldLabel),
        type: field.secretType,
        itemTitle: field.itemTitle,
        itemId: field.itemId,
        itemCategory: field.itemCategory,
        fieldLabel: field.fieldLabel,
        fieldId: field.fieldId,
        fieldType: field.fieldType,
        fieldPurpose: field.fieldPurpose,
        suggestedEnv: field.suggestedEnv
      }))
    }))
  };
}

export async function importOnePasswordItems(store: SecretStore, options: OnePasswordImportOptions) {
  const { vault, items, includeCompanions } = options;
  const candidates = await listOnePasswordSecretReferences(vault, items);
  const imported = [];
  const toImport = [];
  const seenRefs = new Set<string>();
  for (const candidate of candidates) {
    toImport.push(candidate);
    seenRefs.add(candidate.reference);
    if (!includeCompanions) {
      continue;
    }
    for (const companion of candidate.companionFields || []) {
      if (seenRefs.has(companion.reference)) {
        continue;
      }
      seenRefs.add(companion.reference);
      toImport.push(companion);
    }
  }

  // Existing handles only take policy fields the caller passed explicitly;
  // new ones keep the old defaults.
  const explicitPolicy: Partial<SecretPolicy> = {};
  if (options.injectEnv) explicitPolicy.injectEnv = options.injectEnv;
  if (options.allowCommands.length) explicitPolicy.allowedCommands = options.allowCommands;
  if (options.maxOutputBytesSet) explicitPolicy.maxOutputBytes = options.maxOutputBytes;

  let newCount = 0;
  let existingCount = 0;
  for (const candidate of toImport) {
    const { record, created } = await store.importOnePasswordReference({
      name: onePasswordHandleName(candidate.itemTitle, candidate.fieldLabel),
      type: candidate.secretType,
      reference: candidate.reference,
      source: `onepassword:${vault}`,
      policy: {
        injectEnv: options.injectEnv || candidate.suggestedEnv,
        allowedCommands: options.allowCommands,
        maxOutputBytes: options.maxOutputBytes
      },
      existingPolicy: explicitPolicy
    });
    if (created) newCount += 1;
    else existingCount += 1;

    imported.push({
      status: created ? "new" : "existing",
      handle: record.handle,
      name: record.name,
      type: record.type,
      backend: record.backend,
      provider: record.provider,
      itemTitle: candidate.itemTitle,
      fieldLabel: candidate.fieldLabel,
      suggestedEnv: candidate.suggestedEnv,
      policy: record.policy
    });
  }

  return {
    vault,
    ...(items.length ? { items } : {}),
    includeCompanions,
    importedCount: imported.length,
    newCount,
    existingCount,
    imported
  };
}

async function knownOnePasswordHandles(store: SecretStore, candidates: OnePasswordSecretReference[]) {
  const refs = new Set<string>();
  for (const candidate of candidates) {
    refs.add(candidate.reference);
    for (const field of candidate.companionFields || []) refs.add(field.reference);
  }

  let found = new Map<string, HandleSummary>();
  let lookupError: string | undefined;
  try {
    found = await store.findOnePasswordHandles([...refs]);
  } catch (error) {
    // A dry run worked without the store before; keep it working if the store is locked.
    lookupError = error instanceof Error ? error.message : String(error);
  }

  const existingCount = lookupError ? undefined : [...refs].filter((ref) => found.has(ref)).length;
  return {
    newCount: existingCount === undefined ? undefined : refs.size - existingCount,
    existingCount,
    statusFor(reference: string) {
      if (lookupError) return { status: "unknown", statusError: lookupError };
      const hit = found.get(reference);
      return hit ? { status: "existing", existingHandle: hit.handle } : { status: "new" };
    }
  };
}
