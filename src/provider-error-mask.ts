// The Add credential dialog shows the credential helper's own diagnostic, but some
// helpers echo the submitted value back. This hides that value and nothing else.

// Markers are tried in order; one that contains the value is never used.
export const SUBMITTED_VALUE_MASKS = ["[submitted value]", "[hidden]", "<masked>", "#"];
// Shorter values would mask ordinary words in the diagnostic.
const MIN_MASKED_VALUE_LENGTH = 4;

function submittedValueForms(submitted: string): string[] {
  const forms = new Set<string>();
  for (const raw of [submitted, submitted.replaceAll("\r\n", "\n")]) {
    for (const candidate of [raw, raw.trim()]) {
      if (candidate.length < MIN_MASKED_VALUE_LENGTH) continue;
      forms.add(candidate);
      forms.add(JSON.stringify(candidate).slice(1, -1));
    }
  }
  return [...forms];
}

function containsAny(text: string, forms: string[]): boolean {
  for (const form of forms) {
    if (text.includes(form)) return true;
  }
  return false;
}

// Helpers sometimes echo the value back, raw, trimmed or JSON-escaped. Other encodings
// and unrelated secrets in helper output are not caught here.
export function maskSubmittedValue(message: string, submitted: string, masks: readonly string[] = SUBMITTED_VALUE_MASKS): string {
  const forms = submittedValueForms(submitted);
  if (forms.length === 0) return message;

  const covered = coveredByForms(message, forms);
  const markers = masks.filter((candidate) => !containsAny(candidate, forms));
  for (const marker of markers) {
    const masked = renderMasked(message, covered, marker);
    if (!containsAny(masked, forms)) return masked;
  }
  // Every given marker spells the value again next to leftover text. Uncovered text
  // alone never holds a form, so any re-spelled form has to include a marker
  // character. A marker made of a character no form uses can't do that, so this
  // always hides the value without touching any other text.
  const unused = unusedCodeUnit(forms);
  if (unused !== undefined) return renderMasked(message, covered, unused);
  // The value uses every UTF-16 code unit. A re-spelled form that touches a marker
  // longer than every form has to start or end inside it, so repeating a character
  // that no form starts or ends with is still safe.
  return renderMasked(message, covered, edgeSafeMarker(forms));
}

const SPARE_MARKER_CHARS = "*~^#";
const CODE_UNITS = 0x10000;

function codeUnitsIn(forms: string[]): Uint8Array {
  const seen = new Uint8Array(CODE_UNITS);
  for (const form of forms) {
    for (let i = 0; i < form.length; i++) seen[form.charCodeAt(i)] = 1;
  }
  return seen;
}

// Same order as before: the spare characters, then U+2022 upward, then the rest.
// One pass over the code units at most, so it always ends.
function unusedCodeUnit(forms: string[]): string | undefined {
  const seen = codeUnitsIn(forms);
  for (const char of SPARE_MARKER_CHARS) {
    if (!seen[char.charCodeAt(0)]) return char;
  }
  for (let step = 0; step < CODE_UNITS; step++) {
    const code = (0x2022 + step) % CODE_UNITS;
    if (!seen[code]) return String.fromCharCode(code);
  }
  return undefined;
}

function edgeSafeMarker(forms: string[]): string {
  const edges = new Set<number>();
  let longest = 0;
  for (const form of forms) {
    edges.add(form.charCodeAt(0));
    edges.add(form.charCodeAt(form.length - 1));
    if (form.length > longest) longest = form.length;
  }
  // Two edges per form and at most eight forms, so one of these 30 is always free.
  for (const char of SPARE_MARKER_CHARS + "abcdefghijklmnopqrstuvwxyz") {
    if (!edges.has(char.charCodeAt(0))) return char.repeat(longest + 1);
  }
  throw new Error("No safe masking marker found.");
}

// Overlapping and adjacent matches merge into one span, so no tail of a match survives.
function coveredByForms(message: string, forms: string[]): boolean[] {
  const covered = new Array<boolean>(message.length).fill(false);
  for (const form of forms) {
    let at = message.indexOf(form);
    while (at !== -1) {
      for (let i = at; i < at + form.length; i++) covered[i] = true;
      at = message.indexOf(form, at + 1);
    }
  }
  return covered;
}

function renderMasked(message: string, covered: boolean[], marker: string): string {
  let out = "";
  let i = 0;
  while (i < message.length) {
    if (!covered[i]) {
      out += message[i];
      i++;
      continue;
    }
    out += marker;
    while (i < message.length && covered[i]) i++;
  }
  return out;
}
