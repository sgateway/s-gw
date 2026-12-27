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
  return renderMasked(message, covered, unusedCharMarker(forms));
}

const SPARE_MARKER_CHARS = "*~^#";

function unusedCharMarker(forms: string[]): string {
  for (const char of SPARE_MARKER_CHARS) {
    if (!forms.some((form) => form.includes(char))) return char;
  }
  // A value can't use every code point, so this ends quickly.
  for (let code = 0x2022; ; code++) {
    const char = String.fromCharCode(code);
    if (!forms.some((form) => form.includes(char))) return char;
  }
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
