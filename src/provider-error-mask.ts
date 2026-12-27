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

  const markers = masks.filter((candidate) => !containsAny(candidate, forms));
  // "#" is shorter than any masked form, so it can always stand in.
  if (markers.length === 0) markers.push("#");
  const covered = coveredByForms(message, forms);
  // A marker next to leftover text can still spell the value. Try the other markers
  // first, then hide one more neighbouring character per round. Text away from the
  // value is never touched, and a fully covered message is just a marker.
  for (;;) {
    for (const marker of markers) {
      const masked = renderMasked(message, covered, marker);
      if (!containsAny(masked, forms)) return masked;
    }
    if (!widenCovered(covered)) return markers[0];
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

function widenCovered(covered: boolean[]): boolean {
  const before = covered.slice();
  let grew = false;
  for (let i = 0; i < covered.length; i++) {
    if (before[i]) continue;
    if (before[i - 1] || before[i + 1]) {
      covered[i] = true;
      grew = true;
    }
  }
  return grew;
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
