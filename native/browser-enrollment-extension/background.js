// s-gw browser enrollment service worker (experimental).
//
// Rules this file keeps on purpose:
// - Nothing runs in the page's main world. Capture code runs only through
//   chrome.scripting in the extension's isolated world, so page scripts can't see
//   the captured value or hook the functions that read it.
// - No listener for page messages, other extensions or external connections.
//   Pages can't ask for a capture; only an approved intent from the local broker can.
// - The capture nonce comes from the broker through the native host and goes back
//   the same way. It is never put in the page or in storage.
// - Values live only in local variables for one round trip and are never logged.

const NATIVE_HOST = "com.s_gw.browser_enrollment";
const CAPTURE_WAIT_MS = 90_000;
const busy = new Set();

chrome.webNavigation.onCompleted.addListener((details) => {
  if (details.frameId !== 0) return;
  void considerDocument(details);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  void considerDocument(details);
});

async function considerDocument(details) {
  const origin = originOf(details.url);
  if (!origin) return;
  const key = `${details.tabId}:${details.documentId || ""}`;
  if (busy.has(key)) return;
  busy.add(key);
  try {
    const lookup = await callHost({
      type: "lookup",
      origin,
      tabId: details.tabId,
      frameId: details.frameId,
      documentId: details.documentId
    });
    if (!lookup || lookup.ok !== true) {
      // Only show an error when something was expected; quiet pages stay quiet.
      if (lookup && lookup.error !== "broker_unavailable") setBadge(details.tabId, "ERR");
      return;
    }
    for (const intent of lookup.intents || []) {
      await captureIntent(details, origin, intent);
    }
  } finally {
    busy.delete(key);
  }
}

async function captureIntent(details, origin, intent) {
  const target = { tabId: details.tabId };
  if (details.documentId) target.documentIds = [details.documentId];
  else target.frameIds = [0];

  let result;
  try {
    const results = await chrome.scripting.executeScript({
      target,
      world: "ISOLATED",
      func: readFieldsInIsolatedWorld,
      args: [intent.fields, CAPTURE_WAIT_MS]
    });
    result = results && results[0] ? results[0].result : undefined;
  } catch {
    result = undefined;
  }

  if (!result || result.origin !== origin) {
    await report(details, origin, intent, "origin_changed");
    setBadge(details.tabId, "ERR");
    return;
  }
  if (!result.values) {
    await report(details, origin, intent, result.error === "field_empty" ? "field_empty" : "field_not_found");
    setBadge(details.tabId, "ERR");
    return;
  }

  let reply = await callHost({
    type: "capture",
    intentId: intent.intentId,
    nonce: intent.nonce,
    origin,
    tabId: details.tabId,
    frameId: details.frameId,
    documentId: details.documentId,
    values: result.values
  });
  result = undefined;

  if (!reply || reply.ok !== true) {
    setBadge(details.tabId, "ERR");
    return;
  }
  setBadge(details.tabId, "OK");
  try {
    await chrome.scripting.executeScript({
      target,
      world: "ISOLATED",
      func: maskFieldsInIsolatedWorld,
      args: [intent.fields, reply.handles || []]
    });
  } catch {
    // Masking is a courtesy; the enrollment already landed.
  }
  reply = undefined;
}

function report(details, origin, intent, error) {
  return callHost({
    type: "report",
    intentId: intent.intentId,
    nonce: intent.nonce,
    origin,
    tabId: details.tabId,
    frameId: details.frameId,
    documentId: details.documentId,
    error
  });
}

function callHost(message) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST, message, (reply) => {
        if (chrome.runtime.lastError || !reply || typeof reply.ok !== "boolean") {
          resolve({ ok: false, error: "host_unavailable" });
          return;
        }
        resolve(reply);
      });
    } catch {
      resolve({ ok: false, error: "host_unavailable" });
    }
  });
}

function setBadge(tabId, text) {
  try {
    chrome.action?.setBadgeText({ tabId, text });
  } catch {
    // No action button in this build; the broker audit is the record.
  }
}

function originOf(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return undefined;
    return parsed.origin;
  } catch {
    return undefined;
  }
}

// Runs in the page's isolated world. Must stay self-contained: Chrome serializes it.
async function readFieldsInIsolatedWorld(fields, waitMs) {
  const readOne = (selector) => {
    const element = document.querySelector(selector);
    if (!element) return undefined;
    const tag = element.tagName;
    const raw = tag === "INPUT" || tag === "TEXTAREA" ? element.value : element.textContent;
    return typeof raw === "string" ? raw.trim() : "";
  };
  const deadline = Date.now() + waitMs;
  for (;;) {
    const values = {};
    let problem = "";
    for (const field of fields) {
      let value;
      try {
        value = readOne(field.selector);
      } catch {
        return { origin: location.origin, error: "field_not_found" };
      }
      if (value === undefined) {
        problem = "field_not_found";
        break;
      }
      if (!value) {
        problem = "field_empty";
        break;
      }
      values[field.name] = value;
    }
    if (!problem) return { origin: location.origin, values };
    if (Date.now() >= deadline) return { origin: location.origin, error: problem };
    await new Promise((resolve) => setTimeout(resolve, 400));
  }
}

// Runs in the isolated world after a successful enrollment. Self-contained too.
function maskFieldsInIsolatedWorld(fields, handles) {
  for (const field of fields) {
    const element = document.querySelector(field.selector);
    if (!element) continue;
    const match = handles.find((item) => item.field === field.name);
    const note = match ? `Captured by s-gw as ${match.handle}` : "Captured by s-gw";
    if (element.tagName === "INPUT" || element.tagName === "TEXTAREA") element.value = note;
    else element.textContent = note;
  }
}
