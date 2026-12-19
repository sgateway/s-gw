let checkPending = false;
// A failed fetch may leave server-side recovery running.
let checkUnsettled = false;
const checkListeners = new Set<() => void>();

export function credentialCheckState(): "ready" | "pending" | "unsettled" {
  return checkPending ? "pending" : checkUnsettled ? "unsettled" : "ready";
}

export function subscribeCredentialCheck(listener: () => void): () => void {
  checkListeners.add(listener);
  return () => { checkListeners.delete(listener); };
}

function notifyCheckListeners(): void {
  for (const listener of checkListeners) listener();
}

export async function checkCredentialLabel(name: string, isCurrent: () => boolean): Promise<"seen" | "not-seen" | "unresolved" | "busy" | "blocked"> {
  const token = window.SGW_CONSOLE_TOKEN || "";
  const origin = window.location.origin;
  if (!token || !isCurrent()) return "unresolved";
  if (checkPending) return "busy";
  if (checkUnsettled) return "blocked";
  checkPending = true;
  notifyCheckListeners();
  let receivedResponse = false;

  try {
    const response = await fetch("/api/state", {
      headers: { "X-SGW-Console-Token": token },
      cache: "no-store",
      redirect: "error"
    });
    receivedResponse = true;
    if (!isCurrent()) return "unresolved";
    if (response.status !== 200 || response.redirected || response.url !== `${origin}/api/state` ||
        !response.headers.get("content-type")?.toLowerCase().includes("application/json")) {
      return "unresolved";
    }

    const data: unknown = await response.json();
    if (!isCurrent() || window.SGW_CONSOLE_TOKEN !== token || window.location.origin !== origin ||
        !data || typeof data !== "object") return "unresolved";
    const state = data as { status?: { daemonRunning?: unknown }; handles?: unknown };
    if (state.status?.daemonRunning !== true || !Array.isArray(state.handles)) return "unresolved";
    let found = false;
    for (const handle of state.handles) {
      if (!handle || typeof handle !== "object" || typeof handle.handle !== "string" ||
          typeof handle.name !== "string") return "unresolved";
      if (handle.name === name) found = true;
    }
    return found ? "seen" : "not-seen";
  } catch {
    return receivedResponse ? "unresolved" : "blocked";
  } finally {
    checkPending = false;
    if (!receivedResponse) checkUnsettled = true;
    notifyCheckListeners();
  }
}
