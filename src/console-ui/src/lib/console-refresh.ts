import type { ConsoleState } from "./types";

type RefreshResult = { ok: true; state: ConsoleState } | { ok: false; error: string };

export async function readConsoleSnapshot(load: () => Promise<ConsoleState>): Promise<RefreshResult> {
  try {
    return { ok: true, state: await load() };
  } catch (error) {
    return { ok: false, error: refreshErrorMessage(error) };
  }
}

export function refreshErrorMessage(error: unknown): string {
  try {
    const message = error instanceof Error ? error.message : String(error ?? "");
    if (message.trim()) return message;
  } catch {
    // A rejected value can have a throwing string conversion.
  }
  return "Unable to refresh the console.";
}
