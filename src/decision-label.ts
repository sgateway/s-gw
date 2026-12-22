import type { DecisionActor } from "./types.js";

const clientLabels: Record<string, string> = {
  "macos-app": "macOS app",
  "menu-bar": "Menu bar",
  "desktop-app": "Desktop app",
  "windows-tray": "Windows tray",
  browser: "browser",
  "http-client": "non-browser client"
};

// Short, human label for audit tables and CSV. Empty for events recorded before
// actors existed, so old rows read exactly as they did.
export function decisionActorLabel(actor?: DecisionActor): string {
  if (!actor) return "";

  let label: string;
  if (actor.channel === "console-api") {
    label = `Console API (${clientLabels[actor.client || ""] || actor.client || "unknown client"})`;
  } else if (actor.channel === "native-app") {
    label = `${clientLabels[actor.client || ""] || "Native app"} via CLI`;
  } else if (actor.channel === "cli") {
    label = "CLI";
  } else if (actor.channel === "policy") {
    label = "Policy";
  } else if (actor.channel === "grant") {
    label = "Grant";
  } else {
    label = "s-gw library";
  }

  if (actor.agent && actor.channel !== "console-api") {
    label += `, agent detected: ${actor.agent}`;
  }
  return label;
}
