import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CredentialUsageView } from "../src/console-ui/src/components/CredentialUsageView.js";
import type { ConsoleState } from "../src/console-ui/src/lib/types.js";

const handle = "s-gw:api-token:synthetic";
const state = {
  handles: [{ handle, name: "Synthetic credential", type: "api-token", createdAt: "2025-01-01T00:00:00Z", updatedAt: "2025-01-01T00:00:00Z", policy: { allowedCommands: [], maxOutputBytes: 100 }, details: { expiresAt: "2025-01-01" } }],
  audit: [],
  credentialUsage: {
    generatedAt: "2026-01-01T00:00:00Z", historyStartsAt: "2025-01-01T00:00:00Z", recordedUses: 1,
    credentials: [{ handle, useCount: 1, lastUsedAt: "2025-01-01T00:00:00Z", firstUsedAt: "2025-01-01T00:00:00Z", requestCount: 1, lastRequestedAt: "2025-01-01T00:00:00Z", agents: [], commands: [], recordedSince: "2025-01-01T00:00:00Z", historyCoversLifetime: false }]
  }
} as unknown as ConsoleState;

function render(stale: boolean, data = state): string {
  return renderToStaticMarkup(createElement(CredentialUsageView, { state: data, stale, search: "", setSearch: () => {}, setCredential: () => {} }));
}

describe("Credential Usage connection state", () => {
  it("shows the introduction and keeps the explanation initially closed", () => {
    const html = render(false);
    expect(html).toContain("See which credentials may need attention: no recorded use, an old last use, an expired date or a possible duplicate.");
    expect(html).toContain("Earliest retained record: 2025-01-01. Records can be incomplete, so check what depends on a credential before you delete it.");
    expect(html).toMatch(/<details class="[^"]*">\s*<summary[^>]*>How these numbers work<\/summary>/);
    expect(html).toContain("Recorded use counts cover completed uses that s-gw recorded, not every use there has ever been.");
    expect(html).toContain("&quot;No recorded use&quot; doesn&#x27;t prove that a credential was never used, and an old last use doesn&#x27;t prove it has been idle since.");
    expect(html).toContain("Expiry is a date someone entered. s-gw doesn&#x27;t check it with the provider.");
    expect(html).toContain("Possible duplicates match on name and details. s-gw doesn&#x27;t compare the secret values.");
    expect(html).toContain("Handle reuse comes from kept audit records, which can be incomplete.");
    expect(html).not.toContain("Archive is not available.");
  });

  it("labels cached counts, rows and review advice on disconnect and restores current labels on recovery", () => {
    const connected = render(false);
    const disconnected = render(true);
    const refreshed = {
      ...state,
      handles: state.handles.map((credential) => ({ ...credential, name: "Refreshed credential" })),
      credentialUsage: state.credentialUsage && {
        ...state.credentialUsage,
        credentials: state.credentialUsage.credentials.map((record) => ({ ...record, useCount: 3 }))
      }
    };
    const recovered = render(false, refreshed);

    expect(connected).toContain("Synthetic credential");
    expect(connected).toContain("Expiry date passed");
    expect(connected).not.toContain("data-usage-disconnected");
    expect(disconnected).toContain("data-usage-disconnected");
    expect(disconnected).toContain("last successfully loaded data");
    expect(disconnected).toContain("Reconnect and refresh before acting");
    expect(disconnected.indexOf("data-usage-disconnected")).toBeLessThan(disconnected.indexOf("<details"));
    expect(disconnected).toContain("Last known counts:");
    expect(disconnected).toContain("Last known review");
    expect(disconnected).toContain("Last known: Last recorded use");
    expect(disconnected).toContain("Synthetic credential");
    expect(disconnected).toContain("Expiry date passed");
    expect(recovered).toContain("Refreshed credential");
    expect(recovered).toMatch(/>3<\/td>/);
    expect(recovered).not.toContain("Synthetic credential");
    expect(recovered).not.toContain("data-usage-disconnected");
    expect(recovered).not.toContain("Last known counts:");
    expect(recovered).not.toContain("Last known review");
  });

  it("describes null history as last loaded data while disconnected", () => {
    const noHistory = { ...state, credentialUsage: { ...state.credentialUsage!, historyStartsAt: null } };
    const disconnected = render(true, noHistory);
    const recovered = render(false, noHistory);
    expect(disconnected).toContain("The last loaded data had no request or audit history");
    expect(disconnected).not.toContain("Earliest retained record:");
    expect(disconnected).toContain("Check what depends on a credential before you delete it.");
    expect(disconnected.indexOf("Check what depends on a credential before you delete it.")).toBeLessThan(disconnected.indexOf("<details"));
    expect(disconnected).not.toContain("s-gw has no request or audit history yet");
    expect(recovered).toContain("s-gw has no request or audit history yet");
    expect(recovered).not.toContain("Earliest retained record:");
    expect(recovered).toContain("Check what depends on a credential before you delete it.");
    expect(recovered).not.toContain("The last loaded data had no request or audit history");
  });

  it("keeps an empty cached result visibly qualified and clears the notice after recovery", () => {
    const empty = { ...state, handles: [], credentialUsage: undefined };
    const disconnected = render(true, empty);
    const recovered = render(false, empty);
    expect(disconnected).toContain("Last known counts:");
    expect(disconnected).toContain("Usage unavailable");
    expect(disconnected).toContain("Unable to refresh.");
    expect(disconnected).toContain("The last loaded data did not include usage data.");
    expect(disconnected).not.toContain("Earliest retained record:");
    expect(disconnected).toContain("Check what depends on a credential before you delete it.");
    expect(recovered).not.toContain("data-usage-disconnected");
    expect(recovered).toContain("Usage unavailable");
  });
});
