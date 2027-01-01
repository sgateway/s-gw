import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CredentialsView } from "../src/console-ui/src/App.js";
import { CredentialUsageView } from "../src/console-ui/src/components/CredentialUsageView.js";
import type { ConsoleState } from "../src/console-ui/src/lib/types.js";

const handle = "s-gw:api-token:synthetic";
const credential = {
  handle, name: "Synthetic credential", type: "api-token", fingerprint: "fixture",
  createdAt: "2027-01-01T00:00:00Z", updatedAt: "2027-01-01T00:00:00Z",
  policy: { injectEnv: "SECOND_TOKEN", allowedCommands: [], maxOutputBytes: 100 },
  duplicateSettings: ["FIRST_TOKEN", "SECOND_TOKEN"]
};
const state = {
  handles: [credential], audit: [], credentialUsage: {
    generatedAt: new Date().toISOString(), historyStartsAt: "2026-01-01T00:00:00Z", recordedUses: 1,
    credentials: [{ handle, useCount: 1, lastUsedAt: new Date().toISOString(), firstUsedAt: new Date().toISOString(), requestCount: 1, lastRequestedAt: null, agents: [], commands: [], recordedSince: "2026-01-01T00:00:00Z", historyCoversLifetime: true }]
  }
} as unknown as ConsoleState;
const props = { state, search: "", setSearch: () => {}, setCredential: () => {} };

describe("duplicate settings pages", () => {
  it("marks only credentials with distinct duplicate settings in the list", () => {
    const marked = renderToStaticMarkup(createElement(CredentialsView, props));
    expect(marked).toContain("Duplicate settings");
    const unmarked = { ...state, handles: [{ ...credential, duplicateSettings: undefined }] };
    expect(renderToStaticMarkup(createElement(CredentialsView, { ...props, state: unmarked }))).not.toContain("Duplicate settings");
  });

  it("includes an active duplicate in review candidates with both settings and current binding", () => {
    const html = renderToStaticMarkup(createElement(CredentialUsageView, { ...props, stale: false }));
    expect(html).toContain("Duplicate settings: FIRST_TOKEN, SECOND_TOKEN. Current injection setting: SECOND_TOKEN.");
    const unmarked = { ...state, handles: [{ ...credential, duplicateSettings: undefined }] };
    expect(renderToStaticMarkup(createElement(CredentialUsageView, { ...props, state: unmarked, stale: false }))).not.toContain("Synthetic credential");
  });
});
