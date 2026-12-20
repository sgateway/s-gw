# Protected browser enrollment (experimental)

Status: experimental, off by default, macOS with Chrome or Ego Lite only. Nothing changes for existing enrollment or execution workflows unless an operator turns this on.

When an agent drives a browser to a page that shows a newly created credential (for example an OAuth client ID and client secret), s-gw can move the value from the page straight into its local store. The agent gets back typed handles and non-secret status, never the value.

## How it works

```
agent ──(CLI or MCP)──► s-gw store: enrollment intent (origin, fields, use, expiry)
                                     │ policy allow / ask / deny, operator approval
                                     ▼
browser page ◄─ isolated-world read ─ s-gw extension (MV3 service worker)
                                     │ chrome.runtime.sendNativeMessage
                                     ▼
                       native host (allowed_origins pinned to the extension ID)
                                     │ Unix socket in a 0700 folder, mutual HMAC handshake
                                     ▼
                       s-gw broker (s-gw browser-enrollment serve) ──► store: new handles
```

1. **Intent.** The agent calls `s-gw browser-enrollment request` or the MCP tool `sgw_browser_enrollment_request` with the exact origin, one to four fields (name, credential type, CSS selector, optional inject env), the intended use and a TTL (default 10 minutes, 1 to 60). It gets an intent ID back. An intent is one-time and expires.
2. **Authority.** Browser enrollment rules are checked first: `deny` wins over `allow`, `allow` over `ask`, and no match means ask. A rule names exact origins and can narrow by agent and credential type; every field must match. Without an allow rule, the intent stays `pending` until an operator runs `s-gw browser-enrollment approve INTENT_ID` (or `deny`). Rules are sealed with the rest of the control plane, like approval policy rules.
3. **Arming.** When the top-level frame of a tab finishes loading, the extension asks the broker (through the native host) whether an approved intent exists for that exact origin. The broker answers with the field selectors and a fresh one-time nonce bound to the intent, origin, tab, frame and document. The nonce lives only in broker memory (as a hash) and in the extension's service worker; the agent never sees it.
4. **Capture.** The extension runs a self-contained function through `chrome.scripting.executeScript` in its isolated world, targeted at that exact document ID. It waits up to 90 seconds for every selector to show a non-empty value, then returns the values to the service worker only.
5. **Transfer.** The service worker sends the values, intent ID, nonce and the browser-reported origin, tab, frame and document to the native host. The host checks that Chrome launched it for the pinned extension, authenticates to the broker, and relays. The broker consumes the nonce (even on failure), checks the binding, and enrolls every field in one ledger write.
6. **Result.** The agent polls `s-gw browser-enrollment status INTENT_ID` or `sgw_browser_enrollment_status` and gets `state: "enrolled"` with one handle per field, keyed by field name, so pairs stay paired. The extension replaces the values on the page with "Captured by s-gw as HANDLE".

Enrollment does not authorize use. New handles have no allowed commands; each one still needs `s-gw secret allow-command` and the normal request and approval flow before anything can use it.

## Failure is explicit

Every failure returns `ok: false` with a stable code and never a handle:

| Code | Meaning |
| --- | --- |
| `feature_disabled` | Feature is off. |
| `broker_unavailable` | Host key missing, broker not running, socket closed, or the broker did not answer. |
| `unauthenticated` | Host called by something other than the pinned extension, or either side failed the HMAC handshake. |
| `invalid_nonce` | Nonce unknown, expired or already used (replay). |
| `origin_mismatch`, `binding_mismatch` | Capture origin, tab, frame, document or intent differs from what was armed. |
| `unsupported_frame` | Only top-level frames are supported. |
| `intent_not_found`, `intent_not_approved`, `intent_expired`, `intent_already_used` | Intent state does not allow capture. |
| `missing_field`, `unexpected_field`, `invalid_value` | Captured fields do not match the intent. |
| `duplicate_value` | Two fields hold the same value; refused so a pair cannot be mixed up. The intent is used up. |
| `duplicate_credential` | A value is already enrolled. Unlike `secret add`, the existing handle is not reused or renamed. The intent is used up. |
| `store_write_failed` | The ledger write failed. Nothing was enrolled; the intent stays approved for a retry. |

Mismatches, missing fields and store write failures leave the intent `approved` so a controlled retry (reload the page) can succeed. Rejections are recorded with their code in the intent's `lastError` and in the audit log. If the native host is missing, nothing reaches the broker, so the intent simply stays without handles until it expires; `s-gw browser-enrollment doctor` reports the missing host.

## Audit

Audit events are secret-free and use the intent ID as `requestId`: `browser_enrollment.requested`, `.auto_approved_by_policy`, `.denied_by_policy`, `.approved`, `.denied`, `.cancelled`, `.expired`, `.enrolled` (one per handle, with origin, field, type and handle), `.rejected` (with the code), `.rule_added` and `.rule_deleted`.

## Install for testing

From a checkout of this repository on macOS:

```bash
npm run build
node dist/cli.js browser-enrollment enable
node dist/cli.js browser-enrollment install-host
```

`install-host` does four things:

- Copies the extension to `~/.s-gw/browser-enrollment/extension/` and gives it a freshly generated manifest `key` (the private half is discarded), so the unpacked extension ID is unique to this machine and stable across reinstalls.
- Writes the native host wrapper to `~/.s-gw/browser-enrollment/host/s-gw-browser-host`, which pins `SGW_HOME` and runs `dist/browser-enrollment-host.js` with the current Node.
- Writes `com.s_gw.browser_enrollment.json` to `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` with `allowed_origins` set to that extension ID only. Ego Lite reads the same folder.
- Creates the 32-byte host key `~/.s-gw/browser-enrollment/host.key` (mode 0600) used by the broker handshake.

Then:

1. In Chrome or Ego Lite open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick `~/.s-gw/browser-enrollment/extension`. Check the ID matches `extensionIds` from `install-host`.
2. Start the broker in a terminal you keep open: `node dist/cli.js browser-enrollment serve`. It needs the store unlocked, like the console.
3. Check readiness: `node dist/cli.js browser-enrollment doctor`.

Try it with the synthetic page:

```bash
cd native/browser-enrollment-extension/test-page && python3 -m http.server 47123 --bind 127.0.0.1
node dist/cli.js browser-enrollment request --origin http://127.0.0.1:47123 \
  --field client_id:credential:#client-id --field client_secret:api-token:#client-secret \
  --use "synthetic OAuth test" --ttl 10m
node dist/cli.js browser-enrollment approve INTENT_ID
# open http://127.0.0.1:47123/oauth-client.html and click "Create OAuth client"
node dist/cli.js browser-enrollment status INTENT_ID
```

To let a specific agent enroll for one origin without a prompt each time:

```bash
node dist/cli.js browser-enrollment policy add --decision allow --origin https://console.example.com \
  --agent Claude --type credential --type api-token --duration 8h
```

Remove everything with `browser-enrollment uninstall-host` (it deletes only a manifest that points at its own wrapper), remove the extension in `chrome://extensions`, and run `browser-enrollment disable`.

## Tested

- Unit and integration tests (`tests/browser-enrollment.test.ts`, `tests/browser-enrollment-extension.test.ts`) run the real native host process and broker against a temporary store: end-to-end enrollment of a synthetic client ID and secret, policy allow, ask and deny, denial, cancellation, expiry, replayed nonces, mismatched origin, tab, frame and document, missing host, missing broker, an impostor broker, a local client without the key, duplicate capture, duplicate values, and a failed store write followed by a successful retry. They check that neither value appears in host output or stderr, process arguments, MCP or CLI replies, the audit log, or any file under the temporary s-gw home and recovery home.
- An opt-in real-browser test (`tests/browser-enrollment-chrome-e2e.test.ts`, run with `SGW_BROWSER_ENROLLMENT_CHROME_E2E=1`) loads the extension into headless Chrome through the DevTools `Extensions.loadUnpacked` command, opens the synthetic page with hostile scripts that hook `querySelector`, post spoofed capture messages and try `chrome.runtime.sendMessage`, and checks that the values land in the store while none of that reaches the extension. On December 19, 2026 it passed on Chrome 159.0.8154.108 and on Ego Lite 0.6.5.39 (Ego needs `SGW_E2E_EXTRA_HOST_DIR` pointing at Chrome's NativeMessagingHosts folder).

## What is protected, and what is not

Protected in this slice:

- The values never pass through the agent's tools: they are not in CLI or MCP output, process arguments, the audit log, error text, or plaintext files under the s-gw home.
- Page scripts cannot see or hook the extension's reads (isolated world), cannot reach the extension (no content script listeners, no `externally_connectable`, no web-accessible resources), and cannot trigger a capture: only an approved intent armed by the broker can.
- Other extensions cannot start the native host for this extension, because Chrome enforces `allowed_origins`.
- A local process that cannot read the host key cannot talk to the broker, and the host will not send values to anything that cannot prove it holds the key.
- Replays, other origins, other tabs, other documents and subframes fail closed.

Not protected yet. Read this before using it with anything real:

- **An agent with full browser automation can still read what the page renders.** If the agent can run DevTools or CDP commands, take screenshots, read the accessibility tree, or read the DOM of that tab, it can read the credential the provider page itself displays, before or during capture. This slice does not run capture in a separate, agent-inaccessible browser session. The page masking after capture only shortens the window. Keep the agent's browser automation away from the tab while the credential is shown, or treat this as transport plumbing rather than a confidentiality boundary.
- **CDP can inspect the extension too.** An agent with DevTools access to the browser can attach to the extension's service worker and read the nonce or the values in flight.
- **Same-user processes.** The host key, the socket and the staged extension are protected by file permissions for your macOS user only. Any process running as you (including an unsandboxed agent) can read the host key and talk to the broker, could load a look-alike unpacked extension with the same manifest key, or could plant values (an integrity risk, not a disclosure of the real value). `s-gw guard` sandboxes that deny reads of the s-gw home reduce this; nothing here verifies code signatures or peer processes.
- **Native messaging is not peer authentication.** `allowed_origins` stops other extensions from launching the host through the browser, but anyone can run the host binary directly. The host checks the extension origin Chrome passes as an argument, which a direct caller can fake; the broker handshake key is the real gate.
- **Selectors come from the agent.** A wrong selector enrolls the wrong text under the right intent. Origin and frame binding limit where it can come from, not what it is.
- **Memory.** JavaScript strings cannot be wiped. Values sit in the renderer, the extension, the host and the broker until garbage collection.
- **The provider, the browser and the OS** see the value by definition. A compromised browser, a malicious extension with the same ID, or a compromised user session are out of scope.
- **Broad host access.** The extension holds host permissions for every https site plus loopback, and on each top-level page load it asks the broker whether an intent exists for that origin. The broker keeps nothing about origins without an intent, but the extension does see every origin you visit.
- **Approvals do not show in the native app or console yet.** Approve with the CLI or a browser enrollment rule.
- **Values are stored with the local encrypted backend**, not the macOS Keychain backend.

Unsupported, and failing closed or not attempted:

- Cross-origin and same-origin subframes (`unsupported_frame`).
- Copy buttons, the clipboard and `navigator.clipboard` paths: the extension never touches the clipboard.
- Values that never appear as element text or input values (canvas, closed shadow roots, images).
- Firefox, Safari, Edge, Brave, Windows and Linux. The broker uses a Unix socket and the installer is macOS only.
- Chrome Web Store distribution; load the extension unpacked for testing.
