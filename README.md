<p align="center">
  <img src="assets/icons/s-gw-128.png" alt="s-gw" width="96" height="96">
</p>

<h1 align="center">s-gw</h1>

<p align="center">
  <strong>Local credential control for coding agents.</strong><br>
  Approve bounded actions locally. Keep raw credentials out of model context and tool output.
</p>

<p align="center">
  <a href="https://github.com/sgateway/s-gw/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/sgateway/s-gw/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://www.npmjs.com/package/@s-gw/s-gw"><img alt="npm" src="https://img.shields.io/npm/v/%40s-gw%2Fs-gw"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-2ea44f"></a>
  <img alt="Node.js 20+" src="https://img.shields.io/badge/Node.js-20%2B-43853d">
  <a href="https://s-gw.com"><img alt="Website: s-gw.com" src="https://img.shields.io/badge/website-s--gw.com-22c55e"></a>
  <a href="https://github.com/sgateway/s-gw/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/sgateway/s-gw?style=social"></a>
  <img alt="Project status: preview" src="https://img.shields.io/badge/status-preview-f59e0b">
</p>

<p align="center">
  <a href="https://s-gw.com">Demo</a> ·
  <a href="https://github.com/sgateway/s-gw/releases">Downloads</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

[![s-gw demo](docs/images/s-gw-overview.png)](https://s-gw.com)

Stop handing raw credentials to coding agents. s-gw gives agents typed handles, asks you to approve bounded local actions, resolves the credential inside a constrained process on your machine, and returns sanitized output instead of secret values.

> [!IMPORTANT]
> s-gw is an early preview. Storage formats and interfaces may change, Windows and Linux desktop support is still experimental, and the project has not completed an independent security audit. Do not treat it as a replacement for endpoint security or a hardened enterprise secrets platform yet.
>
> The TypeScript broker, clients, and documentation in this repository are Apache-2.0 licensed. Distributed packages also contain a proprietary compiled Rust execution core whose source is maintained separately.

## The Short Version

- **Agent sees:** `s-gw:credential:prod-readonly`
- **You approve:** agent, command, handle, environment binding, working directory, and target
- **s-gw runs:** the command locally with the credential injected only into that child process
- **Agent receives:** sanitized output, audit evidence, and no raw secret

If s-gw helps your agent workflow, [star the project](https://github.com/sgateway/s-gw/stargazers). It makes the preview easier for other developers to find.

## See It In Action

The local console shows the approval queue, credential inventory, policy state, usage flow, and activity history without exposing secret values.

![s-gw local console overview](docs/images/s-gw-overview.png)

Public demo: [s-gw.com](https://s-gw.com).

## What It Does

| Govern | Approve | Execute | Audit |
| --- | --- | --- | --- |
| Turn secrets into typed local handles that agents can reference safely. | Review the requesting agent, handle, command, environment binding, working directory, and target before access is granted. | Inject the credential only into the approved child process on the same machine. | Record request, approval, execution, policy, and destination evidence without storing returned raw secrets. |

## Why Teams Use It

- **Local custody:** raw values stay in macOS Keychain, Linux Secret Service, Windows Credential Manager, 1Password, or the encrypted local ledger.
- **Action-scoped access:** grants bind to the agent, handle, command, environment variable, working directory, target, approval mode, and optional time window.
- **Useful handles:** agents can request real work with stable handle names instead of seeing keys, passwords, tokens, or SSH material.
- **Output sanitization:** command output is scanned before it returns to the agent, replacing detected credential values with handles.
- **Agent-aware setup:** Codex, Claude Code, Cursor, OpenCode, Gemini CLI, GitHub Copilot, VS Code, and other MCP clients get profile-specific configuration.
- **Local operator UI:** native desktop apps, tray or menu helpers, the CLI, and the web console show approvals, credential inventory, policies, usage flow, activity, and audit history.

## How It Works

```mermaid
flowchart LR
    A["Coding agent"] -->|"Handle + action request"| G["s-gw local gateway"]
    G --> U["Local approval"]
    U --> R["Constrained runner"]
    K[("Keychain / Credential Manager / encrypted store")] --> R
    R -->|"Sanitized output"| G
    G --> A
```

The agent never needs the unlock passphrase or raw credential. Approval is scoped to the requested operation rather than granting general access to the store.

## Core Surfaces

| Surface | Purpose |
| --- | --- |
| `s-gw` CLI | Setup, credential enrollment, approvals, policies, agent snippets, guard mode, and diagnostics. |
| `s-gw-mcp` / `s-gw mcp` | Stdio MCP server for agent-facing handle discovery and request creation. |
| Native macOS app | Approval queue, credential inventory, policy rules, usage flow, activity, and audit review. |
| Windows and Linux desktop apps | Installed preview apps with a native window, tray controls, and a bundled local runtime. |
| Menu-bar helper | Fast visibility into pending approvals and local daemon status. |
| Local web console | Browser backup bound to `127.0.0.1`; it remains available when a desktop app cannot run. |
| Guard mode | Launch agents with credential-looking environment values replaced by s-gw handles. |

## Quick Start

The public npm package is the recommended installation path on macOS, Windows 10/11, and Linux. Install Node.js 20 or newer, then run:

```bash
npm install -g @s-gw/s-gw
s-gw setup
s-gw status
```

On Windows, run the same commands in PowerShell. Windows support is preview software: the npm package uses the TypeScript execution path and includes the PowerShell client, tray helper, and local web console.

On Linux, install `secret-tool` first (`sudo apt install libsecret-tools` on Ubuntu/Debian). An unlocked desktop Secret Service is the normal persistent unlock provider; `s-gw setup` also installs and starts an owner-level `systemd --user` console service for the graphical session. A headless host without Secret Service can use an explicitly supplied `SGW_MASTER_PASSPHRASE` with `s-gw setup --no-service --no-open-app`, but s-gw never copies that value into a unit file or background-service environment.

Windows x64 and Linux x64 also have installable desktop-app builds. The Rust app draws its management interface directly in a native window; it does not embed a browser, WebView, or localhost page. It packages its own pinned Node runtime and s-gw CLI, so the installed app does not require host Node.js or npm. When the native executable is installed, `s-gw app open` uses it. Use `s-gw app open --browser` to start and open the separate loopback browser backup explicitly.

These Windows NSIS and Linux Debian packages are currently unsigned CI previews, not supported public release downloads. Windows does not require WebView2. Linux requires a graphical session and an unlocked Secret Service keyring; the Debian package declares its GTK 3, AppIndicator, `libxdo`, and `libsecret-tools` runtime dependencies. See [deployment and packaging](docs/deployment.md) for build and install details.

For an Apple Silicon Mac desktop bundle, [GitHub Releases](https://github.com/sgateway/s-gw/releases) also provides a self-contained `s-gw.dmg`. Drag `s-gw.app` to **Applications**, then open it and complete setup. The app includes its own Node runtime, CLI, MCP server, native helpers, and menu-bar helper; it does not require Node.js or npm on the host. Setup is intentionally blocked until the app is in `/Applications` or `~/Applications`.

An unsigned DMG requires a Gatekeeper override. Use the npm installation above instead if you do not want to use that override.

The public source builds the TypeScript compatibility path and the native-rendered Windows/Linux Rust desktop app. Building the native macOS surfaces also requires a Swift toolchain. Windows and Linux desktop builds require Rust and their ordinary native graphics and tray development libraries. Maintainer release builds additionally require access to the private Rust core checkout.

The Apple Silicon Mac DMG is a self-contained desktop alternative. Published macOS DMGs are either Developer ID signed and notarized or explicitly documented as unsigned; unsigned builds require a Gatekeeper override but retain the standard release tag and update path. Local `npm run build:installers` output is ad-hoc signed for local verification. The npm package is the primary install and includes the native app, menu helper, Keychain helper, metadata-only Keychain inspector, and Rust core for Apple Silicon Macs. Linux and Windows use the TypeScript execution path when a matching native core is not packaged. Intel Macs must build the native Keychain and desktop surfaces from source for now; packaged arm64-only helpers are rejected before launch.

```bash
git clone https://github.com/sgateway/s-gw.git
cd s-gw
npm ci
npm run build
npm link
s-gw setup
s-gw status
```

`s-gw setup` generates local unlock material, stores it in the operating system credential store, initializes the encrypted ledger, starts the local UI surfaces available on the current platform, and safely connects detected supported agents. The self-contained macOS app and the Windows/Linux desktop previews run their bundled runtimes in place; npm installs copy the thin macOS app into `/Applications`, falling back to `~/Applications` when needed. Setup backs up existing agent config, preserves unrelated settings, installs the packaged s-gw skill where supported, and reports per-agent conflicts. Use `--no-agents` to skip agent registration.

Add a credential from your terminal without placing the value in chat or a process argument:

```bash
printf '%s' "$MY_API_TOKEN" | s-gw secret add-keychain \
  --name demo-token \
  --type api-token \
  --value-stdin \
  --inject-env API_TOKEN \
  --allow-command "$(command -v printenv)"
```

Then inspect the non-secret handle metadata:

```bash
s-gw secret list
```

The [end-to-end trust loop](docs/quickstart.md) walks through a disposable request, local approval, execution, and output sanitization without touching a real credential.

## Try The Trust Loop

Use a disposable local token to see the full flow:

```bash
printf '%s' 'demo-secret-value' | s-gw secret add-keychain \
  --name demo-printenv-token \
  --type api-token \
  --value-stdin \
  --inject-env DEMO_TOKEN \
  --allow-command "$(command -v printenv)"

s-gw request env-command <returned-handle> \
  --command "$(command -v printenv)" \
  --inject-env DEMO_TOKEN

s-gw approve <request-id>
s-gw execute <request-id>
```

The execution output should show a handle token instead of `demo-secret-value`.

## Agent Integration

List the known agent profiles and render the configuration for one client:

```bash
s-gw agent list
s-gw agent mcp-snippet codex
s-gw agent mcp-snippet claude-code
s-gw agent mcp-snippet opencode
```

Review or manage detected connections:

```bash
s-gw agent status
s-gw agent install codex --dry-run
s-gw agent install codex
s-gw agent uninstall codex
```

Manual profiles and config formats without a safe merge path continue to use the generated snippet. npm installation itself never edits agent configuration.

`s-gw setup` can safely manage detected Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot CLI, OpenCode, and default-profile VS Code installations on macOS, Windows, and Linux. On Windows, it launches the packaged MCP server through `node.exe`, not an npm `.cmd` shim.

For CLI agents, guard mode can replace credential-looking launch environment values with s-gw handles before the agent starts:

```bash
s-gw run codex --dry-run -- -v
s-gw run codex -- --ask-for-approval never
```

MCP registration does not intercept every prompt, file read, shell, or environment variable. See [agent integration](docs/integrations.md) and the [agent profile matrix](docs/agents.md) for the supported paths and current limitations.

## s-gw Issues

When an agent runs into a credential problem it cannot solve (a bug, a missing capability, a confusing or blocking behaviour), it files an s-gw issue with the `sgw_report_issue` MCP tool instead of working around s-gw. The skill and MCP instructions tell agents:

> If you hit a problem or a missing capability with credentials or s-gw, file an s-gw issue with sgw_report_issue as a fix or feature request. Describe the issue and the steps to reproduce in plain words. Never include secret values, code, file contents, personal data, hostnames or paths. Do not work around s-gw to get past the problem.

Issues are stored in the local s-gw store. Each one holds a kind (`fix` or `feature`), a title, what happened or what is missing, steps to reproduce, expected and actual results, and optionally what was tried. s-gw adds only its version, the OS family, the agent name and the time.

s-gw enforces privacy rules itself, as a best-effort guard; the person who reviews the exact text before it leaves the machine is the final check. Text is normalized (Unicode NFKC, invisible and bidi characters removed) before any check. Fields over their length cap are refused before anything else runs. s-gw refuses an issue, and says what to remove so the agent can rewrite it, when a field contains any of these (all fields read together get the checks that do not depend on letter case, so a secret split across fields is still caught):

- anything the secret scanner recognizes
- private key material
- encoded or opaque strings: base64-alphabet runs of 16 or more characters that contain a digit, `+`, `/`, `=` or mixed case (a word with only its first letter capitalized counts as one case), single-case letter runs of 32 or more, hex runs of 16 or more, tokens of 20 or more mixed letters and digits, and key-like groups of 4 or more short segments joined by `-` or `_`
- code blocks, any line that looks like code (plain `s-gw ...` commands in steps are fine, and so is a line holding only a detail placeholder such as `<host>`), or stack traces

It replaces these with placeholders:

- email addresses, `user@host` accounts and mentions
- values of credentials stored in s-gw, as `<credential>`: s-gw compares the text with the decrypted stored values inside its own process, the way it redacts command output, so nothing is sent anywhere. Both sides are normalized the same way as report text and compared in decomposed form, so trimmed spaces or accents at the edges cannot leave part of a value readable. Each value is matched in two forms, normalized like a report field and with only its characters normalized (spaces and line breaks at its edges kept), and every form of 3 characters or more is matched at any position, including inside words and values with spaces, at any length. So a value such as ` q ` is matched wherever that exact sequence appears, while `q` alone is not. A placeholder typed by the agent, such as `<path>`, gets no exemption: s-gw records which placeholders it wrote itself when it saves an issue, with a digest of the saved text, and only those are trusted when the issue is submitted, including an issue filed while s-gw was locked. If the saved issue is changed afterwards (edited text, moved offsets or a different placeholder), the digest no longer matches and no placeholder in it is trusted. The digest is not keyed, so someone who can rewrite the s-gw store under the same OS account can forge it; the threat model leaves that account out of scope. Values of 1 or 2 characters in both forms are not matched, and 1Password values only while s-gw holds a cached copy. A value split across fields is refused instead
- absolute paths and the local username: a slash that is not preceded by a letter or digit (and is not part of `://`) starts a path, and Windows drive paths and UNC paths such as `\\server` are masked too
- IP addresses
- hostnames with any TLD, including anything after them
- URLs (only the scheme is kept) and protocol-relative links
- scoped packages other than `@s-gw/`
- handle IDs

File names with common source or config extensions stay readable (a file name that could also be a host, such as `printer.js`, is kept as a file name). `s-gw.com` and `github.com/sgateway/s-gw` stay readable as hosts only, written lowercase and on https: any path, query or fragment after them becomes `/<path>`, except exact `https://github.com/sgateway/s-gw/issues/N` links. Field lengths are capped, and the exact saved text is returned. A repeat of an open issue with the same content from the same agent within a day raises its repeat count; a different report with the same title is kept as its own issue. Each agent can file 20 new issues a day. When the list is full (500), new issues are refused, never by dropping open ones, and the console shows how many were refused. The rules are pinned by `tests/fixtures/issue-guard-corpus.json`, shared with the s-gw.com intake. Its expected results are generated from the real sanitizer (`npx tsx tests/issue-guard-corpus-build.ts --write`), and a test fails when the file is out of date. The corpus pins behaviour on the cases it lists; it does not prove that the guard catches every private detail, or that the s-gw.com intake behaves the same on other input.

### Submitting an issue

Submitting is the user's step. In the console, open **Issues** and choose **Submit** on a row or in the detail panel.

1. s-gw shows the exact title and body that will leave the machine, with a reminder that GitHub issues are public.
2. It runs the privacy guard again on that text, including the stored-credential check. Filing never needs s-gw unlocked: an issue filed while s-gw was locked, or while a stored credential could not be read, is saved and marked "not yet checked". Submitting is different: it refuses until s-gw is unlocked and can read every stored credential, and says which of the two is missing. If Submit refuses an issue because it holds a value that matches a stored credential, for example an issue saved by an earlier build before s-gw recorded which placeholders it wrote, **Re-check** in the detail panel (or `s-gw issues recheck ISSUE_ID`) runs the saved text through the filing guard again as new input. Every placeholder in it then counts as typed text, matches are masked the way filing masks them (a match inside a placeholder leaves that placeholder partly replaced, such as `<hand<credential>`), and the issue gets fresh provenance. Re-check needs s-gw unlocked, refuses what filing refuses, and trusts nothing from the old record.
3. **Open on GitHub** opens a prefilled new-issue page on `github.com/sgateway/s-gw` in your browser and marks the issue **opened**. You review it there and post it under your own account.
4. Confirm it with **Yes, I submitted it**, or paste the created issue URL, which s-gw checks only for format and shows as unverified. The issue moves to **submitted**.

s-gw holds no GitHub token, makes no network call, and the destination is fixed in code. Each user field goes into its own fenced block under a heading written by s-gw, so GitHub shows it literally: no headings, emphasis, lists, links, images, HTML, mentions or issue references. The exported Markdown uses the same layout, and the issue title is sent as plain text. A body too long for a GitHub link is trimmed with a note, and **Copy body** gives you the full text. The body ends with "Filed from s-gw VERSION on OS"; the agent name and machine details are not included.

The MCP tool only files issues; it has no submit, link or status action. The CLI commands that open, link or mark an issue submitted ask for the issue id at an interactive terminal and refuse non-interactive runs. That protects against accidental use from scripts and pipes; it is not a boundary against an agent, which can drive a pseudo-terminal or the console API as the same user:

```bash
s-gw issues list --status open
s-gw issues show ISSUE_ID
s-gw issues export ISSUE_ID          # Markdown to review by hand
s-gw issues recheck ISSUE_ID         # run the saved text through the filing guard again
s-gw issues status ISSUE_ID done     # open, opened, submitted, done or dismissed
s-gw issues submit ISSUE_ID          # typed confirmation: opens the prefilled GitHub draft
s-gw issues link ISSUE_ID https://github.com/sgateway/s-gw/issues/123   # typed confirmation
```

## Example Request Flow

1. An agent sees `s-gw:credential:prod-readonly` and asks to run `aws sts get-caller-identity`.
2. s-gw creates a pending request with the agent name, command, handle, environment binding, working directory, target, and policy result.
3. You approve once, for a time window, for the login session, or deny it.
4. s-gw starts the approved local process with the credential injected into the requested environment variable.
5. s-gw scans the process output before it returns to the agent.

The model can complete the task without receiving the raw access key.

## Platform Status

| Platform | Status | Credential store | User interface |
| --- | --- | --- | --- |
| macOS 14+ on Apple Silicon | Primary development platform | Keychain | Native app, menu helper, local web console |
| macOS 14+ on Intel | Build-from-source candidate; not QA-tested | Source-built Keychain helper | Source-built native surfaces or local web console |
| Windows 10/11 x64 | Unsigned desktop preview | Credential Manager | Native desktop app and tray; PowerShell client and browser backup |
| Linux x64 desktop | Unsigned desktop preview | Secret Service; explicit environment fallback | Native desktop app and tray; systemd user service and browser backup |
| Linux arm64 | npm preview | Secret Service; explicit environment fallback | systemd user service and browser backup |

Published Apple Silicon macOS DMGs are self-contained. Releases are Developer ID signed and notarized when credentials are available; otherwise the release notes and DMG README state that a Gatekeeper override is required. Windows NSIS and Linux Debian desktop packages are currently unsigned CI artifacts and are not uploaded as supported release downloads. Build either one on its target operating system with `npm run build:desktop-app`; build the existing release artifacts with `npm run build:installers`.

## Security Model

s-gw is designed to reduce accidental credential exposure to coding agents. It does not protect against a compromised operating system account, a malicious approved executable, screen capture, kernel-level access, or every transformed derivative of a secret.

Read the [threat model](docs/threat-model.md) before relying on s-gw for sensitive workflows. Report suspected vulnerabilities through [GitHub private vulnerability reporting](SECURITY.md), not a public issue.

## Project Status

- The public broker and client source distribution is preview quality; the compiled Rust execution core is proprietary.
- macOS is the primary development and test platform.
- Windows Credential Manager support and the Windows x64 desktop app are present but still need broader native QA and code signing.
- Linux uses Secret Service for persistent unlock material and a hardened systemd user service. The Linux x64 desktop app is an unsigned preview; environment unlock is a non-persistent headless fallback only.
- Windows and Linux desktop installers are CI previews until they are signed and validated on supported target systems. macOS releases without Developer ID signing are marked unsigned in their release notes and require a Gatekeeper override.
- The repository is prepared for open-source collaboration, but security-sensitive changes should come with focused tests and threat-model updates when behavior changes.

## Documentation

- [Documentation index](docs/README.md)
- [Quick start and trust-loop demo](docs/quickstart.md)
- [Anthropic sandbox and owned connections](docs/anthropic-sandbox.md)
- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Agent integrations](docs/integrations.md)
- [Credential stores and 1Password](docs/keychain.md)
- [Deployment and packaging](docs/deployment.md)
- [Third-party assets and licenses](docs/ui/THIRD_PARTY_NOTICES.md)

## Contributing

Issues and focused pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), browse [`good first issue`](https://github.com/sgateway/s-gw/issues?q=is%3Aissue%20state%3Aopen%20label%3A%22good%20first%20issue%22), and use [SECURITY.md](SECURITY.md) for anything that may expose credentials or bypass approval.

Planning a launch, write-up, or community post? The maintainer notes in [docs/community-launch.md](docs/community-launch.md) keep the public wording consistent and honest.

## License

Source in this repository is Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The separately maintained Rust core and its compiled binaries are proprietary and are not licensed under Apache-2.0. Third-party names and artwork remain the property of their respective owners and are documented in [TRADEMARKS.md](TRADEMARKS.md) and the [third-party notices](docs/ui/THIRD_PARTY_NOTICES.md).
