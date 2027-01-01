# Changelog

Notable changes to s-gw are documented here. The project follows [Semantic Versioning](https://semver.org/) once public releases begin.

## Unreleased

### Approvals

- Requests with an inferred agent name ask for approval again when an agent-specific rule or same-agent grant would otherwise apply. Any-agent approvals remain available.

## 0.2.1 - 2026-12-20

### Credentials

- The console Add credential dialog now works like a password manager. Pick a type (GitHub token, AWS access key, AI API key, SSH key, Database, Login, other API token, Password or Custom) and the template fills in labelled fields, a suggested name, environment variables and allowed commands. You can also paste a key into the dialog: common shapes such as GitHub, GitLab, npm, Slack, Stripe, OpenAI, Anthropic, Google and AWS keys and database connection URLs pick the matching template and pre-fill it.
- Templates can be extended with custom fields of eight kinds (text, secret, username, URL, email, date, multi-line key and one-time code) that can be added, removed and reordered. Each secret field (secret, multi-line key, one-time code) is stored as its own handle, linked to the first one in the same way 1Password companion imports are linked. Non-secret fields, an optional expiry date, notes and tags are kept as details on the handle; handles created without them keep their previous shape.
- After saving, the dialog lists the new handles, their allowed commands, approval behaviour and expiry, a line to give the agent, and offers Add another or Set approval rule (which opens a prefilled policy form).
- "Link the item instead" links a 1Password item, with its companion fields, instead of pasting the value. It uses the same single-item import as `s-gw onepassword import --item`.
- The previous single-value form is still available as "Use the single-value form", with its existing check, retry and discard behaviour.

## 0.2.0 - 2026-12-19

### Security

- The npm package now bundles Anthropic sandbox-runtime 0.0.50 resolved against Zod 4.6.7 instead of the nested Zod 3 copy affected by GHSA-mrhx-c7xc-m3w5. A packed-consumer check verifies the installed tree and its audit before publishing. The package tarball grows from about 5.1 MB to 7.6 MB.
- Updated body-parser to 2.4.0, Hono to 4.13.19, @hono/node-server to 2.1.9, fast-uri to 3.1.9, ip-address to 10.7.6, qs to 6.17.1, Vitest to 4.1.12, and the desktop app's `url` crate to 2.5.9.

### Console

- The console has a Credential Usage page (also in the macOS app) that shows, for each credential, when it was last used, how many recorded uses it has, and which agents and commands used it. It lists never used and idle handles first, with an adjustable idle cutoff (30 days by default). When a credential is older than the retained request and audit history, it reads "No use recorded since <date>" instead of "Never used". Rows open the existing credential details, where edit and delete already live; there is no bulk delete.
- The Overview Agents card shows agents by most recent activity: a request line per agent for 24 hours, 7, 14 or 30 days, request count, change versus the previous period and an Active or Idle state, with agents that had no activity listed below.
- The Usage Flow diagram orders its nodes to reduce crossing links. Catch-all buckets ("Unknown credential", "Other target") stay at the bottom of their column.
- The console Agents page (also in the macOS app) now shows each agent as a card with its logo, name, vendor where known, one sentence on what connecting it to s-gw gives, a single plain status chip (Connected, Update available, Not connected, Manual setup, or Needs attention for a conflict) and one action that matches it (Manage, Update, Connect, Set up or Review). Connected and update-available agents come first, then agents found but not connected, then a quieter "Not found on this Mac" group. The header line ("5 connected, 4 need an update") uses the same count as the sidebar badge. Config paths, MCP format, hooks, skill status and the "what is missing" text moved from the card into the connection sheet, which keeps every existing action and detail and now also lists the files s-gw writes.
- Sidebar badges show the real count with thousands separators instead of capping at 99+, and the Agents count matches the agent cards.
- The sidebar footer keeps the full version readable, shows a short pending count only when requests are waiting, and shows Loading or Unknown instead of a placeholder version.

### Approvals

- The Approvals page lists pending requests first with a live count, and every pending row has its own Review, Approve once and Deny buttons. Each click is sent for that single request and the daemon still rechecks that it is pending.
- The console Approvals page can approve once or deny several pending requests together. Turn on Select, tick rows or use Select all visible, then confirm. Each request is sent through the same per-request approve or deny call as its row button, so the daemon rechecks every one on its own. Bulk never offers timed, session or Always allow grants. After submit the page lists each request as approved, denied, already settled, failed (with the error) or unknown, and nothing uncertain is retried. The row Approve once, Deny and Review controls are unchanged.
- Pending requests carry a plain-language summary before a decision: who is asking, what will run, which credential by name and type, and where it goes. Programs s-gw does not recognize are labeled "custom script; arguments not interpreted" instead of guessed, and values that follow password or token flags are masked.
- Approving a request with "Always allow this request scope", or with a timed, until-logout or unlimited grant, now also approves the other pending requests that the new policy or grant covers, with an audit entry for each. Requests from other agents, other credentials, or actions the policy or grant does not match stay pending.
- Pending requests older than 24 hours (the `s-gw requests cleanup` default) now expire whenever the console, menu bar or app lists requests, so old prompts stop coming back. Audit history is kept, and approved requests are still only cleaned by `s-gw requests cleanup`.

### Credentials

- Add credential labels every field, marks name and value as required, explains that the handle name is not an account username, and tells password users where the HTTPS Basic username goes. The dialog scrolls inside the window so Create handle stays reachable, and create failures show inline while keeping the draft.

### 1Password

- `s-gw onepassword import --item <title or id>` imports one item instead of the whole vault, and dry runs mark each candidate `new` or `existing`.
- Re-running `s-gw onepassword import` no longer resets existing 1Password handles. Before, a re-import cleared each matched handle's command allowlist, swapped its env name for the suggested one and reset its output limit. Existing handles now keep their policy unless `--inject-env`, `--allow-command` or `--max-output-bytes` is passed, and the output reports which handles were new and which already existed.
- Approved 1Password reads and `s-gw onepassword import` work again on machines with a local op gate. When the resolved `op` has an executable `op.sgw-real` beside it, s-gw now uses that real CLI for approved executions and for import metadata listing instead of the agent-facing wrapper, which refused s-gw with "Direct 1Password CLI access is blocked by the s-gw op gate." Direct `op` calls and the unapproved `secret add-1password --verify` and `onepassword capture` paths still go through the gate.

### MCP

- MCP executions that run longer than the client waits for a tool call no longer lose their result. After 45 seconds `sgw_execute_request` and `sgw_run_execution` answer with `running: true` and a `runId`, and the new `sgw_wait_execution` tool returns the sanitized result when the command ends. Before, the client reported "Request timed out" while the command finished unseen.

### Menu bar

- The menu bar helper shows Ready when the store is ready, or Not ready with the first blocker and setup guidance, from the same readiness verdict as `s-gw status`. Status output from older CLIs keeps the previous wording.
- The menu bar no longer shows Locked from stale cached state when it cannot read the store; a failed status check shows as unavailable instead.
- The menu bar's policy section now reads "Policy: <agent> only", since "Always allow this request scope" covers only the requesting agent whatever the This agent / All agents picker shows.

### Experimental

- Protected browser enrollment is experimental and off by default (macOS, Chrome and Ego Lite). An agent asks for an enrollment intent with `s-gw browser-enrollment request` or the `sgw_browser_enrollment_request` MCP tool (exact origin, fields, intended use, expiry). Browser enrollment rules or `s-gw browser-enrollment approve` authorize it. A Manifest V3 extension reads the fields in its isolated world and sends them through a native host pinned to the extension ID and an HMAC-authenticated local socket to `s-gw browser-enrollment serve`, which enrolls them in one write and returns only typed, paired handles. Replays, other origins, tabs, frames or documents, duplicates and failed writes return explicit errors and never a handle. An agent with full browser automation can still read what the page renders; see docs/browser-enrollment.md for the residual risks. Existing enrollment and execution workflows are unchanged.

### Windows

- The Windows client remains a preview. The Windows and Linux desktop builds are unsigned CI artifacts and are not supported public downloads; the npm package stays the recommended install on Windows.

### Fixes and docs

- Documented the AppArmor settings the Anthropic sandbox needs on Ubuntu 24.04 and 26.04.

## 0.1.22 - 2026-10-05

### Added

- Opt-in Anthropic sandbox mode on macOS and Linux, with explicit host, file-read, and file-write controls. The existing builtin mode remains the default.
- Approved HTTPS operations and SSH commands/uploads run outside the agent sandbox. Credentials remain with s-gw, and sanitized results return through MCP. HTTPS connects directly to the destination without TLS interception.
- HTTP approvals bind the method, full URL, headers, body, authentication mode, and timeout. Owned SSH approvals bind the command or upload destination and file digest. Regular uploads use a verified snapshot; named pipes retain streaming support.
- Native and browser approval dialogs show HTTPS and upload scope. Existing installers, updater, integrations, and ordinary MCP tools remain available.

### Fixed

- Crash recovery preserves the full request and audit history without restoring execution authority from recovered history.
- Dependency updates remove the current npm audit findings. Desktop packaging calls the same native packager without loading its unused Electron extraction dependency.

### Authentication and platform scope

- Saved agent authentication remains available by default. `--deny-agent-auth` and explicit `--deny-read` controls can restrict it.
- macOS `--allow-agent-keychain` is an explicit opt-in to read the encrypted login Keychain database, which can contain credentials for other applications. Native Keychain item access still requires its usual authorization. Explicit read denies and `--deny-agent-auth` override the flag.
- The pinned Anthropic runtime has no native Windows backend. Existing Windows functionality is preserved. Linux production isolation requires a writable delegated cgroup v2; doctor reports readiness without creating or starting a VM.

## 0.1.21 - 2026-08-12

### Fixed

- macOS update notices now carry verified installer metadata from the menu helper, enrich older partial notices automatically, and keep an enabled release-page fallback instead of showing a disabled Upgrade button.
- Explicit Any command allow policies now authorize credential-permitted environment commands, while incomplete legacy rules remain fail-closed until they are deliberately converted. Policy previews identify the earlier winning rule and its priority.
- The macOS approval helper can create a persistent request-scoped allow policy directly from the popup, alongside one-time and session-based grants.
- Timed and login-session approvals now stay bound to the requesting login session when the native helper approves them from a separate process.
- The macOS app can be moved by dragging blank native title chrome without stealing clicks from buttons and other interactive controls.

## 0.1.20 - 2026-08-12

### Added

- Windows now uses Credential Manager-backed unlock and protected per-user startup integration, while Linux uses Secret Service with a protected local fallback and a managed systemd user service.
- Cross-platform SSH, agent setup, service health, repair, reinstall, and uninstall flows now provide the same local credential-protection lifecycle on macOS, Windows, and Linux.
- Unsigned Windows x64 NSIS and Linux x64 Debian desktop previews now provide a native-rendered Rust interface and tray with no embedded browser or WebView, bundle their own pinned Node.js runtime, and retain the identity-checked loopback UI only as an explicit browser backup.

### Changed

- The shared Windows and Linux desktop interface now matches the established s-gw experience with grouped navigation, responsive dashboards, request history, usage-flow summaries, accessible controls, and platform-native dark window chrome.
- Routine macOS status checks use the metadata-only Keychain inspector and a bounded cache, reducing repeated permission prompts without changing approval polling.

### Fixed

- The macOS app now restarts installed-but-unloaded local services when it opens, and LaunchAgent setup no longer issues a redundant blocking `kickstart` after loading a `RunAtLoad` job.
- Windows agent integration updates now retry transient filesystem contention while another process releases the integration lock.
- Windows desktop refreshes now hide packaged Node.js and credential-helper consoles instead of flashing command windows during background polling.
- Windows service, startup, ACL, helper, console, tray, and lock handling now validate exact user-session ownership and clean up only identities created by the active operation.
- Linux service and credential lifecycle operations fail closed on unsafe paths, stale ownership, or unavailable keyring state while keeping ordinary-user repair and port changes deterministic.

## 0.1.19 - 2026-07-21

### Changed

- `npm install -g @s-gw/s-gw` is now the primary documented installation path on macOS, Windows, and Linux. The self-contained Apple Silicon DMG remains a desktop alternative.
- Release automation publishes and verifies the npm package before it makes the GitHub release public, regardless of whether the macOS DMG is notarized. A recovery-only npm publish mode can repair a previously released version without changing its GitHub release.
- Runtime dependencies and pinned GitHub Actions were refreshed, while Dependabot ignores unsupported TypeScript and Node type-definition major updates.

### Fixed

- The macOS app loads runtime status before first-launch migration and refreshes services separately from bounded agent configuration rewrites, preventing healthy installations from appearing incomplete or blocking the UI.
- Agent integration and store-lock reads stay pinned to verified regular-file descriptors, EC2 update hosts require an exact AWS domain suffix, and XML update metadata is decoded only once.
- Installed-app discovery is isolated in tests, and high-contention integration updates no longer fail because an open file's metadata changed during a concurrent operation.

## 0.1.18 - 2026-07-17

### Added

- A local **Demo data** toggle fills the Sankey, activity and audit logs, credentials, policies, and requests with clearly labeled display-only records that can be removed in one click.
- A self-contained Apple Silicon macOS DMG named `s-gw.dmg`, with a versioned compatibility copy so existing clients can discover the update.
- An expandable policy view that shows evaluation order, policy flow, complete matching conditions, and richer shadow explanations without changing policy evaluation or editing semantics.

### Fixed

- Concurrent credential clients now wait up to 30 seconds for a durable store write to finish, rather than failing while another verified control-plane update is still being committed.
- The release workflow now verifies draft assets by release ID, so an unsigned release remains private until every asset is confirmed rather than failing on GitHub's published-release-by-tag endpoint.
- The macOS package updater now accepts only the exact scoped `s-gw-<version>.tgz` asset and rejects the legacy compatibility bridge before download or installation.
- Native update banners and Settings now report the active installed CLI/runtime version instead of a stale development app bundle version.
- Valid 0.1.12 unsealed control manifests migrate to the current sealed recovery format only when the live ledger and a trusted legacy checkpoint both match the legacy fingerprint. Credentials, policies, requests, and audit history remain intact, while unexplained mismatches continue to fail closed.

### Changed

- The unsigned macOS release uses the standard SemVer tag and remains discoverable by existing clients. It is not Developer ID signed or notarized, so macOS will require a Gatekeeper override. The exact release tarball remains the npm fallback for users who prefer not to override Gatekeeper.
- Automatic update checks select only stable releases with a verified installer and checksum, preventing incomplete uploads from causing repeated retry checks.

## 0.1.17 - 2026-07-16

### Added

- The macOS download is now a self-contained `s-gw.app` DMG: drag it to Applications and run it without installing Node or npm. The app embeds its CLI, MCP server, native helpers, and menu helper.

### Changed

- Existing services and owned agent integrations migrate to the Applications copy without changing their selected ledger homes. Mounted and Translocated app copies cannot install managed services or agent configuration.
- Release automation now builds, signs, notarizes, verifies, and uploads assets to a draft release before publication. npm and MCP Registry publication begin only after the verified GitHub release is public.

### Fixed

- The AWS shortcut now requires an explicit wrapper when credentials share more than one allowed wrapper and retains the selected handles and wrapper in generated repeat commands.
- Update availability waits for the matching platform installer and checksum to be uploaded, preventing users from being notified about an incomplete release.

## 0.1.16 - 2026-07-16

### Added

- The approval-policy console now supports guided rule creation, editing, scoped request approvals, shadowed-rule visibility, and safe automatic arrangement.
- Policies can bind the complete credential and environment set for a multi-secret command, so reusable approval remains scoped to exactly that command invocation.

### Fixed

- No-op policy saves and toggles no longer create ledger checkpoints, audit entries, or change policy evaluation order.
- Invalid policy input and malformed stored rules now fail closed instead of silently broadening an approval rule.

## 0.1.15 - 2026-07-16

### Fixed

- High-contention approval-request tests now use a scoped timeout that matches their durable locking work, keeping release verification stable without weakening the global test timeout.

## 0.1.14 - 2026-07-16

### Fixed

- macOS update availability now survives app restarts and is acknowledged separately from notification delivery. The menu helper owns automatic alerts, respects disabled macOS alerts, retries only on a bounded schedule, and cannot overwrite a newer dismissal or reminder request.

## 0.1.13 - 2026-07-15

### Changed

- Moved the proprietary Rust execution core to a separate private repository. The public repository now contains the broker integration and TypeScript compatibility path, while maintainer release builds package the compiled core from a private checkout.

### Fixed

- High-frequency authorized environment commands now keep their reusable decision in memory, so routine AWS, MCP, and environment-command calls do not churn the ledger or rolling backups.
- Credential, approval-policy, grant, and settings recovery checkpoints are append-only. s-gw seals a candidate checkpoint before it changes the primary ledger and fails closed if the recovery anchor is missing, malformed, or from another ledger.
- Automatically approved durable requests now revalidate the original policy or grant before execution, so disabling or revoking that authority takes effect before the command starts.
- Test runs require disposable, explicitly configured s-gw and recovery homes, preventing test processes from using a real local ledger.

## 0.1.12 - 2026-07-15

### Fixed

- An initialized credential ledger that is missing, corrupt, or replaced now recovers from a verified encrypted checkpoint instead of silently starting empty.
- Compact control-plane checkpoints are retained separately from request traffic and outside the primary s-gw home, so retry storms or whole-home deletion cannot erase every credential and policy recovery point.
- The test suite refuses to use the live s-gw home, including during module startup and child CLI runs.
- The macOS menu helper LaunchAgent now remains available after a clean singleton handoff instead of staying stopped.

## 0.1.11 - 2026-07-13

### Added

- `s-gw unlock keychain repair` verifies and repairs the master unlock item and every Keychain-backed credential without exposing their values.

### Fixed

- macOS Keychain access now validates the helper's exact trusted-application identity before reading or deleting an item, so an unknown helper fails with a repair error instead of opening a login-password dialog.
- Existing items are transactionally rebound to the persistent helper through a verified temporary Keychain backup, with automatic recovery after an interrupted repair.
- The macOS installer preserves the pre-upgrade helper before npm replaces its package path, allowing old ACLs to be migrated after an upgrade.
- Upgrades pin the preserved helper back at the npm compatibility path used by already-running MCP servers, preventing stale agent sessions from launching a newly built helper identity.

## 0.1.10 - 2026-07-13

### Fixed

- macOS setup now pins the first working Keychain helper under `~/.s-gw`, and package upgrades preserve that exact binary so credential access does not acquire a new requester identity.
- Direct credential-store enrollment and redemption also establish the persistent helper before touching Keychain, covering users who do not rerun setup.

## 0.1.9 - 2026-07-13

### Fixed

- Repeated approval is now idempotent when another app surface or policy already approved the request.
- Approval sheets now close and report the current decision instead of leaving an obsolete pending request on screen.

## 0.1.8 - 2026-07-13

### Fixed

- Successful CLI updates now restore the console, menu helper, and native app state that was running before installation instead of leaving every surface stopped.
- Update restart snapshots now require both an installed LaunchAgent plist and a loaded launchd job, avoiding false restart attempts from unrelated user environments.

## 0.1.7 - 2026-07-13

### Fixed

- Routine macOS status and menu refreshes now check Keychain item metadata without reading the stored unlock passphrase, preventing authorization prompts when no credential is being used.

## 0.1.6 - 2026-07-12

### Fixed

- The macOS menu helper now requests and reads notification authorization through actor-safe async APIs instead of crashing when UserNotifications calls a main-actor completion handler on its own queue.

## 0.1.5 - 2026-07-12

### Fixed

- The macOS app now shows its native recovery screen when the local console service is stopped instead of opening a blank white web view.
- The embedded console retries transient startup failures and uses a dark loading background while the local service becomes available.
- macOS setup tests now install into isolated temporary folders without changing the user's Applications folder or app preferences.

## 0.1.4 - 2026-07-12

### Added

- `s-gw app install` for explicitly installing or repairing the packaged native macOS app.

### Fixed

- macOS setup and app launch now install `s-gw.app` atomically in the system Applications folder, with a user Applications fallback when the system folder is not writable.
- Native upgrades wait for the previous app process to exit, refresh the installed app and services, and retry reopening instead of silently leaving s-gw closed. Relaunch failures are retained in `~/.s-gw/logs/update-relaunch.log`.
- The native app remembers the updated CLI location so Finder launches continue to work after npm changes the package path.
- Rust execution now handles an early child-process exit without leaking an unhandled stdin error.

## 0.1.3 - 2026-07-11

### Added

- Persistent update checks and notifications in the login-started macOS menu helper, including release links and durable per-version deduplication.
- Platform-and-architecture-scoped native executable paths with package validation for the Apple Silicon npm release.

### Changed

- Settings now use clear section cards and plain-language approval duration choices instead of the previous compact tab switcher and raw millisecond field.
- The public npm package includes the Apple Silicon native app, menu helper, Keychain helper, and Rust execution core; other targets use the TypeScript execution path when no matching core is present.

### Fixed

- Light mode now applies consistently to activity tables, dashboard widgets, menus, dialogs, settings, status text, and code panels.
- TypeScript and Swift update comparisons now follow SemVer precedence, so stable releases outrank their prereleases and invalid tags are ignored.
- Failed package updates restore previously running console and menu services after safe-to-recover failures, without masking the original update error if restart also fails. A missing-data guard keeps services stopped until backup restoration.
- Legacy package migration retains verified rollback instructions when inspection fails after removal.
- Concurrent agent installs and uninstalls are serialized so ownership-manifest entries cannot overwrite each other.
- Automatic execution rejects incompatible native binaries before launch and safely falls back to TypeScript; explicitly required Rust execution still fails closed.

## 0.1.2 - 2026-07-11

### Added

- Safe, idempotent setup for detected agent MCP configurations and the packaged s-gw skill, with dry-run, status, backups, conflict handling, and scoped uninstall.
- A tested migration path from the legacy unscoped `s-gw` npm package to `@s-gw/s-gw`.
- A release-only legacy bridge package so the original `0.1.0` desktop updater can install the fixed updater before the scoped-package migration.

### Fixed

- macOS update checks now continue for the app process lifetime, retry failed checks, and deliver one system notification per release.
- Update checks fall back to GitHub's public Atom feed when the unauthenticated Releases API is rate-limited.
- The updater accepts both per-file SHA-256 assets and `SHA256SUMS.txt`, and release automation uploads both formats.
- Native upgrades use the migration-aware installer instead of invoking npm directly.
- Windows agent registration launches the packaged server through `node.exe` instead of an npm `.cmd` shim and honors custom Codex, Gemini CLI, and Copilot homes.
- GitHub Copilot CLI registrations include its required local-server tool allowlist.
- OpenCode JSONC and the default VS Code user profile now support comment-preserving managed install and uninstall.

## 0.1.1 - 2026-07-10

### Added

- Official MCP Registry metadata for discovery and one-command launch through npm.
- `s-gw mcp` as a primary CLI entry point for the stdio MCP server.

### Changed

- MCP server version reporting now stays aligned with the package version.

## 0.1.0 - 2026-07-03

### Added

- Compiled Rust execution core for approved environment commands on macOS, Windows, and Linux builds.
- Cross-language execution, timeout, environment-isolation, sanitization, and proof compatibility tests.
- Local credential handles backed by macOS Keychain, Windows Credential Manager, 1Password references, or an encrypted ledger.
- Action-scoped approval policies and reusable grants.
- MCP tools for scanning, handle discovery, approved command execution, and owned SSH sessions.
- Native macOS management app and standalone menu helper.
- Windows preview client, tray helper, credential helper, and installer staging.
- Agent profiles for major coding agents and MCP clients.
- Local activity, audit, policy, credential, and usage-flow views.

### Changed

- Runtime packages contain the compiled application without source maps or native source files. The complete source remains available in the repository.

### Security

- Approved credential values reach the Rust core over stdin, never command arguments or inherited environment variables.
- The broker rejects malformed core responses, unsanitized credential output, and invalid execution proofs.
- Local console write operations require a per-session token.
- Raw credential values are accepted over stdin rather than process arguments.
- Approved command output is scanned and tokenized before it is returned to the caller.
