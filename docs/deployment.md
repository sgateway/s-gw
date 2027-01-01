# s-gw Deployment

s-gw is deployed on the same machine that runs the coding agent. Do not deploy it as a remote MCP server that receives credential material.

## Deployment Model

The supported local model is:

1. Install the local `s-gw` CLI and `s-gw-mcp` stdio server.
2. Store the local ledger unlock passphrase in the user's OS credential store.
3. Initialize the local encrypted ledger under `SGW_HOME`.
4. Enroll secrets from the local terminal, not from chat.
5. Configure each coding tool to launch the local stdio MCP server.
6. Launch CLI agents through guard mode when environment credential interception is needed.
7. Approve secret-backed actions locally with a native desktop app or `s-gw approve <request-id>`.

Raw credentials stay in the local encrypted ledger and are decrypted only inside an approved local execution path.

## Distribution Options

### npm Registry (Recommended)

The public npm package is the recommended installation path on macOS, Windows, and Linux. It installs the `s-gw`, `sgw`, `s-gw-mcp`, and `secret-gateway-mcp` commands. Releases are built on macOS arm64 so Apple Silicon users also receive the native app, menu helper, Keychain helper, and matching Rust core. Linux and Windows use the TypeScript execution path when the package has no matching native core. Intel Macs must build the native Keychain and desktop surfaces from source; packaged arm64-only helpers are rejected before launch.

```bash
npm install -g @s-gw/s-gw
s-gw setup
```

On Windows, run the same commands in PowerShell. Windows 10/11 support is preview software, but npm remains the expected public install path for the PowerShell client, tray helper, and local web console.

On Ubuntu or Debian Linux, install the Secret Service command-line client before setup:

```bash
sudo apt install libsecret-tools
npm install -g @s-gw/s-gw
s-gw setup
```

The user's desktop keyring must be unlocked. Setup stores a generated ledger unlock secret in Secret Service, initializes the ledger, and installs a `systemd --user` console service tied to `graphical-session.target`. The unit starts the console through a clean environment, passing only required runtime paths and non-secret configuration. It neither contains nor inherits `SGW_MASTER_PASSPHRASE` or unrelated user-manager credentials.

For an npm-based Apple Silicon Mac installation, `s-gw setup` generates a strong local unlock secret, stores it in macOS Keychain, initializes the encrypted ledger, installs `s-gw.app` in `/Applications` (or `~/Applications` when required), installs and starts the console LaunchAgent, installs and starts the menu-bar helper, and opens the native macOS app. The browser console remains installed as a fallback local UI. Do not use npm setup to manage a machine that already has the self-contained app installed.

### macOS App (Apple Silicon)

The self-contained DMG from [GitHub Releases](https://github.com/sgateway/s-gw/releases) is a desktop alternative for users who prefer an app bundle instead of an npm installation:

1. Open `s-gw.dmg`.
2. Drag `s-gw.app` onto the **Applications** shortcut.
3. Open `s-gw.app` from `/Applications` or `~/Applications` and complete setup.

The app bundles the Apple Silicon Node runtime, `s-gw` CLI, `s-gw-mcp` server, Rust core, Keychain helpers, menu-bar helper, and native management app. It does not install npm packages, modify shell profiles, or require a host Node.js runtime. Setup refuses to create services or agent registrations while the app is still on a mounted DMG, under App Translocation, or in another temporary directory.

For an external configuration that needs an executable path, such as a Kubernetes `exec` credential plugin, use the bundled wrapper directly:

```text
/Applications/s-gw.app/Contents/Resources/s-gw-runtime/bin/s-gw
```

The equivalent bundled MCP command is `.../bin/s-gw-mcp`; setup writes the absolute bundled Node and MCP paths into supported agent configurations automatically.

### Windows And Linux Desktop Apps (Unsigned Preview)

Windows x64 and Linux x64 share a Rust `eframe`/egui desktop app with a native-rendered window, tray menu, and single-instance behavior. The normal app reads state and performs actions through the bundled local CLI. It does not start the HTTP console, embed a WebView, or load a localhost page.

The CLI passes a deterministic, non-secret fingerprint of the local s-gw authority to the native process. The app rejects a conflicting credential home. The browser backup separately verifies the same identity before opening its loopback URL; it fails closed when the health response is missing, foreign, or belongs to a different fingerprint.

The desktop bundle contains a checksum-pinned Node.js 24 runtime, the production s-gw package, and browser-backup console assets. The installed app does not require Node.js or npm on the host. Only the explicit browser backup starts or reuses the identity-checked loopback console; neither interface connects to a hosted s-gw UI.

Build the app on the target operating system:

```bash
npm ci
npm run check:desktop-app
npm run test:desktop-app
npm run build:desktop-app
```

The build host needs Node.js 20 or newer and a Rust toolchain. Windows also needs the MSVC Rust target and Visual Studio C++ build tools. Ubuntu/Debian needs the normal compiler toolchain plus GTK 3, AppIndicator, XDO, X11/Wayland, and graphics development packages used by egui and the tray.

The package builder writes an NSIS installer under `native/desktop-app/target/release/bundle/nsis` on Windows and a Debian package under `native/desktop-app/target/release/bundle/deb` on Linux. Cross-compilation is not supported. The build downloads the configured Node archive from `nodejs.org`, verifies its pinned SHA-256 digest, and installs production-only npm dependencies into the staged runtime.

Runtime requirements:

- Windows 10/11 x64 uses a per-user NSIS installation and does not require WebView2.
- Linux x64 requires a graphical desktop and an unlocked Secret Service keyring. The Debian package declares `libayatana-appindicator3-1`, `libgtk-3-0`, `libsecret-tools`, and `libxdo3`; install it through the system package manager so those dependencies are resolved.

These installers are unsigned CI previews. They are not currently uploaded as supported GitHub Release downloads. Windows users may see SmartScreen or publisher warnings, and the Linux package has no production repository signature. Production distribution requires platform signing, checksums, clean-machine install/uninstall tests, and supported-OS QA.

After installation, open the desktop executable from the operating-system application menu. An npm or source CLI also prefers the installed executable:

```bash
s-gw app open
```

Use the browser backup explicitly when the app cannot run or when browser developer tools are needed:

```bash
s-gw app open --browser
```

The tray menu has the same **Open browser backup** action. If the native executable is missing or cannot start, `s-gw app open` fails with guidance to run `s-gw app open --browser`; it never switches interfaces silently.

### Local Tarball Or Source

To build and install a tarball from a source checkout:

```bash
npm run package:local
npm install -g ./s-gw-s-gw-VERSION.tgz
s-gw setup
```

The scoped npm name produces a local pack filename such as `s-gw-s-gw-0.1.0.tgz`. Release tooling renames installer payloads to the shorter `s-gw-VERSION.tgz` form.

For source-based installs:

```bash
git clone <repo-url> s-gw
cd s-gw
npm install
npm run build
npm link
```

### macOS Installer

The macOS DMG contains `s-gw.app`, an `Applications` shortcut, and a short README that identifies npm as the recommended installation and the DMG as a self-contained desktop alternative. The app includes the runtime and all macOS components, so users drag one bundle into Applications instead of double-clicking a shell installer. The default release mode signs every executable with a Developer ID Application certificate, enables the hardened runtime, applies the Node JIT entitlement required by V8, submits the DMG to Apple notarization, staples the result, and assesses it with Gatekeeper before upload.

When Developer ID signing is unavailable, the `unsigned` mode still publishes `@s-gw/s-gw` before its GitHub release. The DMG is not notarized and requires a Gatekeeper override; use the normal npm installation instead when that override is not appropriate:

```bash
npm install -g @s-gw/s-gw
s-gw setup
```

The installer never pre-seeds passphrases, credentials, `SGW_HOME`, or policy templates.

### Homebrew

Homebrew is a good developer-friendly channel after the native helper is code signed. It is less controlled than an enterprise `.pkg`, but easy for individual developers:

```bash
brew install s-gw
```

### Not Recommended: Remote MCP Hosting

Do not host s-gw as a shared remote MCP service for user credentials. Remote services may provide documentation, policy templates, inventory, or aggregate reporting, but secret storage and redemption should remain local.

## First-Run Setup

### Recommended: One Command

```bash
s-gw setup
```

Useful variants:

```bash
s-gw setup --no-open-app
s-gw setup --passphrase-stdin
s-gw setup --no-menubar
```

`--no-open-console` is still accepted for compatibility with early builds.

After setup:

```bash
s-gw status
s-gw start
s-gw stop
s-gw guard status
```

### Manual Setup

Set the local unlock passphrase:

```bash
read -rsp "s-gw passphrase: " SGW_UNLOCK
printf '%s' "$SGW_UNLOCK" | s-gw unlock keychain set --value-stdin
unset SGW_UNLOCK
s-gw unlock status
```

Initialize local storage:

```bash
s-gw init
```

Enroll a secret with an exact command grant:

```bash
printf '%s' "$MY_API_TOKEN" | s-gw secret add \
  --name demo-token \
  --type api-token \
  --value-stdin \
  --inject-env API_TOKEN \
  --allow-command "$(command -v node)"
```

Configure the coding tool using [integrations.md](integrations.md).

Launch supported CLI agents through guard mode:

```bash
s-gw run codex --dry-run -- -v
s-gw run codex -- --ask-for-approval never
s-gw guard run claude-code -- --help
```

Guard mode tokenizes credential-looking environment values before the agent starts. It does not yet claim OS-wide prompt, file, shell, or terminal interception; those should be added through explicit agent config installers and command wrappers with backups and dry-run previews.

Launch the preferred management app for the current platform:

```bash
s-gw app open
```

On macOS this opens the native Swift app. On Windows or Linux it opens the installed native-rendered Rust desktop app and reports an actionable error when the executable is absent. The app shows daemon health, credential-store status, credential handles, pending approvals, configured agents, and recent activity through the installed local CLI and store; raw secret values are only provided to local approved execution paths.

Open the same loopback UI in the default browser instead:

```bash
s-gw app open --browser
```

Choose the approval mode in the app's Settings panel, or configure it from the CLI:

```bash
s-gw approval set --mode per-transaction
s-gw approval set --mode timed-session --duration 15m
s-gw approval set --mode login-session
```

`per-transaction` asks for every request. `timed-session` and `login-session` reuse approval only for the same handle and local action fingerprint. Environment-command fingerprints include the exact executable path, arguments, credential bindings, and working directory. Owned SSH approvals use the target and port so commands can share the same s-gw-controlled connection. Changing an environment command's arguments requires a new approval.

For managed installs, use approval policy rules for per-agent and per-credential defaults that should survive restarts:

```bash
s-gw approval policy add \
  --name "Cursor may use dev GitHub token" \
  --decision allow \
  --handle "$HANDLE" \
  --agent Cursor \
  --command "$(command -v git)" \
  --inject-env GITHUB_TOKEN

s-gw approval policy add \
  --name "Critical secrets ask first" \
  --decision ask \
  --min-severity critical \
  --priority 10
```

Policy rules can match credential handles, types, providers, minimum severity, agent names, action kinds, commands, injected environment names, working directories, SSH targets, and SSH ports. `allow` skips the approval popup for matching requests, `ask` keeps the normal approval/grant flow, and `deny` blocks matching requests before local execution.

Run the browser console in the foreground when needed:

```bash
s-gw console
```

The console binds to `127.0.0.1`, serves the UI from the installed package, and injects a per-session token into the page. That token is required for local API writes such as approving or denying requests, so another browser origin cannot silently drive the credential API with a plain form post. `s-gw app open --browser` is the simpler choice when the background service is already running.

For a foreground console with operator sign-in on macOS, run `s-gw console --operator-auth --port 8719` (any free port other than the service's) from an interactive terminal. It is off unless you pass the flag, and it changes nothing about `s-gw console`, the background service, the app or the menu bar.

- The terminal shows a one-use code that expires five minutes after it is shown. Expiry only stops new sign-ins; a session already signed in stays accepted until its own fifteen minutes are up or the console stops. Enter it on the sign-in page; the browser gets a fifteen-minute HttpOnly, SameSite=Strict cookie, and the page keeps a second proof in memory only. Every API call, including `/api/health`, needs both, plus the exact `127.0.0.1:PORT` Host. Writes must also carry that origin. Wrong codes never block the right one: after ten wrong codes in one minute (a fixed window that starts at the first wrong code), further wrong codes in that window get a 429 reply instead of 401, but every well-formed code is still checked at once, so this changes the response without delaying or capping verification of any code, right or wrong. The code's 24 random bytes are what make guessing impractical.
- What is kept where: the sign-in response carries the proof, and the console keeps its own copy with the session. The page keeps its copy in a script variable rather than in browser storage; that is what s-gw's page code does, not a promise about what the browser, extensions or the operating system do with page memory. The browser keeps the session cookie for up to fifteen minutes (HttpOnly; whether it outlasts a browser restart depends on the browser). Fifteen minutes after sign-in, or when the console stops, the session is no longer accepted; the console drops its record at the next request that checks it, or when it stops. s-gw itself writes nothing to its store or other files for the sign-in.
- Reloading or closing the tab throws away the page's proof, but it does not end the session on the console: until the session lapses after fifteen minutes or the console stops, anything that already holds both the cookie and the proof can still use it. Opening the console address in another tab while one tab is signed in shows the restart page there and leaves the signed-in tab working. To sign in again after a reload, a closed tab or a lapsed session, or when the code expired before you signed in, stop the console with Ctrl+C and start it again for a new code. Stopping the console is the way to end a session early, and it ends it for any tab still signed in. Starting it without the flag gives the regular console.
- It only guards its own port. A regular console on another port, such as the background service on 8718, keeps working without a code, so anything that can reach that port can still use it. Stopping the service is your own separate step (`s-gw stop`), and it also stops the app's and menu bar's console; `--operator-auth` never stops, restarts or reconfigures anything.
- Each operator console's cookie is named after its port, so two of them on different ports keep separate sessions.
- `/api/health` needs the session in this mode, so liveness checks treat this console as something other than an s-gw console. A standard install points the app, menu bar and service at 8718 or the installed service port, which this mode refuses; a client you configure by hand to use this port is not prevented and will see the console as unavailable. `s-gw status` and `s-gw doctor` do not probe the console and report the port you pass with `--port` as before. `s-gw app open --browser --port N` pointed at it behaves as it does for any other program on that port (it tries to install or start the console service there, then refuses to open an unverified service), so do not point `app open` at an operator console.

Conflict contract. Before the store is opened, `--operator-auth` reads, and only reads, the following. Anything it cannot read or understand counts as a reason to stop, never as "off":

| Check | Continues when | Stops when |
| --- | --- | --- |
| Platform, terminal, host | macOS, stdin and stderr are terminals, `--host` is 127.0.0.1 | anything else |
| Service ports | `--port` is not 8718, not the port of the console service in `~/Library/LaunchAgents/com.s-gw.sgw.console.plist`, and not the port of an `http:` or `https:` `SGW_CONSOLE_URL` in `com.s-gw.sgw.menubar.plist`. The service port is read only from these command forms, whether `s-gw setup`, `s-gw service install` or a person wrote them: `node …/cli.js console …` (what `s-gw setup` and `s-gw service install` write), the same behind `/usr/bin/env`, or `…/s-gw console …` (an npm bin link or the app's bundled `s-gw-runtime/bin/s-gw` launcher). A form is read only if its files have the expected shape: a `node` given as a path must be an existing file with that name (after `/usr/bin/env`, a bare `node` is accepted as written and not looked up on `PATH`); the CLI must resolve to the file an `@s-gw/s-gw` (or `s-gw`, the v0.1.0 name) `package.json` names as its `s-gw` or `sgw` bin, or to the app's bundled launcher, whose text must match a known app build and whose `runtime.json` must say `"kind": "s-gw-self-contained-runtime"` (no other field is read). Its own `--port N` or `--port=N` is the port; with none, the CLI default 8718 | either file is there but cannot be read, is a symlink that points nowhere, or cannot be parsed by `plutil` (XML, binary and escaped forms are all read); the command is in any other form (shell `-c` strings, scripts, other launchers or runtimes), even if it mentions `console` or a port; a recognised form whose `node` or CLI path does not have that shape; the list is empty; `--port` is repeated, missing its value or not a number; or the console URL has another scheme |
| Pairing setting `~/.s-gw/console-settings.json` | nothing at the path, or a plain `{"pairing": false}` | `true`; any other value; unreadable; a directory; a symlink that points nowhere (a lost setting is not proof that pairing was off) |
| Pairing sockets `~/.s-gw/run/` | nothing at the path, or a plain directory with no `console-N.sock` | any such socket; not a plain directory; unreadable |
| Port | free when probed | busy; whatever holds it is left alone |

These checks are a snapshot of the selected s-gw home at the moment the console starts, not a lasting record or a continuing guard: pairing turned on, a paired console started, or a service changed afterwards, whether by the `s-gw` CLI or any other process running as you, is not noticed while this console runs. A missing setting file is treated like a fresh install, as it is everywhere else in s-gw; it cannot show whether pairing was once turned on and the file was later lost. The checks only see this s-gw home and the standard LaunchAgent names, and they recognise only the service forms listed above, so a service under the standard label in any other form, or one whose CLI path is not an installed s-gw package, stops startup rather than being guessed. Services in any other form are refused. A service in one of the recognised forms passes when its files have the expected shape, whether s-gw wrote it or a person did. This is a one-time shape check at startup, not authenticated provenance and not a boundary against your own account: it does not verify the code that will run, `node` is checked by name (and, when given as a path, existence) only, the files can change after the check, and a process running as you can build a look-alike package or copy the launcher so that it passes. The bundled launcher must match a launcher text this release knows, so an app whose launcher a future build changes is refused by `--operator-auth` until the s-gw that runs it is a release that knows the new text; the regular console, the service and the app keep working. A console under another `SGW_HOME`, a service under another label, a recognised command whose port is changed by something outside its arguments, or a pairing format this release does not know about is not detected. The port probe does not reserve the port. In this mode the console binds before it opens the store, so a port taken in between makes startup fail before this process opens the store; this does not mean nothing was written: if opening the store then fails, it may already have written part of its setup (such as creating the s-gw home). The listener is then closed the same way the regular console always closes: idle connections at once, any request still open after about a quarter of a second. `--operator-auth` never stops, restarts, installs or edits a service or the pairing setting.
- The terminal check is not proof that a person is there, and this mode does not prove who approved a request: any process running as your account can still use the `s-gw` CLI, and anything that can read the terminal can read the code. For that boundary, run agents in the [Anthropic sandbox](anthropic-sandbox.md) or another OS-level isolation.

#### Operator console: service compatibility

When `--operator-auth` cannot tell which port the console service under `com.s-gw.sgw.console` uses, it stops before it opens the store or listens on a port. No plist at that path is fine: there is then no service port to avoid besides 8718. A plist that is there but is a dangling link, cannot be checked or read, cannot be parsed, or holds a command it does not recognise stops startup, each with its own reason. For these start-check refusals, no service or setting was changed: the checks only read files and may run `plutil`. This is not a statement about errors after startup.

What the message shows:

- always: the plist path and the reason. Service arguments are never repeated, and for a plist that cannot be read only the error code is shown;
- for a plist that is a dangling link, cannot be checked or read, or cannot be parsed: what to check about the file itself. No command form or s-gw details are shown, because no command was read;
- for a command that was read but not accepted: the s-gw running the check, with its version (which can be "unknown version" when its package does not say), the kind of install inferred from where it sits (the app's bundled CLI, an npm install, or another location such as a checkout), and how many app launcher texts it knows; and the command form (node + cli.js, `/usr/bin/env` node + cli.js, or an `s-gw`/`sgw` command) when it can be determined. The form is not shown when the arguments are missing or not plain strings, and a command in none of these forms is shown as "not one of the recognised forms".

An `s-gw.app` launcher is recognised only when two things hold. Its shape: it is `s-gw-runtime/bin/s-gw` (or `sgw`, or a link to one), next to a `runtime.json` whose `kind` is `s-gw-self-contained-runtime`, an s-gw package whose bin is `dist/cli.js`, and a `node` file. Its text: the exact text is one that the s-gw running the check knows. A launcher whose text that s-gw does not know is refused whatever its age, whether it is edited, older or newer; an edited launcher passes only if its text still equals a known text.

What you can do. Each step is your choice; `--operator-auth` never rewrites, restarts, replaces or downgrades a service, and nothing here is done automatically.

- Run `s-gw console` without `--operator-auth`. It does not run this check; it still has its own requirements, such as a free port.
- If the service runs an `s-gw.app` launcher, run `--operator-auth` from the s-gw bundled with that app, for example `/Applications/s-gw.app/Contents/Resources/s-gw-runtime/bin/s-gw console --operator-auth --port 8719`. This helps only if that s-gw recognises the launcher's exact text.
- A newer s-gw, or replacing the app from its DMG, helps only if the s-gw that then runs `--operator-auth` recognises the exact launcher text that results. Neither is guaranteed, and replacing the app does not change the service definition.
- If you decide to change the service, `s-gw service install` (add `--start` only if you want it started) rewrites it in the node + cli.js form for the s-gw that runs the command, which is then checked by package shape, not launcher text. This replaces your service definition and points it at that s-gw. On a Mac with `s-gw.app` installed, an npm s-gw refuses this; use the app's bundled s-gw.
- If the plist is a dangling link, or cannot be checked, read or parsed, check where the link points, that you can read the file and that `plutil -lint` accepts it. `--operator-auth` does not repair, replace or remove it, or change its permissions.

#### Operator console: menu-bar address

`--operator-auth` also reads `SGW_CONSOLE_URL` from `~/Library/LaunchAgents/com.s-gw.sgw.menubar.plist` so that it does not take the port the menu bar opens. No menu-bar plist, or one with no `SGW_CONSOLE_URL`, is fine. It stops when the plist is there but is a dangling link or cannot be checked, read or parsed, when its environment is not a plain dictionary, when the value is not a URL, or when the URL is not `http:` or `https:`. The message names the file and the problem, but not the value: only common schemes such as `ws:` are named back, because the first part of an unknown value could be anything. Command-form and s-gw details are not shown for the menu bar. This wording applies only to `--operator-auth`; no other s-gw message changes. For these start-check refusals, no service or setting was changed, and the menu bar is not touched.

What you can do, each your choice: run `s-gw console` without `--operator-auth`, which does not run this check; or look at `SGW_CONSOLE_URL` in that plist yourself, privately (for example with `plutil -extract EnvironmentVariables.SGW_CONSOLE_URL raw ~/Library/LaunchAgents/com.s-gw.sgw.menubar.plist`). You do not need to share the value with anyone. For this check it must be an `http:` or `https:` address; changing it changes how the menu bar connects, so decide that yourself. `--operator-auth` never takes 8718 in any case.

For a background setup, install the per-user console service:

```bash
s-gw service install --start
s-gw service status
```

This starts `s-gw console --host 127.0.0.1 --port 8718 --no-open` at desktop login. macOS uses a LaunchAgent; Linux uses an enabled, owner-level systemd unit at `~/.config/systemd/user/s-gw.service`. The Linux unit is owner-readable, applies process hardening, uses a clean runtime environment, and does not persist unlock material. It is attached to the graphical-session lifecycle so a lingering headless user manager does not start it before desktop keyring unlock.

For an intentional headless Linux session without Secret Service, provide `SGW_MASTER_PASSPHRASE` through the session's approved secret-injection mechanism and run `s-gw setup --no-service --no-open-app`. Continue with `s-gw console --no-open` in that same environment. Automatic capture uses the encrypted local ledger while this environment unlock is active. `s-gw service install` fails closed in this mode because copying the passphrase into systemd configuration would make it persistent and discoverable.

Launch the native menu-bar helper:

```bash
s-gw menubar open
```

Use the menu-bar count to choose what appears next to the icon:

```bash
s-gw menubar open --count pending
s-gw menubar open --count credentials
s-gw menubar open --count none
```

Install it as a login item:

```bash
s-gw menubar install --start --count pending
s-gw menubar status
```

The standalone helper is the only menu-bar owner. It is a small `LSUIElement` app bundled at `dist/s-gw Menu Bar.app`, remains available when the main app is closed, opens the native app by default, and keeps the web console as a fallback action.

### Windows Browser And Tray Backup

The npm package continues to stage the PowerShell client and tray helper as the Windows backup path:

```powershell
npm run build:windows-client
s-gw app open --browser
s-gw helper open
```

On Windows, `s-gw app open` opens the installed native executable and reports an error with explicit browser-backup guidance when it is unavailable. `s-gw app open --browser` starts or reuses the verified loopback console and uses the default browser. `s-gw helper open` launches `dist\windows\s-gw-helper.ps1`, a lightweight tray helper that shows pending approvals, opens the approval queue, and can approve or deny the oldest pending request through the local CLI.

`s-gw setup` and `s-gw start` also start the loopback console directly, so `--no-open-app` leaves a usable headless runtime instead of depending on a browser window. The tray helper and client verify that the console belongs to the same Windows user, login session, credential home, and credential-store namespace before opening it. Repeated setup, start, and helper-open commands reuse one tray process per user session and port.

Use `--no-menubar` to suppress the tray helper. `--no-service` requires `--no-menubar` because the helper cannot run without its matching console. Custom Windows console URLs must use loopback HTTP and the same port supplied through `--port`. Use `s-gw stop` to stop only the current user's console, client, and helper processes in the current login session.

The Windows Credential Manager helper is staged at `dist\windows\s-gw-credential.ps1`. It uses the Windows credential APIs and receives new values on stdin, so unlock passphrases and secret values are not passed as process arguments. The native app adds a per-user NSIS package, but Authenticode signing and broader Windows QA remain required before supported distribution.

### Existing Release Installer Artifacts

Build both platform downloads from the current source and package version:

```bash
npm run build:installers
```

The command rebuilds the native clients and console, then writes these files under `dist/installers`:

- `s-gw.dmg`, containing the self-contained `s-gw.app` and an `Applications` shortcut;
- `s-gw-VERSION-macos.dmg`, a versioned compatibility copy for existing update clients;
- `s-gw-VERSION-windows.zip`, containing the local npm package plus PowerShell and CMD setup launchers;
- `s-gw-VERSION.tgz`, used by both installers and the in-app updater;
- `0-s-gw-legacy-VERSION.tgz`, a release-only unscoped bridge for the original `0.1.0` updater;
- `SHA256SUMS.txt` and per-artifact `.sha256` files.

The Windows NSIS and Linux Debian desktop previews are built separately with `npm run build:desktop-app`; `npm run build:installers` does not add them to `dist/installers` or to a public release.

The release build validates the scoped tarball, legacy bridge, generated checksum formats, and the mounted macOS app before upload. The bridge contains the same versioned code under the old unscoped package identity and is never published to npm. Checksum assets are uploaded first, followed by the bridge as the first `.tgz`, so the original `0.1.0` updater can upgrade in place without the scoped binary collision. That recovery release must be published as a normal, non-prerelease GitHub release because `0.1.0` reads the `/releases/latest` endpoint. npm updaters select the exact `s-gw-VERSION.tgz` asset instead. The Windows installer scripts require Node.js 20 or newer, install the bundled package globally, and run `s-gw setup`; the macOS app does none of those things. Neither installer contains credentials or pre-seeded unlock material. The Windows ZIP remains a preview until it is validated on Windows and replaced or supplemented by a signed installer format.

## Data Locations

Default local ledger:

```text
~/.s-gw/store.json
```

Append-only local recovery checkpoints:

```text
~/.s-gw-recovery/control-plane/<ledger-namespace>/
```

The recovery checkpoints contain credential records, approval settings, grants, and policy rules. They omit request history, audit history, and cached values, which keeps them small and prevents high-volume request traffic from rotating away the last usable control-plane state. s-gw writes each `checkpoint-*` file create-only and read-only; it never rewrites or automatically prunes this control-plane history. `head.json` is a mutable O(1) index for the newest checkpoint, while the checkpoint files remain the recovery history. Each primary ledger gets a separate namespace even when several ledgers share `SGW_RECOVERY_HOME`; the control manifest pins that namespace as well as its vault and checkpoint.

Ordinary rolling backups remain under `~/.s-gw/backups/`, are deliberately separate from this history, and are created at most once per five minutes for request-only traffic. A credential or policy change forces a rolling backup immediately. Reusable, already-authorized environment commands (`aws run`, `run env-command`, and MCP `sgw_run_execution`) do not append a request/audit record or rewrite the ledger per invocation. They revalidate inside an authorization fence immediately before spawn. SSH stays on the durable request path so a remote session cannot hold the ledger lock. A first 1Password cache fill under a matching reusable grant or allow policy is the bounded exception; it is authority-bound and later matching runs do not rewrite the ledger. Repeated unapproved calls coalesce to one pending request.

Before a control-plane mutation replaces `store.json`, s-gw confirms that the preceding state and the candidate new state are sealed in the recovery home. If it cannot write the candidate recovery copy, the primary ledger is left unchanged. Every committed control-plane change updates an integrity manifest through a pending transaction record. The manifest includes hashes of the configured recovery-home identity and ledger namespace, so changing `SGW_RECOVERY_HOME` fails closed unless the new location already contains the exact anchored checkpoint for this ledger. If the primary ledger and manifest are jointly replaced from another ledger, s-gw recognizes the foreign namespace and restores this ledger's newest fingerprint-validated external checkpoint. If a manifest-pinned checkpoint disappears from this ledger's namespace, s-gw fails closed rather than rolling back credentials or policies to an older checkpoint. If recovery evidence exists but no valid copy remains, s-gw fails closed instead of initializing an empty ledger.

`~/.s-gw-recovery` protects against application faults and accidental local loss; it is not true immutable storage because the same macOS/Linux user can still remove, chmod, or replace it. Set `SGW_RECOVERY_HOME` to a separate protected location and replicate each ledger namespace to a separately controlled versioned/WORM backup target when credentials and policies require retention guarantees. Do not place the recovery home inside `SGW_HOME`; s-gw rejects overlapping paths. Keychain and 1Password records restore their handles and policies, but their backing provider values and the keychain-held unlock material still need provider-native recovery if they are deleted.

Default Keychain item:

```text
service: com.s-gw.sgw.master-passphrase
account: <local username>
```

Environment overrides:

```bash
export SGW_HOME="$HOME/.s-gw"
export SGW_RECOVERY_HOME="$HOME/.s-gw-recovery"
export SGW_KEYCHAIN_SERVICE="com.s-gw.sgw.master-passphrase"
export SGW_KEYCHAIN_ACCOUNT="$USER"
```

`SGW_MASTER_PASSPHRASE` remains available for automation and tests, but should not be used in repo-scoped MCP config.

### macOS Keychain backend

For individual macOS users, prefer Keychain-backed handles. The local ledger stores only encrypted handle metadata and a Keychain pointer; the credential value is stored in the user's login Keychain:

```bash
printf '%s' "$GITHUB_TOKEN" | s-gw secret add-keychain \
  --name github-prod \
  --type api-token \
  --value-stdin \
  --inject-env GITHUB_TOKEN \
  --allow-command "$(command -v gh)"
```

Use `SGW_SECRET_KEYCHAIN_SERVICE` or `--service` to isolate test, work, or user credential namespaces.

### 1Password backend

If credentials already live in 1Password, s-gw can use `op://...` references as an optional backend or migration source. Matching reusable grants and allow policies read 1Password once, then keep an encrypted local cache until that authority expires, is revoked, or changes:

```bash
s-gw secret add-1password \
  --name github-prod \
  --type api-token \
  --ref 'op://Example/GitHub/credential' \
  --inject-env GITHUB_TOKEN \
  --allow-command "$(command -v gh)" \
  --verify
```

For interactive desktop users, the first approved reusable use may still require the normal 1Password app/CLI unlock. Later matching uses stay in s-gw until the authority ends or changes. For team automation, set `OP_SERVICE_ACCOUNT_TOKEN` in the environment used by the local s-gw service.

## Operational Recovery

If the machine sleeps or a command is killed mid-run, the in-flight request can be left in an `executing` state. s-gw reaps these automatically a few minutes after the runner goes silent, so the store self-heals without intervention. An operator who wants to clear them immediately can:

```bash
s-gw requests                       # inspect request states
s-gw requests --recover             # fail every stranded execution now
s-gw requests --recover REQUEST_ID  # fail one specific stranded execution
```

The native app and browser console expose the same action on a stuck request. Recovery only moves a stranded execution to `failed`; it never reveals a secret or re-runs the command. Retrying means creating a fresh request that goes through approval again.

## OS Support

| OS | Current status | Unlock provider | Notes |
| --- | --- | --- | --- |
| macOS arm64 | Primary development platform | Native Swift helper using Security.framework | Native app, menu helper, and Keychain path are covered by local tests. |
| macOS Intel | Build-from-source candidate | Native Swift helper using Security.framework | Expected to work when built on Intel macOS with Node >= 20 and Swift toolchain, but not yet QA-tested here. |
| Linux x64 | Unsigned desktop preview | Secret Service through trusted `secret-tool`; explicit environment fallback | Native-rendered Rust desktop app, systemd user service, and browser backup; the keyring must be unlocked in the user session. |
| Linux arm64 | npm preview | Secret Service through trusted `secret-tool`; explicit environment fallback | systemd user service and browser backup; no native desktop installer is built yet. |
| Windows 10/11 x64 | Unsigned desktop preview | Windows Credential Manager helper | Native-rendered Rust desktop app and tray with an explicit browser backup. Needs Windows QA and Authenticode signing before supported distribution. |

The current preview is developed primarily on macOS with the native Keychain helper. Windows and Linux x64 desktop installers must be built and tested on their target CI runners and remain unsigned preview artifacts. A localhost address appears only when the separate browser backup is active; it is an intentional loopback boundary, not a remote deployment requirement.

## Coding Tool Support

| Tool | Current status | Integration path | Config doc |
| --- | --- | --- | --- |
| Codex CLI / IDE extension | Supported | Local plugin manifest or stdio MCP config | `~/.codex/config.toml` or plugin `.mcp.json` |
| Claude Code | Supported | Local stdio MCP server | `claude mcp add --transport stdio ...` or `.mcp.json` |
| Cursor | Supported | Local MCP server config | `~/.cursor/mcp.json` |
| OpenClaw | Profiled | Local MCP server config | `~/.openclaw/openclaw.json` |
| ZeptoClaw | Profiled | Manual local MCP registration | `~/.zeptoclaw/config.json` or `.mcp.json` |
| Hermes Agent | Profiled | Local MCP server config | `~/.hermes/config.yaml` |
| Windsurf | Profiled | Existing local MCP config only | `~/.codeium/windsurf/mcp_config.json` or `mcp.json` |
| Gemini CLI | Supported | Local MCP server config | `~/.gemini/settings.json` |
| GitHub Copilot CLI | Supported | Local MCP server config | `~/.copilot/mcp-config.json`, `.github/mcp.json`, or `.mcp.json` |
| OpenHands | Profiled | Local MCP server config plus optional hooks | `~/.openhands/mcp.json`, `~/.openhands/hooks.json` |
| Antigravity | Profiled | Local MCP server config plus global hooks | `~/.gemini/config/mcp_config.json`, `./.agents/mcp_config.json`, `~/.gemini/config/hooks.json` |
| OpenCode | Supported | Managed user/config-directory JSONC MCP entry and user skill; plugin hook surface profiled | `~/.config/opencode/opencode.json`, `.jsonc` variant, or `$OPENCODE_CONFIG_DIR` |
| OmniGent | Planned/profiled | Custom policy bridge, not normal MCP | `$OMNIGENT_CONFIG_HOME/config.yaml` or `~/.omnigent/config.yaml` |
| VS Code + GitHub Copilot Agent Mode | Supported | Managed default user-profile stdio MCP server and personal skill | Default profile `mcp.json`; `.vscode/mcp.json` for explicit project scope |
| Zed, JetBrains, other MCP clients | Not yet profiled | Likely possible through stdio MCP | Add after hands-on testing and docs. |

Supported means s-gw has a documented standard MCP stdio path. Profiled means `s-gw agent list` and, when applicable, `s-gw agent mcp-snippet <agent>` know the likely local surfaces, but a hands-on client smoke test is still required before claiming full compatibility. Planned/profiled entries describe known integration shapes without emitting a normal MCP snippet. Automated end-to-end coverage uses the official MCP SDK client rather than every individual IDE UI.

## Upgrade

The CLI and local console cache ordinary successful responses from the public `sgateway/s-gw` GitHub Releases feed for six hours. Drafts, prereleases, and incomplete asset uploads are ignored by the automatic update channel. If GitHub's unauthenticated Releases API is rate-limited, clients fall back to the repository's public Atom release feed; the macOS app then checks the deterministic package and checksum URLs before offering an upgrade. The CLI prints a notice in interactive terminals and supports `s-gw update check`, the local console shows an update banner, and the Windows tray helper shows a notification plus a release link. The login-started macOS menu helper checks immediately and every 15 minutes, while the main app performs one startup check and supports manual checks. Both otherwise reuse the six-hour release-feed cache, so the helper's poll does not force a GitHub request or create a new update record each time. A failed request does not advance that timestamp, so the helper retries on its next poll. The main app persists the available release and its banner across restarts in a locked, atomic state file shared with the helper. The menu helper is the only automatic macOS-alert sender: it first confirms that macOS alerts are enabled, reserves a queue attempt, and records an accepted request as a bounded attempt—not proof that macOS displayed it. It retries an unacknowledged update after one day and then one week, stopping after three accepted queue attempts. Dismissing the app banner or opening the notification acknowledges that version; **Notify Again** in the app's Updates settings deliberately starts a new bounded reminder sequence.

The release workflow runs the full verification suite, then builds the scoped package, legacy bridge, existing release installers, `SHA256SUMS.txt`, and per-file `.sha256` assets. It refuses to upload an update package whose identity or checksum cannot be verified, uploads only to a draft release, verifies every remote asset, and makes the release public afterward. A self-contained macOS app verifies that the release includes the matching DMG and checksum, then opens the release page. Download the DMG, quit s-gw, replace the copy in Applications, and reopen it. On first launch after the version or bundle location changes, the app restarts any running console and menu-bar LaunchAgents so they use the new bundled runtime. npm installs retain the verified tarball update flow. The original `0.1.0` app can take the legacy bridge on its next update check; once that fixed app is installed, later releases migrate it to the scoped package automatically. The Windows and Linux desktop previews do not have a published installer update channel yet; use the npm update path or install a newly verified preview build. Update checks fail quietly when GitHub is unavailable and never block local credential operations.

For an npm installation, review the update plan, then install it:

```bash
s-gw update plan
s-gw update install --dry-run
s-gw update install
s-gw setup
```

Use `--package PATH_OR_SPEC` with `plan` or `install` for a verified local tarball or a specific npm version. The installer checks the target package metadata before changing anything. If the legacy unscoped `s-gw` package is installed, it creates and verifies a temporary local rollback tarball, stops the running surfaces, removes only that legacy package, and then installs `@s-gw/s-gw`. A failed migration restores and verifies that rollback before restarting previously running surfaces. If automatic rollback fails, the error retains commands pointing to the saved local tarball; it never suggests the unpublished `s-gw@0.1.0` registry package. If the existing data directory disappears, services stay stopped and setup is withheld until the user restores the backup.

If the original `0.1.0` app cannot reach a release containing the legacy bridge, bootstrap that one upgrade with the current scoped CLI without installing it over the old command first:

```bash
npx --yes --package @s-gw/s-gw@latest s-gw update plan
npx --yes --package @s-gw/s-gw@latest s-gw update install
s-gw setup
```

The update path never removes `~/.s-gw`, the encrypted ledger, or the operating-system credential-store item. `s-gw setup` refreshes service and agent configuration after the package location changes.

For an offline npm upgrade, verify the downloaded `s-gw-VERSION.tgz` with either checksum asset from the matching GitHub release, then pass its path with `--package`. For the macOS app, verify the matching DMG checksum and replace the bundle in Applications.

## Uninstall

Disconnect integrations while the CLI is still available:

```bash
s-gw agent uninstall
```

On macOS, remove both desktop services:

```bash
s-gw menubar uninstall
s-gw service uninstall
```

On Linux, remove the systemd user service:

```bash
s-gw service uninstall
```

On Windows, stop the local client and helper:

```powershell
s-gw stop
```

Remove the Windows or Linux desktop preview through the operating-system application manager. Removing the app does not remove the encrypted ledger or recovery checkpoints.

Remove local unlock material before uninstalling the package:

```bash
s-gw unlock keychain delete
```

Move `s-gw.app` from Applications to Trash, then remove the npm package:

```bash
npm uninstall -g @s-gw/s-gw
```

The encrypted ledger and recovery checkpoints are preserved by default. Remove
both only when you deliberately want to discard local s-gw state:

```bash
rm -rf ~/.s-gw ~/.s-gw-recovery
```

## Packaging Checklist

Before publishing a build:

```bash
npm run verify
npm run validate:npm-package
npm pack
```

For macOS production packages, also verify:

- native helper exists at `dist/native/darwin-arm64/s-gw-keychain-helper`;
- metadata-only Keychain inspector exists at `dist/native/darwin-arm64/s-gw-keychain-inspector`;
- Rust core exists at `dist/native/darwin-arm64/s-gw-core`;
- all five native executables report `arm64` through `lipo -verify_arch`;
- native macOS app exists at `dist/s-gw.app`;
- `s-gw unlock status` reports `provider: "native-helper"`;
- real Keychain + MCP e2e passes with no `SGW_MASTER_PASSPHRASE`;
- `s-gw app open` launches the native app and shows the Overview window;
- `s-gw console --no-open` serves the local UI and the console HTTP e2e test passes;
- `s-gw doctor` finds the installed CLI, MCP server, native Keychain helper, and menu-bar app bundle;
- `s-gw service install --start` loads the console LaunchAgent;
- `s-gw menubar open` launches the menu-bar helper and sees pending requests;
- macOS installers are signed and notarized, or explicitly documented as unsigned with the required Gatekeeper override;
- install/uninstall leaves no raw secrets in logs or shell history.

For Windows desktop preview packages, also verify:

- `npm run check:desktop-app`, `npm run test:desktop-app`, and `npm run build:desktop-app` pass on Windows x64;
- the NSIS installer performs a per-user install and the installed `s-gw-desktop.exe` opens without host Node.js or npm;
- the app rejects a loopback service whose instance identity does not match the local CLI;
- close hides the main window, tray open restores it, and **Open browser backup** uses the default browser;
- Windows scripts exist under `dist/windows`;
- `s-gw unlock keychain set --value-stdin` stores unlock material through Credential Manager;
- `s-gw app open` opens the native-rendered app without starting a console or browser;
- `s-gw app open --browser` opens the same local UI without starting the native executable;
- `s-gw start --no-open-app --no-menubar` starts a healthy headless console, and `s-gw stop` stops it;
- `s-gw helper open` creates a tray icon and sees pending requests;
- a synthetic Credential Manager secret stays local, cannot execute before approval, and is tokenized in returned output after approval;
- helper approve/deny actions use the CLI and do not require the console API token;
- installer/startup registration does not log raw secrets or command stdin.

For Linux desktop preview packages, also verify:

- `npm run check:desktop-app`, `npm run test:desktop-app`, and `npm run build:desktop-app` pass on Linux x64;
- the Debian package resolves its native graphics, tray, and `libsecret-tools` dependencies on a clean supported desktop;
- the installed `/usr/bin/s-gw-desktop` opens without host Node.js or npm and refuses an unrelated loopback service;
- an unlocked Secret Service keyring supports setup, restart, and a full approval/execution flow;
- `s-gw app open --browser` remains usable after the native window is closed;
- install and uninstall leave the encrypted ledger and recovery checkpoints untouched unless the user explicitly removes them.

## What The Package Contains

The public npm package contains:

- `s-gw` CLI and `s-gw-mcp` stdio MCP server;
- compiled TypeScript under `dist`;
- compiled Rust execution core at `dist/native/darwin-arm64/s-gw-core`;
- native macOS Keychain helper at `dist/native/darwin-arm64/s-gw-keychain-helper`;
- metadata-only macOS Keychain inspector at `dist/native/darwin-arm64/s-gw-keychain-inspector`;
- native macOS management app at `dist/s-gw.app`;
- native macOS menu-bar helper app at `dist/s-gw Menu Bar.app`;
- local console HTML/CSS/JS assets under `docs/ui`;
- integration docs and agent profile docs;

Native executable paths are scoped by platform and architecture. A source build writes its runner and helper under `dist/native/<platform>-<architecture>/`; automatic execution ignores binaries for other targets and uses the TypeScript path when no matching core exists. The package intentionally does not contain native application source files, source maps, credentials, user policy files, npm build caches, SwiftPM `.build` caches, or any pre-seeded Keychain material.

## Reference Docs

- OpenAI Docs MCP quickstart covers Codex, VS Code, Cursor, and Claude Code MCP setup patterns: https://developers.openai.com/learn/docs-mcp
- Claude Code MCP docs cover stdio servers, scopes, and `.mcp.json`: https://code.claude.com/docs/en/mcp
- VS Code MCP configuration reference covers `.vscode/mcp.json`, stdio fields, and Agent Mode commands: https://code.visualstudio.com/docs/agents/reference/mcp-configuration
- OpenCode MCP docs cover local MCP server configuration: https://thdxr.dev.opencode.ai/docs/mcp-servers/
- DefenseClaw connector docs are one source for agent hook, plugin, and policy surfaces: https://github.com/cisco-ai-defense/defenseclaw/tree/main/docs-site/content/docs/connectors
