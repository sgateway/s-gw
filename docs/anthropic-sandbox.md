# Anthropic sandbox and owned connections

Use the opt-in mode to let s-gw initiate approved credential-backed operations outside an agent's sandbox:

```sh
s-gw guard doctor --sandbox anthropic
s-gw run codex --sandbox anthropic --cwd /path/to/project -- exec "your task"
s-gw run claude-code --sandbox anthropic --cwd /path/to/project
```

The existing builtin guard is still the default. macOS and Linux use Anthropic sandbox-runtime 0.0.50. Linux needs bubblewrap, socat, ripgrep, and a writable delegated cgroup v2. The pinned runtime has no native Windows backend; the existing Windows app, CLI, SSH, and integrations remain supported.

On Ubuntu, AppArmor can keep the sandbox from starting, because bubblewrap and the runtime's seccomp helper both need user namespaces that carry capabilities:

- Ubuntu 24.04 and later: set `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- Ubuntu 26.04: bubblewrap also has its own profile, `bwrap-userns-restrict`. While it is loaded the launch ends with `apply-seccomp: write /proc/self/setgroups ... Permission denied`. `sudo apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict` unloads it until AppArmor reloads its profiles.

Both settings loosen a host-wide protection, so apply them only where that is acceptable.

## Credential-backed actions

The sandbox MCP connection exposes handle metadata, HTTPS requests, SSH requests, SSH uploads, and approved execution. It does not expose scanning, raw secret reads, or generic credential-bearing commands. Ordinary MCP retains its existing tools.

For HTTPS, allow the exact destination and the owned executor on an existing handle through the trusted operator CLI:

```sh
s-gw secret allow-command HANDLE --command s-gw:https-request
s-gw secret allow-destination HANDLE --destination api.example.com
```

Use `sgw_request_http` with the handle, full HTTPS URL, method, headers, optional body, and bearer, named-header, or basic authentication. s-gw displays that exact operation for local approval, opens the TLS connection to the service, attaches the credential, and returns a sanitized response. Redirects, credential echoing, response token fields, and ambiguous request headers are restricted. It does not terminate the agent's TLS connections or mint certificates.

Lab endpoints with a self-signed certificate can be reached without weakening ordinary trust. Pass `pinSha256` to `sgw_request_http`, or `--pin-sha256` to `s-gw request http HANDLE --url URL`, and s-gw trusts that one certificate for that request only: it completes the TLS handshake, compares the certificate's SHA-256 fingerprint, and writes no header or credential unless it matches. A pinned request skips the CA chain and hostname checks, so the pin is the whole trust decision; the approval screen marks the request as pinned and shows the full fingerprint, and the pin is part of the exact request that a grant or policy matches. Requests without a pin keep normal certificate verification. Redirects are never followed, pinned or not.

Narrow a handle with path and pin allowlists through the trusted operator CLI (or `--allow-path` and `--allow-pin` when adding the handle):

```sh
s-gw secret allow-path HANDLE --path /api/v1
s-gw secret allow-pin HANDLE --sha256 HEX_FINGERPRINT
```

A path rule matches that path and everything below it on a segment boundary. s-gw checks the path it will actually send, after dot segments are resolved, and refuses encoded slashes, backslashes, dots and percent signs in the path when a handle limits paths. Rules themselves must be absolute and free of dot segments, encoding, query and fragment. When a handle lists pins, a pinned request must use one of them; unpinned requests are unaffected. Both limits are checked again at execution time. For a pinned request s-gw also rechecks the live handle and request authorization after the verified TLS connection is ready and only then releases the credential and writes the request, so a policy change or revocation during a slow handshake stops the send. Flags that narrow access (`--pin-sha256`, `--allow-path`, `--allow-pin`) fail when given without a value instead of being ignored.

Use `sgw_request_ssh_session` for a bounded remote command or `sgw_request_ssh_transfer` for an upload. Approved files are hashed and copied into protected storage before connecting. A named pipe is approved by path and destination; its bytes are produced during execution. There is no added upload size limit. Credential paths and explicit read denies cannot be uploaded. These sandbox operations use individual connections with revocation monitoring. Ordinary SSH keeps its existing session behavior.

## Approval stays outside the sandbox

Approval decisions are made by the person, not by the agent that asked for them. Under this mode the agent process cannot open TCP connections to loopback ports other than the s-gw broker, so it cannot reach the local console listener. It also cannot read or write the s-gw home, so the CLI and direct file access cannot change requests, grants or policies from inside the sandbox. Pending requests stay pending until someone approves them from the native app, the console or a terminal outside the sandbox.

An agent launched without this mode runs with the same operating-system account as the console and the store. s-gw cannot tell that agent apart from the person at the keyboard, so use this mode when an agent must not be able to approve its own requests.

## Explicit policy controls

- `--allow-host HOST` adds an agent network destination. `--strict-egress` removes the default agent provider allowlist, so needed login/model hosts must be explicitly allowed.
- `--allow-write PATH` adds a writable path. `--deny-read PATH` restricts a path or supported glob.
- Saved agent login files remain readable by default. `--deny-agent-auth` blocks known login files and disables Keychain access.
- macOS `--allow-agent-keychain` allows read access to only the encrypted login Keychain database for agents that use native authentication. That database contains more than agent credentials. Keychain services still authorize item access, writes and sibling databases remain blocked, and explicit read denies win.

The mode cannot protect credentials already embedded in prompts or returned by unrelated tools. Agent login is a separate credential boundary. A service or database needs an owned protocol executor before sandboxed agents can use its credential; HTTPS covers HTTP APIs, and SSH covers approved commands/uploads. There is no arbitrary database driver in this release.

## Validation

`npm run test:anthropic-e2e` installs a fresh packed package into a disposable home and exercises ordinary MCP compatibility, confinement, approval, HTTPS authentication, SSH authentication, output sanitization, and cleanup. `--real-agent codex` uses a native Codex session. Synthetic credentials and test homes are isolated from the live store.
