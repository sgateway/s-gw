# s-gw Documentation

## Start Here

- [Quick start](quickstart.md): the recommended npm installation for macOS, Windows, and Linux, plus the disposable trust-loop demo.
- [macOS app install](deployment.md#macos-app-apple-silicon): self-contained Apple Silicon desktop alternative.
- [Architecture](architecture.md): components, data flow, and local process boundaries.
- [Threat model](threat-model.md): intended guarantees, attacker assumptions, and non-goals.
- [Deployment](deployment.md): platform support, setup, packaging, upgrade, and uninstall.

## Integrations

- [Agent integrations](integrations.md): Codex, Claude Code, Cursor, OpenCode, and VS Code configuration.
- [Agent profiles](agents.md): known clients, aliases, config paths, and compatibility status.
- [macOS Keychain, Linux Secret Service, and Windows Credential Manager](keychain.md): operating system credential-store handles.
- [1Password](onepassword.md): optional `op://` reference-backed handles.
- [Protected browser enrollment](browser-enrollment.md): experimental, off by default; capture a credential a page shows straight into s-gw through a Chrome or Ego Lite extension on macOS.

## Security Details

- [Secret detection](detection.md): local credential-pattern scanning and tokenization.
- [Security policy](../SECURITY.md): private vulnerability reporting.
- [Third-party notices](ui/THIRD_PARTY_NOTICES.md): bundled code, artwork, and licenses.

The native app and local console expose the same local store and CLI behavior. Documentation should describe supported behavior rather than a specific UI layout unless the distinction matters.

- [Anthropic sandbox and owned connections](anthropic-sandbox.md)
