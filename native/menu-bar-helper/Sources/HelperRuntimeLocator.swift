import Foundation

struct HelperRuntimePaths: Equatable, Sendable {
  let repoRoot: String
  let cliPath: String
  let nodePath: String
}

// Finds the CLI and node the helper should run. Launched as a login item the
// helper gets cwd "/" and launchd's bare PATH, so guessing from cwd or relying
// on `env node` leaves it unable to read status at all.
struct HelperRuntimeLocator {
  var fileExists: (String) -> Bool = { FileManager.default.isReadableFile(atPath: $0) }
  var isExecutable: (String) -> Bool = { FileManager.default.isExecutableFile(atPath: $0) }

  static let nodeCandidates = ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"]

  func resolve(bundleURL: URL, cwd: String, env: [String: String]) -> HelperRuntimePaths {
    let runtime = bundledRuntime(bundleURL: bundleURL)

    let root: String
    if let configured = nonEmpty(env["SGW_REPO_ROOT"]) {
      root = configured
    } else if let runtime {
      root = runtime.repoRoot
    } else {
      root = packageRoot(bundleURL: bundleURL) ?? cwd
    }

    let cli: String
    if let configured = nonEmpty(env["SGW_CLI_PATH"]) {
      cli = configured
    } else if nonEmpty(env["SGW_REPO_ROOT"]) == nil, let runtime {
      cli = runtime.cliPath
    } else {
      cli = URL(fileURLWithPath: root).appendingPathComponent("dist/cli.js").path
    }

    return HelperRuntimePaths(repoRoot: root, cliPath: cli, nodePath: node(env: env, runtime: runtime))
  }

  // The self-contained s-gw.app ships node and the npm package under
  // Contents/Resources/s-gw-runtime. The helper is either that app's login item
  // (Contents/Library/LoginItems/s-gw Menu Bar.app) or carries the runtime itself.
  private func bundledRuntime(bundleURL: URL) -> HelperRuntimePaths? {
    let hostContents = bundleURL
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
    let candidates = [
      bundleURL.appendingPathComponent("Contents/Resources/s-gw-runtime"),
      hostContents.appendingPathComponent("Resources/s-gw-runtime")
    ]

    for runtimeDir in candidates {
      let packageDir = runtimeDir.appendingPathComponent("package")
      let cli = packageDir.appendingPathComponent("dist/cli.js").path
      let node = runtimeDir.appendingPathComponent("node/bin/node").path
      if fileExists(cli) && isExecutable(node) {
        return HelperRuntimePaths(repoRoot: packageDir.path, cliPath: cli, nodePath: node)
      }
    }
    return nil
  }

  // npm package and dev checkout: <root>/dist/s-gw Menu Bar.app next to <root>/dist/cli.js.
  private func packageRoot(bundleURL: URL) -> String? {
    let root = bundleURL.deletingLastPathComponent().deletingLastPathComponent()
    return fileExists(root.appendingPathComponent("dist/cli.js").path) ? root.path : nil
  }

  private func node(env: [String: String], runtime: HelperRuntimePaths?) -> String {
    if let configured = nonEmpty(env["SGW_NODE_PATH"]) { return configured }
    if let runtime { return runtime.nodePath }
    for candidate in Self.nodeCandidates where isExecutable(candidate) {
      return candidate
    }
    return "/usr/bin/env"
  }

  private func nonEmpty(_ value: String?) -> String? {
    guard let value, !value.isEmpty else { return nil }
    return value
  }
}
