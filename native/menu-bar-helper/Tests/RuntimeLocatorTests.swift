import Foundation

// Builds the on-disk layouts the packager produces and checks which CLI and
// node the helper picks for each. Compiled with only HelperRuntimeLocator.swift.

nonisolated(unsafe) private var failures = 0

private func check(_ name: String, _ actual: String, _ expected: String) {
  if actual != expected {
    failures += 1
    FileHandle.standardError.write(Data("FAIL \(name): got \(actual), expected \(expected)\n".utf8))
  }
}

private var fm: FileManager { .default }

private func touch(_ path: String, executable: Bool = false) {
  try? fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
  fm.createFile(atPath: path, contents: Data("x".utf8), attributes: [.posixPermissions: executable ? 0o755 : 0o644])
}

private func makeDir(_ path: String) {
  try? fm.createDirectory(atPath: path, withIntermediateDirectories: true)
}

@main
struct RuntimeLocatorTests {
  static func main() {
    let base = fm.temporaryDirectory.appendingPathComponent("sgw-locator-\(UUID().uuidString)").path
    defer { try? fm.removeItem(atPath: base) }
    let locator = HelperRuntimeLocator()
    let noSystemNode = HelperRuntimeLocator(
      isExecutable: { path in
        !HelperRuntimeLocator.nodeCandidates.contains(path) && fm.isExecutableFile(atPath: path)
      }
    )

    // Self-contained s-gw.app: helper is a login item, launched with cwd "/" and no SGW_* env.
    let app = "\(base)/Applications/s-gw.app"
    let runtime = "\(app)/Contents/Resources/s-gw-runtime"
    let loginItem = "\(app)/Contents/Library/LoginItems/s-gw Menu Bar.app"
    touch("\(runtime)/package/dist/cli.js")
    touch("\(runtime)/node/bin/node", executable: true)
    touch("\(runtime)/runtime.json")
    makeDir("\(loginItem)/Contents/MacOS")
    var paths = noSystemNode.resolve(bundleURL: URL(fileURLWithPath: loginItem), cwd: "/", env: [:])
    check("login item cli", paths.cliPath, "\(runtime)/package/dist/cli.js")
    check("login item node", paths.nodePath, "\(runtime)/node/bin/node")
    check("login item root", paths.repoRoot, "\(runtime)/package")

    // Explicit overrides still win inside the app.
    paths = locator.resolve(
      bundleURL: URL(fileURLWithPath: loginItem),
      cwd: "/",
      env: ["SGW_CLI_PATH": "/x/cli.js", "SGW_NODE_PATH": "/x/node", "SGW_REPO_ROOT": "/x"]
    )
    check("override cli", paths.cliPath, "/x/cli.js")
    check("override node", paths.nodePath, "/x/node")
    check("override root", paths.repoRoot, "/x")
    paths = locator.resolve(bundleURL: URL(fileURLWithPath: loginItem), cwd: "/", env: ["SGW_REPO_ROOT": "/y"])
    check("repo root override cli", paths.cliPath, "/y/dist/cli.js")
    check("repo root override keeps bundled node", paths.nodePath, "\(runtime)/node/bin/node")

    // A menu bar app that carries the runtime in its own Resources.
    let standalone = "\(base)/standalone/s-gw Menu Bar.app"
    touch("\(standalone)/Contents/Resources/s-gw-runtime/package/dist/cli.js")
    touch("\(standalone)/Contents/Resources/s-gw-runtime/node/bin/node", executable: true)
    paths = noSystemNode.resolve(bundleURL: URL(fileURLWithPath: standalone), cwd: "/", env: [:])
    check("standalone cli", paths.cliPath, "\(standalone)/Contents/Resources/s-gw-runtime/package/dist/cli.js")
    check("standalone node", paths.nodePath, "\(standalone)/Contents/Resources/s-gw-runtime/node/bin/node")

    // A runtime without an executable node is not usable.
    let broken = "\(base)/broken/s-gw.app"
    touch("\(broken)/Contents/Resources/s-gw-runtime/package/dist/cli.js")
    touch("\(broken)/Contents/Resources/s-gw-runtime/node/bin/node")
    paths = noSystemNode.resolve(
      bundleURL: URL(fileURLWithPath: "\(broken)/Contents/Library/LoginItems/s-gw Menu Bar.app"),
      cwd: "/work",
      env: [:]
    )
    check("broken runtime cli", paths.cliPath, "/work/dist/cli.js")
    check("broken runtime node", paths.nodePath, "/usr/bin/env")

    // npm package (and dev checkout): dist/s-gw Menu Bar.app next to dist/cli.js.
    let pkg = "\(base)/lib/node_modules/s-gw"
    touch("\(pkg)/dist/cli.js")
    makeDir("\(pkg)/dist/s-gw Menu Bar.app/Contents/MacOS")
    makeDir("\(pkg)/dist/s-gw.app/Contents/MacOS")
    paths = noSystemNode.resolve(bundleURL: URL(fileURLWithPath: "\(pkg)/dist/s-gw Menu Bar.app"), cwd: "/", env: [:])
    check("npm cli", paths.cliPath, "\(pkg)/dist/cli.js")
    check("npm root", paths.repoRoot, pkg)
    check("npm node fallback", paths.nodePath, "/usr/bin/env")
    paths = locator.resolve(
      bundleURL: URL(fileURLWithPath: "\(pkg)/dist/s-gw Menu Bar.app"),
      cwd: "/",
      env: ["SGW_NODE_PATH": "/opt/node/bin/node"]
    )
    check("npm node override", paths.nodePath, "/opt/node/bin/node")
    paths = locator.resolve(bundleURL: URL(fileURLWithPath: "\(pkg)/dist/s-gw Menu Bar.app"), cwd: "/", env: [:])
    let systemNode = HelperRuntimeLocator.nodeCandidates.first { fm.isExecutableFile(atPath: $0) } ?? "/usr/bin/env"
    check("npm node prefers a real node", paths.nodePath, systemNode)

    if failures > 0 {
      FileHandle.standardError.write(Data("\(failures) runtime locator checks failed\n".utf8))
      exit(1)
    }
    print("ALL_RUNTIME_LOCATOR_TESTS_OK")
  }
}
