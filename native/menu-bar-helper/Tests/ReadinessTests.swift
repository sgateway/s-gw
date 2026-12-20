import Foundation

// Compiled with only Sources/HelperReadiness.swift, so it runs on machines
// without the SwiftUI macro plugin.

private func check(_ cond: Bool, _ message: String) {
  if cond { return }
  FileHandle.standardError.write(Data(("FAIL: " + message + "\n").utf8))
  exit(1)
}

private func decode(_ json: String) -> StatusPayload? {
  try? JSONDecoder().decode(StatusPayload.self, from: Data(json.utf8))
}

private func summary(
  daemon: Bool = true,
  failed: Bool = false,
  source: String = "macos-keychain",
  ready: Bool?,
  blockers: [String] = [],
  pending: Int = 0
) -> HelperReadinessSummary {
  HelperReadinessSummary(
    daemonRunning: daemon,
    statusCheckFailed: failed,
    unlockSource: source,
    storeReady: ready,
    blockers: blockers,
    pendingCount: pending
  )
}

@main
struct ReadinessTests {
  static func main() {
    decodingTests()
    readyTest()
    notReadyTest()
    failedStatusTest()
    pendingTest()
    oldPayloadTest()
    offlineTest()

    print("ALL_READINESS_TESTS_OK")
  }

  static func decodingTests() {
    let current = decode("""
    {"storePath":"/tmp/x/store.json","unlock":{"activeSource":"macos-keychain"},"ready":true,
     "readiness":{"ok":true,"summary":"s-gw is ready to store and redeem secrets.","blockers":[]},
     "launchAgents":{"console":{"loaded":true},"menuBar":{"loaded":true}}}
    """)
    check(current != nil, "current status payload should decode")
    check(current?.ready == true, "ready should be read from the status payload")
    check(current?.readiness?.blockers == [], "empty blockers should decode")

    let blocked = decode("""
    {"unlock":{"activeSource":"none"},"ready":false,
     "readiness":{"ok":false,"summary":"s-gw is not ready yet.","blockers":["No local unlock material. Run `s-gw setup`."]}}
    """)
    check(blocked?.ready == false, "ready false should decode")
    check(blocked?.readiness?.blockers?.first == "No local unlock material. Run `s-gw setup`.", "first blocker should decode")

    let old = decode("""
    {"storePath":"/tmp/x/store.json","unlock":{"activeSource":"macos-keychain"}}
    """)
    check(old != nil, "old payload without ready should still decode")
    check(old?.ready == nil, "old payload should leave ready unset")
    check(old?.readiness == nil, "old payload should leave readiness unset")

    let partial = decode("""
    {"unlock":{"activeSource":"env"},"ready":true,"readiness":{"ok":true}}
    """)
    check(partial?.ready == true, "readiness without blockers should decode")
    check(partial?.readiness?.blockers == nil, "missing blockers should be nil")

    check(decode("{\"ready\":true}") == nil, "payload without unlock is not usable")
  }

  static func readyTest() {
    let s = summary(ready: true)
    check(s.statusText == "Ready", "ready pill, got \(s.statusText)")
    check(s.tone == .ready, "ready pill should be green")
    check(s.headerDetail == "Credential store unlocked", "ready header, got \(s.headerDetail)")
    check(s.storeDetail == "Unlocked", "ready store badge, got \(s.storeDetail)")
    check(s.storeCaption == "macOS Keychain", "ready store source, got \(String(describing: s.storeCaption))")
    check(s.storeReady && !s.storeNeutral, "ready store badge should be a green check")
    check(s.storeAlert == nil, "ready state shows no alert")

    let env = summary(source: "env", ready: true)
    check(env.storeCaption == "Environment variable", "env source label, got \(String(describing: env.storeCaption))")
  }

  static func notReadyTest() {
    let blocker = "No local unlock material. Run `s-gw setup`."
    let s = summary(source: "none", ready: false, blockers: ["  ", blocker, "second"])
    check(s.statusText == "Not ready", "not ready pill, got \(s.statusText)")
    check(s.tone == .attention, "not ready pill should be orange")
    check(s.headerDetail == blocker, "header should show the first blocker, got \(s.headerDetail)")
    check(s.storeDetail == "Not ready", "not ready store badge, got \(s.storeDetail)")
    check(!s.storeReady, "not ready store badge must not be a check")
    check(s.storeAlert?.title == blocker, "alert should show the first blocker")
    check(s.storeAlert?.detail.contains("Run Setup") == true, "alert should keep the setup guidance")

    let pendingToo = summary(ready: false, blockers: [blocker], pending: 2)
    check(pendingToo.statusText == "Not ready", "not ready outranks pending, got \(pendingToo.statusText)")

    let noBlockers = summary(ready: false)
    check(noBlockers.headerDetail == HelperReadinessSummary.notReadyFallback, "fallback header when no blockers")
  }

  static func failedStatusTest() {
    // A failed refresh keeps the last cached payload around, which may say ready.
    let s = summary(failed: true, ready: true)
    check(s.statusText == "Unavailable", "failed status pill, got \(s.statusText)")
    check(s.tone == .attention, "failed status pill should be orange")
    check(s.headerDetail == "Status check failed", "failed status header, got \(s.headerDetail)")
    check(s.storeDetail == "Status check failed", "failed status badge, got \(s.storeDetail)")
    check(!s.storeReady && s.storeCaption == nil, "failed status never shows the store as unlocked")
    check(s.storeAlert?.title == "Status check failed", "failed status alert")

    let noPayload = summary(failed: true, source: "unknown", ready: nil)
    check(noPayload.statusText == "Unavailable", "no payload pill, got \(noPayload.statusText)")
    check(noPayload.headerDetail == "Status check failed", "no payload header, got \(noPayload.headerDetail)")
  }

  static func pendingTest() {
    let s = summary(ready: true, pending: 1)
    check(s.statusText == "Pending", "pending pill, got \(s.statusText)")
    check(s.tone == .attention, "pending pill should be orange")
    check(s.headerDetail == "Approval needs review", "pending header, got \(s.headerDetail)")
    check(s.storeDetail == "Unlocked", "pending keeps the store badge, got \(s.storeDetail)")

    let oldPending = summary(ready: nil, pending: 1)
    check(oldPending.statusText == "Pending", "old CLI pending pill, got \(oldPending.statusText)")
  }

  static func oldPayloadTest() {
    let s = summary(ready: nil)
    check(s.statusText == "Unverified", "old CLI pill unchanged, got \(s.statusText)")
    check(s.tone == .unknown, "old CLI pill stays neutral")
    check(s.headerDetail == "Store readiness unknown", "old CLI header unchanged, got \(s.headerDetail)")
    check(s.storeDetail == "Source reported; age unknown", "old CLI badge unchanged, got \(s.storeDetail)")
    check(s.storeReady && s.storeNeutral && s.storeAlert == nil, "old CLI badge stays neutral without alert")

    let none = summary(source: "none", ready: nil)
    check(none.statusText == "Unavailable", "old CLI with no source, got \(none.statusText)")
    check(none.headerDetail == "No unlock source reported", "old CLI no source header, got \(none.headerDetail)")
    check(none.storeAlert != nil, "old CLI with no source keeps the alert")
  }

  static func offlineTest() {
    let s = summary(daemon: false, ready: true)
    check(s.statusText == "Offline", "offline pill, got \(s.statusText)")
    check(s.tone == .offline, "offline pill should be red")
    check(s.headerDetail == "Local daemon offline", "offline header, got \(s.headerDetail)")
  }
}
