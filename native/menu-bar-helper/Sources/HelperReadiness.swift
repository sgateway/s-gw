import Foundation

// Kept Foundation-only so the readiness wording can be compiled and tested
// without SwiftUI (Command Line Tools ship no SwiftUI macro plugin).

struct UnlockStatus: Decodable, Hashable, Sendable {
  let activeSource: String
}

struct LaunchAgentStatus: Decodable, Hashable, Sendable {
  let loaded: Bool
}

struct LaunchAgents: Decodable, Hashable, Sendable {
  let console: LaunchAgentStatus
}

struct StatusReadiness: Decodable, Hashable, Sendable {
  let blockers: [String]?
}

struct StatusPayload: Decodable, Hashable, Sendable {
  let storePath: String?
  let unlock: UnlockStatus
  let launchAgents: LaunchAgents?
  // Optional on purpose: older CLIs never sent these, and the helper must keep
  // decoding their status output.
  var ready: Bool? = nil
  var readiness: StatusReadiness? = nil
  // Only sent when console pairing is on.
  var consolePairing: Bool? = nil
}

enum HelperReadinessTone: Equatable, Sendable {
  case ready
  case attention
  case offline
  case unknown
}

struct HelperReadinessAlert: Equatable, Sendable {
  let title: String
  let detail: String
}

struct HelperReadinessSummary: Equatable, Sendable {
  let statusText: String
  let headerDetail: String
  let tone: HelperReadinessTone
  let storeDetail: String
  let storeCaption: String?
  let storeReady: Bool
  let storeNeutral: Bool
  let storeAlert: HelperReadinessAlert?

  static let notReadyFallback = "s-gw is not ready yet."
  static let setupGuidance = "Open s-gw and choose Run Setup, or run `s-gw setup`."

  init(
    daemonRunning: Bool,
    statusCheckFailed: Bool,
    unlockSource: String,
    storeReady reportedReady: Bool?,
    blockers: [String],
    pendingCount: Int
  ) {
    let configured = helperUnlockSourceConfigured(unlockSource)
    let firstBlocker = blockers
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .first { !$0.isEmpty } ?? Self.notReadyFallback

    // Credential store badge and alert first: they ignore the daemon state.
    if statusCheckFailed {
      storeDetail = "Status check failed"
      storeCaption = nil
      storeReady = false
      storeNeutral = false
      storeAlert = HelperReadinessAlert(
        title: "Status check failed",
        detail: "Refresh status or open Settings to check the unlock source."
      )
    } else if reportedReady == true {
      storeDetail = "Unlocked"
      storeCaption = helperUnlockSourceLabel(unlockSource)
      storeReady = true
      storeNeutral = false
      storeAlert = nil
    } else if reportedReady == false {
      storeDetail = "Not ready"
      storeCaption = nil
      storeReady = false
      storeNeutral = false
      storeAlert = HelperReadinessAlert(title: firstBlocker, detail: Self.setupGuidance)
    } else {
      // Older CLI without `ready`: same wording as before.
      storeCaption = nil
      storeReady = configured
      storeNeutral = configured
      if unlockSource == "none" {
        storeDetail = "No unlock source reported"
      } else if configured {
        storeDetail = "Source reported; age unknown"
      } else {
        storeDetail = "Status unavailable"
      }
      storeAlert = configured ? nil : HelperReadinessAlert(
        title: storeDetail,
        detail: "Refresh status or open Settings to check the unlock source."
      )
    }

    if !daemonRunning {
      statusText = "Offline"
      headerDetail = "Local daemon offline"
      tone = .offline
      return
    }

    if statusCheckFailed {
      statusText = "Unavailable"
      headerDetail = "Status check failed"
      tone = .attention
      return
    }

    if reportedReady == false {
      statusText = "Not ready"
      headerDetail = firstBlocker
      tone = .attention
      return
    }

    if reportedReady == nil && !configured {
      statusText = "Unavailable"
      headerDetail = storeDetail
      tone = .attention
      return
    }

    if pendingCount > 0 {
      statusText = "Pending"
      headerDetail = "Approval needs review"
      tone = .attention
      return
    }

    if reportedReady == true {
      statusText = "Ready"
      headerDetail = "Credential store unlocked"
      tone = .ready
      return
    }

    statusText = "Unverified"
    headerDetail = "Store readiness unknown"
    tone = .unknown
  }
}

func helperUnlockSourceConfigured(_ source: String) -> Bool {
  switch source {
  case "env", "macos-keychain", "linux-secret-service", "windows-credential-manager": return true
  default: return false
  }
}

func helperUnlockSourceLabel(_ source: String) -> String {
  switch source {
  case "macos-keychain": return "macOS Keychain"
  case "env": return "Environment variable"
  case "linux-secret-service": return "Secret Service"
  case "windows-credential-manager": return "Credential Manager"
  case "none", "unknown", "": return "Source not reported"
  default: return source
  }
}
