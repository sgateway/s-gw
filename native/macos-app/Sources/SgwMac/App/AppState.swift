import Foundation
import Observation
import SgwUpdateState
import SwiftUI

struct RuntimeStatusRefreshSchedule {
  static let fallbackInterval: TimeInterval = 5 * 60

  let interval: TimeInterval
  private(set) var lastAttempt: Date?

  init(interval: TimeInterval = fallbackInterval) {
    self.interval = interval
  }

  func isDue(at date: Date) -> Bool {
    guard let lastAttempt else { return true }
    return date.timeIntervalSince(lastAttempt) >= interval
  }

  mutating func markAttempt(at date: Date) {
    lastAttempt = date
  }
}

@MainActor
@Observable
final class AppState {
  let cli = CLIRunner()
  let store = StoreReader()
  let activity = CommandActivityStore()
  @ObservationIgnored let updater: any UpdateChecking
  @ObservationIgnored let updateNotice: UpdateNoticeStore

  var selectedPanel: PanelID = .overview
  var commandPalettePresented = false
  var status: StatusPayload?
  var initialStatusResolved = false
  var handles: [HandleSummary] = []
  var requests: [RequestRecord] = []
  var audit: [AuditEvent] = []
  var agents: [AgentProfile] = []
  var approvalSettings = ApprovalSettings.defaultValue
  var approvalGrants: [ApprovalGrantRecord] = []
  var approvalPolicyRules: [ApprovalPolicyRuleRecord] = []
  var isRefreshing = false
  var lastError: String?
  var lastUpdated: Date?
  var credentialSeverityFilter: SecretSeverity?
  var selectedCredentialHandle: String?
  var addSecretSheetOpen = false
  var operationMessage: String?
  // Requests with an approve/deny decision currently in flight. Used to block a
  // double-fire while the CLI round-trip is running, so a second tap on an
  // already-approved request can't race into a misleading "already approved" toast.
  var decidingRequestIds: Set<String> = []
  var availableUpdate: ReleaseInfo?
  var updateState: UpdateState = .idle
  var updateBannerDismissed = false
  var updateRepository: String {
    didSet {
      defaults.set(updateRepository, forKey: UpdateChecker.repositoryDefaultsKey)
    }
  }

  @ObservationIgnored private var refreshTask: Task<Void, Never>?
  @ObservationIgnored private let defaults: UserDefaults
  @ObservationIgnored private let now: () -> Date
  @ObservationIgnored private let updateCheckInterval: TimeInterval
  @ObservationIgnored private var runtimeStatusSchedule: RuntimeStatusRefreshSchedule
  @ObservationIgnored private var runtimeStatusRefreshInProgress = false
  @ObservationIgnored private var runtimeStatusError: String?
  @ObservationIgnored private var updateMetadataVersionInFlight: String?
  @ObservationIgnored private var seenPendingRequestIds = Set<String>()
  @ObservationIgnored private var didAttemptServiceRecovery = false

  init(
    updater: any UpdateChecking = UpdateChecker(),
    defaults: UserDefaults = .standard,
    now: @escaping () -> Date = Date.init,
    updateCheckInterval: TimeInterval = 6 * 60 * 60,
    runtimeStatusRefreshInterval: TimeInterval = RuntimeStatusRefreshSchedule.fallbackInterval
  ) {
    self.updater = updater
    updateNotice = UpdateNoticeStore(defaults: defaults, now: now)
    self.defaults = defaults
    self.now = now
    self.updateCheckInterval = updateCheckInterval
    runtimeStatusSchedule = RuntimeStatusRefreshSchedule(interval: runtimeStatusRefreshInterval)
    updateRepository = savedSgwUpdateRepository(defaults: defaults)
    restoreAvailableUpdate()
  }

  var pendingRequests: [RequestRecord] {
    requests.filter { $0.state == .pending }
      .sorted { requestSortKey($0) > requestSortKey($1) }
  }

  var daemonRunning: Bool {
    status?.launchAgents.console.loaded == true
  }

  var unlockActive: Bool {
    let source = status?.unlock.activeSource ?? "none"
    return source != "none" && source != "unknown"
  }

  // Prefer the CLI's own readiness verdict (it knows about build artifacts + unlock source).
  // Fall back to the unlock check so an older `s-gw` without the `ready` field still works.
  var isReady: Bool {
    if let ready = status?.ready { return ready }
    return unlockActive
  }

  var readinessBlockers: [String] {
    status?.readiness?.blockers ?? []
  }

  var readinessSummary: String? {
    status?.readiness?.summary
  }

  var installedVersion: String {
    status?.version ?? UpdateChecker.currentVersion
  }

  var highRiskCount: Int {
    handles.filter { $0.severityValue >= .high }.count
  }

  var usageFlowRows: [UsageFlowRow] {
    let credentialNames = Dictionary(uniqueKeysWithValues: handles.map { ($0.handle, $0.name) })
    var rows: [String: UsageFlowRow] = [:]
    for request in requests {
      let key = "\(request.agentName)\n\(request.handle)\n\(request.actionLabel)"
      if rows[key] == nil {
        rows[key] = UsageFlowRow(
          agent: request.agentName,
          handle: request.handle,
          credential: credentialNames[request.handle] ?? request.handle,
          action: request.actionLabel,
          command: request.commandName,
          target: request.actionTarget,
          count: 0,
          lastSeen: request.updatedAt,
          pending: 0,
          approved: 0,
          executing: 0,
          executed: 0,
          denied: 0,
          failed: 0
        )
      }
      if var row = rows[key] {
        row.record(request)
        rows[key] = row
      }
    }
    return rows.values.sorted {
      if $0.count == $1.count {
        return $0.lastSeen > $1.lastSeen
      }
      return $0.count > $1.count
    }
  }

  var menuBarState: MenuBarState {
    if !daemonRunning { return .offline }
    if !unlockActive { return .locked }
    if !pendingRequests.isEmpty { return .pending(pendingRequests.count) }
    return .healthy
  }

  func start(refreshBundledRuntime: Bool = UpdateChecker.usesSelfContainedRuntime) {
    if refreshTask != nil {
      return
    }
    Task {
      await refreshInitialStatus()
      await refreshBundledRuntimeAfterReplacement(enabled: refreshBundledRuntime)
      await recoverInstalledServices()
      await refresh(includeRuntimeStatus: false)
    }
    Task {
      await checkForUpdates()
    }
    refreshTask = Task { [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(4))
        await self?.refreshQuietly()
      }
    }
  }

  func stop() {
    refreshTask?.cancel()
    refreshTask = nil
  }

  func refreshQuietly() async {
    await refresh(
      showSpinner: false,
      includeRuntimeStatus: runtimeStatusSchedule.isDue(at: now())
    )
  }

  func refreshLiveState(showSpinner: Bool = true) async {
    await refresh(showSpinner: showSpinner, includeRuntimeStatus: false)
  }

  func refreshInitialStatus() async {
    defer { initialStatusResolved = true }
    runtimeStatusError = await refreshRuntimeStatus()
    lastError = runtimeStatusError
  }

  func recoverInstalledServices() async {
    guard !didAttemptServiceRecovery else { return }
    guard
      status?.ready == true,
      status?.launchAgents.console.installed == true,
      status?.launchAgents.console.loaded == false
    else {
      return
    }

    didAttemptServiceRecovery = true
    let result = await cli.run(arguments: ["start", "--no-open-app"])
    if !result.succeeded {
      lastError = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
      return
    }
    await refreshInitialStatus()
  }

  func refresh(showSpinner: Bool = true, includeRuntimeStatus: Bool = true) async {
    if showSpinner {
      isRefreshing = true
    }
    defer {
      isRefreshing = false
      initialStatusResolved = true
      lastUpdated = Date()
    }

    if includeRuntimeStatus {
      runtimeStatusError = await refreshRuntimeStatus()
    }

    do {
      async let handleList = cli.runJSON([HandleSummary].self, arguments: ["secret", "list"])
      async let requestList = cli.runJSON([RequestRecord].self, arguments: ["requests"])
      async let agentList = cli.runJSON([AgentProfile].self, arguments: ["agent", "list"])
      async let approval = cli.runJSON(ApprovalSettings.self, arguments: ["approval", "settings"])
      async let grants = cli.runJSON([ApprovalGrantRecord].self, arguments: ["approval", "grants"])
      async let policies = cli.runJSON([ApprovalPolicyRuleRecord].self, arguments: ["approval", "policy", "list"])
      async let auditList = store.auditEvents(storePath: status?.storePath)

      handles = try await handleList.sorted { $0.updatedAt > $1.updatedAt }
      requests = try await requestList.sorted { requestSortKey($0) > requestSortKey($1) }
      agents = (try? await agentList.sorted { $0.name < $1.name }) ?? []
      approvalSettings = (try? await approval) ?? approvalSettings
      approvalGrants = (try? await grants.sorted { $0.updatedAt > $1.updatedAt }) ?? []
      approvalPolicyRules = (try? await policies.sorted { $0.priority < $1.priority }) ?? []
      audit = await auditList.sorted { $0.ts > $1.ts }
      routeToApprovalsIfNeeded()
      lastError = runtimeStatusError
    } catch {
      lastError = error.localizedDescription
    }
  }

  private func refreshRuntimeStatus() async -> String? {
    if runtimeStatusRefreshInProgress {
      return nil
    }

    runtimeStatusRefreshInProgress = true
    runtimeStatusSchedule.markAttempt(at: now())
    defer { runtimeStatusRefreshInProgress = false }

    do {
      status = try await cli.runJSON(StatusPayload.self, arguments: ["status"])
      restoreAvailableUpdate()
      await hydrateAvailableUpdateIfNeeded()
      return nil
    } catch {
      return error.localizedDescription
    }
  }

  private func routeToApprovalsIfNeeded() {
    let pendingIds = Set(pendingRequests.map(\.id))
    defer { seenPendingRequestIds = pendingIds }

    if pendingIds.isEmpty {
      return
    }

    let newIds = pendingIds.subtracting(seenPendingRequestIds)
    if !newIds.isEmpty || selectedPanel == .overview {
      selectedPanel = .approvals
    }
  }

  func isDeciding(_ requestId: String) -> Bool {
    decidingRequestIds.contains(requestId)
  }

  func approve(_ request: RequestRecord, choice: ApprovalChoice = .oneTime) {
    decide(request, approving: true, choice: choice)
  }

  func deny(_ request: RequestRecord) {
    decide(request, approving: false, choice: nil)
  }

  func deleteCredential(_ handle: HandleSummary) {
    Task {
      let result = await runCommand(
        title: "Delete credential",
        category: "Credentials",
        arguments: ["secret", "delete", handle.handle],
        sideEffects: ["Deletes the local handle and revokes matching reusable approvals."],
        refreshAfter: false
      )
      if result.succeeded {
        operationMessage = "Deleted \(handle.name)"
        if selectedCredentialHandle == handle.handle {
          selectedCredentialHandle = nil
        }
        await refreshLiveState()
      } else {
        operationMessage = result.output
      }
    }
  }

  // Single guarded path for both approve and deny so the in-flight check and the
  // success/failure messaging can't drift apart between the two decisions.
  private func decide(_ request: RequestRecord, approving: Bool, choice: ApprovalChoice?) {
    // Ignore a repeat tap (or an approve-then-deny race) while a decision is running.
    guard !decidingRequestIds.contains(request.id) else { return }
    decidingRequestIds.insert(request.id)

    Task {
      defer { decidingRequestIds.remove(request.id) }
      let verb = approving ? "approve" : "deny"
      var args = [verb, request.id]
      if approving, let choice {
        args += ["--mode", choice.mode.rawValue, "--agent-scope", choice.agentScope.rawValue]
        if let durationMs = choice.durationMs {
          args += ["--duration-ms", String(durationMs)]
        }
      }

      let result = await runCommand(
        title: approving ? "Approve request" : "Deny request",
        category: "Approvals",
        arguments: args,
        sideEffects: approving ? ["Authorizes this local secret-backed action."] : ["Denies this pending local request."],
        refreshAfter: false
      )
      if result.succeeded {
        if approving, let choice {
          operationMessage = "Authorized \(request.agentName) \(choice.resultLabel)"
        } else {
          operationMessage = "Denied \(request.id)"
        }
      } else {
        operationMessage = result.output
      }
      await refreshLiveState()
    }
  }

  func setApprovalMode(_ mode: ApprovalMode) {
    let next = ApprovalSettings(mode: mode, durationMs: approvalSettings.durationMs)
    saveApprovalSettings(next)
  }

  func setApprovalDuration(_ durationMs: Int) {
    let next = ApprovalSettings(mode: approvalSettings.mode, durationMs: durationMs)
    saveApprovalSettings(next)
  }

  private func saveApprovalSettings(_ next: ApprovalSettings) {
    approvalSettings = next
    Task {
      let result = await runCommand(
        title: "Update approval settings",
        category: "Approvals",
        arguments: [
          "approval", "set",
          "--mode", next.mode.rawValue,
          "--duration-ms", String(next.durationMs)
        ],
        sideEffects: ["Changes the default approval reuse behavior."],
        refreshAfter: false
      )
      operationMessage = result.succeeded ? "Approval settings updated" : result.output
      await refreshLiveState()
    }
  }

  func revokeApprovalGrant(_ grant: ApprovalGrantRecord) {
    Task {
      let result = await runCommand(
        title: "Revoke reusable approval",
        category: "Approvals",
        arguments: ["approval", "revoke", grant.id],
        sideEffects: ["Future matching requests will ask again."],
        refreshAfter: false
      )
      operationMessage = result.succeeded ? "Revoked reusable approval" : result.output
      await refreshLiveState()
    }
  }

  func clearApprovalGrants() {
    Task {
      let result = await runCommand(
        title: "Clear reusable approvals",
        category: "Approvals",
        arguments: ["approval", "clear"],
        sideEffects: ["Revokes every reusable authorization grant."],
        refreshAfter: false
      )
      operationMessage = result.succeeded ? "Revoked all reusable approvals" : result.output
      await refreshLiveState()
    }
  }

  func addApprovalPolicyRule(_ draft: ApprovalPolicyDraft) async -> Bool {
    var args = [
      "approval", "policy", "add",
      "--name", draft.name,
      "--decision", draft.decision.rawValue,
      "--priority", String(draft.priority)
    ]
    if !draft.enabled {
      args.append("--disabled")
    }
    if !draft.handle.isEmpty {
      args += ["--handle", draft.handle]
    }
    if !draft.agent.isEmpty {
      args += ["--agent", draft.agent]
    }
    if !draft.command.isEmpty {
      args += ["--command", draft.command]
    }
    if !draft.resolvedCommand.isEmpty {
      args += ["--resolved-command", draft.resolvedCommand]
    }
    if draft.decision == .allow && draft.command.isEmpty && draft.resolvedCommand.isEmpty && draft.actionKind != "ssh_session" {
      args.append("--any-command")
    }
    if !draft.injectEnv.isEmpty {
      args += ["--inject-env", draft.injectEnv]
    }
    if !draft.actionKind.isEmpty {
      args += ["--action-kind", draft.actionKind]
    }
    if !draft.sshTarget.isEmpty {
      args += ["--ssh-target", draft.sshTarget]
    }
    if draft.sshPort > 0 {
      args += ["--ssh-port", String(draft.sshPort)]
    }
    if let severity = draft.minSeverity {
      args += ["--min-severity", severity.rawValue]
    }
    if draft.durationMs > 0 {
      args += ["--duration-ms", String(draft.durationMs)]
    }

    let result = await runCommand(
      title: "Add approval policy",
      category: "Policies",
      arguments: args,
      sideEffects: ["Adds a local authorization policy rule."],
      refreshAfter: false
    )
    if result.succeeded {
      operationMessage = "Policy rule added"
      await refreshLiveState()
      return true
    }
    operationMessage = result.output
    return false
  }

  func setApprovalPolicyRuleEnabled(_ rule: ApprovalPolicyRuleRecord, enabled: Bool) {
    Task {
      let result = await runCommand(
        title: enabled ? "Enable approval policy" : "Disable approval policy",
        category: "Policies",
        arguments: [
          "approval", "policy", enabled ? "enable" : "disable",
          "--id", rule.id
        ],
        sideEffects: ["Changes local policy matching for future requests."],
        refreshAfter: false
      )
      operationMessage = result.succeeded ? "\(enabled ? "Enabled" : "Disabled") policy rule" : result.output
      await refreshLiveState()
    }
  }

  func deleteApprovalPolicyRule(_ rule: ApprovalPolicyRuleRecord) {
    Task {
      let result = await runCommand(
        title: "Delete approval policy",
        category: "Policies",
        arguments: ["approval", "policy", "delete", "--id", rule.id],
        sideEffects: ["Removes the rule from future authorization decisions."],
        refreshAfter: false
      )
      operationMessage = result.succeeded ? "Deleted policy rule" : result.output
      await refreshLiveState()
    }
  }

  func addSecret(_ draft: NewSecretDraft) async -> Bool {
    var args = [
      "secret", "add",
      "--name", draft.name,
      "--type", draft.type,
      "--value-stdin"
    ]
    if !draft.injectEnv.isEmpty {
      args += ["--inject-env", draft.injectEnv]
    }
    if !draft.allowedCommand.isEmpty {
      args += ["--allow-command", draft.allowedCommand]
    }

    let result = await runCommand(
      title: "Add local secret",
      category: "Credentials",
      arguments: args,
      input: draft.value,
      sideEffects: ["Stores a tokenized handle in the local encrypted ledger."],
      refreshAfter: false
    )
    if result.succeeded {
      operationMessage = "Secret added locally"
      await refreshLiveState()
      return true
    }
    operationMessage = result.output
    return false
  }

  func runSetup() {
    Task {
      let result = await runRegisteredCommand(id: "setup", fallbackTitle: "Run local setup", fallbackArguments: ["setup", "--no-open-app"])
      operationMessage = result.succeeded ? "Setup completed" : result.output
      await refresh()
    }
  }

  func startServices() {
    Task {
      let result = await runRegisteredCommand(id: "start", fallbackTitle: "Start services", fallbackArguments: ["start", "--no-open-app"])
      operationMessage = result.succeeded ? "Services started" : result.output
      await refresh()
    }
  }

  func stopServices() {
    Task {
      let result = await runRegisteredCommand(id: "stop", fallbackTitle: "Stop services", fallbackArguments: ["stop"])
      operationMessage = result.succeeded ? "Services stopped" : result.output
      await refresh()
    }
  }

  func openWebConsole() {
    guard let urlText = status?.consoleUrl, let url = URL(string: urlText) else {
      return
    }
    if consolePairingEnabled {
      Task {
        let result = await cli.run(arguments: ["console", "open", "--console-url", urlText])
        if !result.succeeded {
          lastError = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        }
      }
      return
    }
    NSWorkspace.shared.open(url)
  }

  var consolePairingEnabled: Bool {
    status?.consolePairing == true
  }

  var consolePrepare: (@MainActor (URL) async -> ConsoleLaunchOutcome)? {
    guard consolePairingEnabled else { return nil }
    return { [weak self] url in
      guard let self else { return .failed("s-gw is closing.") }
      return await self.pairedConsoleURL(url)
    }
  }

  // Console pairing is opt-in. When it is off this is never called and the console loads as before.
  // When it is on, a failure here never falls back to the plain URL.
  func pairedConsoleURL(_ url: URL) async -> ConsoleLaunchOutcome {
    guard let consoleUrl = status?.consoleUrl else {
      return .failed("The console address is not known yet.")
    }
    var target = url.path.isEmpty ? "/" : url.path
    if let query = url.query, !query.isEmpty {
      target += "?\(query)"
    }
    do {
      let launch = try await cli.runJSON(
        ConsoleLaunchURL.self,
        arguments: ["console", "launch-url", "--console-url", consoleUrl, "--path", target]
      )
      guard let paired = URL(string: launch.url) else {
        return .failed("s-gw returned an unreadable console link.")
      }
      return .ready(paired)
    } catch {
      return .failed(error.localizedDescription)
    }
  }

  func consoleURL(for panel: PanelID? = nil) -> URL? {
    guard
      let urlText = status?.consoleUrl,
      var components = URLComponents(string: urlText)
    else {
      return nil
    }

    let selected = panel ?? selectedPanel
    components.path = "/" + selected.consoleRoute
    components.queryItems = [URLQueryItem(name: "native-shell", value: "1")]
    return components.url
  }

  func usageFlowConsoleURL(embed: Bool = false, compact: Bool = false) -> URL? {
    guard
      let urlText = status?.consoleUrl,
      var components = URLComponents(string: urlText)
    else {
      return nil
    }

    var items = components.queryItems ?? []
    items.removeAll { $0.name == "view" || $0.name == "embed" || $0.name == "compact" }
    items.append(URLQueryItem(name: "view", value: "usage-flow"))
    if embed {
      items.append(URLQueryItem(name: "embed", value: "usage-flow"))
    }
    if compact {
      items.append(URLQueryItem(name: "compact", value: "1"))
    }
    components.queryItems = items
    return components.url
  }

  func openUsageFlowConsole() {
    guard let url = usageFlowConsoleURL() else {
      return
    }
    NSWorkspace.shared.open(url)
  }

  func revealStore() {
    guard let path = status?.storePath else {
      return
    }
    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
  }

  func copySnippet(for agent: AgentProfile) {
    Task {
      let result = await runCommand(
        title: "Copy \(agent.name) MCP snippet",
        category: "Agents",
        arguments: ["agent", "mcp-snippet", agent.id],
        suggestedNextAction: "Paste the snippet into the agent's MCP configuration.",
        refreshAfter: false
      )
      if result.succeeded {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(result.output, forType: .string)
        operationMessage = "Copied \(agent.name) MCP snippet"
      } else {
        operationMessage = result.output
      }
    }
  }

  func installIntegration(for agent: AgentProfile) async {
    await runCommand(
      title: "Connect \(agent.name)",
      category: "Agents",
      arguments: ["agent", "install", agent.id],
      sideEffects: ["Back up and update the agent's local MCP and skill configuration."],
      suggestedNextAction: "Restart the agent if it is already running."
    )
  }

  func uninstallIntegration(for agent: AgentProfile) async {
    await runCommand(
      title: "Disconnect \(agent.name)",
      category: "Agents",
      arguments: ["agent", "uninstall", agent.id],
      sideEffects: ["Remove only configuration and skill files owned by s-gw."]
    )
  }

  @discardableResult
  func runCommand(_ definition: SgwCommandDefinition, refreshAfter: Bool = true) async -> CLIResult {
    await runCommand(
      title: definition.title,
      category: definition.category,
      arguments: definition.arguments,
      sideEffects: definition.sideEffects,
      suggestedNextAction: definition.suggestedNextAction,
      refreshAfter: refreshAfter
    )
  }

  @discardableResult
  func runCommand(
    title: String,
    category: String,
    arguments: [String],
    input: String? = nil,
    sideEffects: [String] = [],
    suggestedNextAction: String? = nil,
    refreshAfter: Bool = true
  ) async -> CLIResult {
    let runID = activity.begin(
      title: title,
      category: category,
      arguments: arguments,
      sideEffects: sideEffects,
      suggestedNextAction: suggestedNextAction
    )
    let result = await cli.run(arguments: arguments, input: input, runID: runID)
    activity.finish(id: runID, result: result)
    operationMessage = result.succeeded ? "\(title) finished" : result.output
    if refreshAfter {
      await refresh(
        showSpinner: false,
        includeRuntimeStatus: Self.commandRequiresRuntimeStatusRefresh(arguments)
      )
    }
    return result
  }

  static func commandRequiresRuntimeStatusRefresh(_ arguments: [String]) -> Bool {
    guard let command = arguments.first else { return false }
    return [
      "app", "doctor", "helper", "menubar", "service", "setup", "start", "status", "stop", "unlock", "update"
    ].contains(command)
  }

  func cancelCommand(_ record: CommandActivityRecord) {
    Task {
      await cli.cancel(runID: record.id)
      activity.markCancelled(id: record.id)
    }
  }

  private func runRegisteredCommand(id: String, fallbackTitle: String, fallbackArguments: [String]) async -> CLIResult {
    if let command = CommandRegistry.command(id: id) {
      return await runCommand(command, refreshAfter: false)
    }
    return await runCommand(
      title: fallbackTitle,
      category: "Setup",
      arguments: fallbackArguments,
      refreshAfter: false
    )
  }

  func cliPathForDisplay() async -> String {
    await cli.locateBinaryPathForDisplay()
  }

  func checkForUpdates(force: Bool = false) async {
    if updateState.isBusy {
      return
    }
    if !force && !shouldCheckForUpdates() {
      return
    }

    let repo = updateRepository.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !repo.isEmpty, repo.contains("/") else {
      updateState = force ? .failed("Set a GitHub release repository first.") : .idle
      return
    }

    updateState = .checking
    let release: ReleaseInfo?
    do {
      release = try await updater.latestRelease(repository: repo)
    } catch {
      updateState = force ? .failed("Could not check for updates.") : .idle
      if force {
        operationMessage = "Could not check for updates."
      }
      return
    }

    guard let release else {
      defaults.set(now().timeIntervalSince1970, forKey: UpdateChecker.lastCheckDefaultsKey)
      restoreAvailableUpdate()
      updateState = .idle
      if force {
        if let availableUpdate {
          operationMessage = "s-gw \(availableUpdate.version) is still available"
        } else {
          operationMessage = "s-gw is up to date"
        }
      }
      return
    }

    let currentVersion = installedVersion
    if UpdateChecker.isNewer(release.version, than: currentVersion) {
      if let snapshot = updateNotice.observe(
        noticeRelease(from: release),
        installedVersion: currentVersion
      ) {
        availableUpdate = releaseInfo(from: snapshot.release)
        updateBannerDismissed = snapshot.acknowledgedAt != nil
      }
      if !release.hasVerifiedAsset {
        defaults.removeObject(forKey: UpdateChecker.lastCheckDefaultsKey)
        updateState = .idle
        if force {
          operationMessage = "s-gw \(release.version) is published; its verified installer is still being uploaded"
        }
        return
      }
      defaults.set(now().timeIntervalSince1970, forKey: UpdateChecker.lastCheckDefaultsKey)
      updateState = .idle
      if force {
        operationMessage = "s-gw \(release.version) is available"
      }
      return
    }

    defaults.set(now().timeIntervalSince1970, forKey: UpdateChecker.lastCheckDefaultsKey)
    restoreAvailableUpdate()
    updateState = .idle
    if force {
      if let availableUpdate {
        operationMessage = "s-gw \(availableUpdate.version) is still available"
      } else {
        operationMessage = "s-gw is up to date"
      }
    }
  }

  func dismissUpdateBanner() {
    guard let release = availableUpdate else { return }
    updateNotice.acknowledge(version: release.version)
    updateBannerDismissed = true
  }

  func requestUpdateReminder() {
    guard let release = availableUpdate,
          updateNotice.requestReminder(version: release.version) else {
      return
    }
    updateBannerDismissed = false
    DistributedNotificationCenter.default().postNotificationName(
      .sgwRequestUpdateReminder,
      object: nil,
      userInfo: ["version": release.version],
      deliverImmediately: true
    )
    operationMessage = "A menu-bar update reminder was requested."
  }

  func openAvailableRelease() {
    guard let text = availableUpdate?.htmlURL, let url = URL(string: text) else {
      return
    }
    NSWorkspace.shared.open(url)
  }

  func installAvailableUpdate() {
    guard let release = availableUpdate else {
      return
    }

    guard release.hasVerifiedAsset else {
      openAvailableRelease()
      operationMessage = "Choose a verified s-gw \(release.version) download from the release page."
      return
    }

    if release.isMacInstaller {
      openAvailableRelease()
      operationMessage = "Download the s-gw installer, quit s-gw, replace the app in Applications, then reopen it."
      return
    }

    Task {
      updateState = .downloading
      let failure = await updater.downloadAndInstall(release) { [weak self] state in
        Task { @MainActor in
          self?.updateState = state
        }
      }

      if let failure {
        updateState = .failed(failure)
        operationMessage = failure
      }
    }
  }

  private func refreshBundledRuntimeAfterReplacement(enabled: Bool) async {
    guard enabled else {
      return
    }

    let version = UpdateChecker.currentVersion
    let previousVersion = defaults.string(forKey: UpdateChecker.bundledRuntimeVersionDefaultsKey)
    let appPath = UpdateChecker.bundledAppPath
    let previousPath = defaults.string(forKey: UpdateChecker.bundledRuntimePathDefaultsKey)
    guard Self.needsBundledRuntimeRefresh(
      previousVersion: previousVersion,
      previousPath: previousPath,
      version: version,
      appPath: appPath
    ) else {
      return
    }

    let result = await cli.run(arguments: ["app", "refresh-services", "--no-agents"])
    guard result.succeeded else {
      operationMessage = result.output.isEmpty
        ? "Move s-gw.app to Applications before completing setup."
        : result.output
      return
    }

    defaults.set(version, forKey: UpdateChecker.bundledRuntimeVersionDefaultsKey)
    defaults.set(appPath, forKey: UpdateChecker.bundledRuntimePathDefaultsKey)
    let serviceMessage: String
    if previousVersion == nil {
      serviceMessage = "Existing background services now use this bundled s-gw runtime."
    } else if previousVersion != version {
      serviceMessage = "Background services now use s-gw \(version)."
    } else {
      serviceMessage = "Background services now use s-gw from its new app location."
    }

    let agents = await cli.run(arguments: ["app", "refresh-agents", "--lock-timeout-ms", "5000"])
    if agents.succeeded {
      operationMessage = "\(serviceMessage) Managed agent connections were refreshed."
    } else {
      let detail = agents.output.trimmingCharacters(in: .whitespacesAndNewlines)
      operationMessage = detail.isEmpty
        ? "\(serviceMessage) Agent connections could not be refreshed yet."
        : "\(serviceMessage) Agent connections were not changed: \(detail)"
    }
    await refreshInitialStatus()
  }

  static func needsBundledRuntimeRefresh(
    previousVersion: String?,
    previousPath: String?,
    version: String,
    appPath: String
  ) -> Bool {
    previousVersion != version || previousPath != appPath
  }

  private func shouldCheckForUpdates() -> Bool {
    if availableUpdate?.hasVerifiedAsset == false {
      return true
    }
    let lastCheck = defaults.double(forKey: UpdateChecker.lastCheckDefaultsKey)
    if lastCheck <= 0 {
      return true
    }
    return now().timeIntervalSince1970 - lastCheck > updateCheckInterval
  }

  private func restoreAvailableUpdate() {
    guard let snapshot = updateNotice.available(installedVersion: installedVersion) else {
      availableUpdate = nil
      updateBannerDismissed = false
      return
    }
    availableUpdate = releaseInfo(from: snapshot.release)
    updateBannerDismissed = snapshot.acknowledgedAt != nil
  }

  private func hydrateAvailableUpdateIfNeeded() async {
    guard let version = availableUpdate?.version,
          availableUpdate?.hasVerifiedAsset == false,
          updateMetadataVersionInFlight != version else {
      return
    }

    updateMetadataVersionInFlight = version
    defer { updateMetadataVersionInFlight = nil }
    await checkForUpdates()
  }

}

private extension PanelID {
  var consoleRoute: String {
    switch self {
    case .overview: "overview"
    case .usageFlow: "usage-flow"
    case .approvals: "approvals"
    case .credentials: "credentials"
    case .audit: "activity"
    case .activity: "activity"
    case .policies: "policies"
    case .agents: "agents"
    case .setup: "settings"
    }
  }
}

extension Notification.Name {
  static let sgwRefreshPanel = Notification.Name("sgwRefreshPanel")
  static let sgwOpenMainWindow = Notification.Name("com.s-gw.sgw.openMainWindow")
  static let sgwRequestUpdateReminder = Notification.Name("com.s-gw.sgw.requestUpdateReminder")
}

private func savedSgwUpdateRepository(defaults: UserDefaults) -> String {
  let saved = defaults.string(forKey: UpdateChecker.repositoryDefaultsKey)
  return saved ?? UpdateChecker.defaultRepository
}

private func noticeRelease(from release: ReleaseInfo) -> UpdateNoticeRelease {
  UpdateNoticeRelease(
    tag: release.tag,
    version: release.version,
    assetName: release.assetName,
    assetURL: release.assetURL,
    checksumAssetName: release.checksumAssetName,
    checksumAssetURL: release.checksumAssetURL,
    htmlURL: release.htmlURL,
    notes: release.notes
  )
}

private func releaseInfo(from release: UpdateNoticeRelease) -> ReleaseInfo {
  ReleaseInfo(
    tag: release.tag,
    version: release.version,
    assetName: release.assetName,
    assetURL: release.assetURL,
    checksumAssetName: release.checksumAssetName,
    checksumAssetURL: release.checksumAssetURL,
    htmlURL: release.htmlURL,
    notes: release.notes
  )
}
