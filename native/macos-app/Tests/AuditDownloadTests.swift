import AppKit
import ObjectiveC
import SwiftUI
import WebKit

// macOS draws the save panel in another process, so a test can't press its buttons.
// Here the test answers for the person. Everything before and after the panel is real.
@MainActor private var panelAnswer: URL?
@MainActor private var panelCount = 0
@MainActor private var suggestedName = ""
@MainActor private var createAfterApproval = false

@MainActor
private final class NavigationProbe: NSObject, WKNavigationDelegate, WKDownloadDelegate {
  let coordinator: ConsoleWebAppView.Coordinator
  var downloads = 0
  var lastPolicy: WKNavigationActionPolicy?
  var temporaryFiles: [URL] = []
  init(_ coordinator: ConsoleWebAppView.Coordinator) { self.coordinator = coordinator }
  func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void) {
    if action.shouldPerformDownload { downloads += 1 }
    coordinator.webView(webView, decidePolicyFor: action) { policy in
      if action.shouldPerformDownload { self.lastPolicy = policy }
      decisionHandler(policy)
    }
  }
  func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
    coordinator.webView(webView, navigationAction: navigationAction, didBecome: download)
    download.delegate = self
  }
  func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String, completionHandler: @escaping @MainActor (URL?) -> Void) {
    coordinator.download(download, decideDestinationUsing: response, suggestedFilename: suggestedFilename) { url in
      if let url { self.temporaryFiles.append(url) }
      completionHandler(url)
    }
  }
  func downloadDidFinish(_ download: WKDownload) { coordinator.downloadDidFinish(download) }
  func download(_ download: WKDownload, didFailWithError error: any Error, resumeData: Data?) {
    coordinator.download(download, didFailWithError: error, resumeData: resumeData)
  }
}

extension NSSavePanel {
  @objc fileprivate func test_beginSheet(for window: NSWindow, completionHandler: @escaping (NSApplication.ModalResponse) -> Void) {
    panelCount += 1
    suggestedName = nameFieldStringValue
    let response: NSApplication.ModalResponse = panelAnswer == nil ? .cancel : .OK
    DispatchQueue.main.async {
      completionHandler(response)
      if createAfterApproval, let url = panelAnswer {
        try? Data("raced".utf8).write(to: url)
      }
    }
  }

  @objc fileprivate func test_url() -> URL? { panelAnswer }
}

@MainActor
private func answerSavePanels() {
  let pairs = [
    (#selector(NSSavePanel.beginSheetModal(for:completionHandler:)), #selector(NSSavePanel.test_beginSheet(for:completionHandler:))),
    (#selector(getter: NSSavePanel.url), #selector(NSSavePanel.test_url))
  ]
  for (original, replacement) in pairs {
    guard let from = class_getInstanceMethod(NSSavePanel.self, original),
          let to = class_getInstanceMethod(NSSavePanel.self, replacement) else { fail("save panel method missing") }
    method_exchangeImplementations(from, to)
  }
}

private func fail(_ message: String) -> Never {
  fputs("FAIL: \(message)\n", stderr)
  exit(1)
}

@MainActor
private func waitUntil(_ seconds: Double, _ condition: () -> Bool) -> Bool {
  let deadline = Date(timeIntervalSinceNow: seconds)
  while Date() < deadline {
    if condition() { return true }
    RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.01))
  }
  return condition()
}

@MainActor
private func findWebView(_ view: NSView) -> WKWebView? {
  if let webView = view as? WKWebView { return webView }
  for child in view.subviews {
    if let webView = findWebView(child) { return webView }
  }
  return nil
}

@MainActor
private func evaluate(_ script: String, _ webView: WKWebView) -> Any? {
  var complete = false
  var result: Any?
  webView.evaluateJavaScript(script) { value, _ in
    result = value
    complete = true
  }
  _ = waitUntil(3) { complete }
  return result
}

@main
struct AuditDownloadTests {
  @MainActor static func main() {
    _ = NSApplication.shared
    answerSavePanels()
    let url = URL(string: CommandLine.arguments[1] + "audit?native-shell=1")!
    let folder = URL(fileURLWithPath: CommandLine.arguments[2])
    let view = NSHostingView(rootView: ConsoleWebAppView(url: url))
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1200, height: 800), styleMask: [.titled], backing: .buffered, defer: false)
    window.contentView = view
    window.orderFront(nil)
    _ = waitUntil(5) { findWebView(view) != nil }
    guard let webView = findWebView(view), waitUntil(15, { evaluate("Boolean(document.querySelector('.sgw-event-export'))", webView) as? Bool == true }) else {
      let text = findWebView(view).flatMap { evaluate("document.body.innerText", $0) as? String } ?? "no web view"
      fail("audit control did not load. Page says: \(text)")
    }
    guard let coordinator = webView.navigationDelegate as? ConsoleWebAppView.Coordinator else { fail("coordinator missing") }
    let probe = NavigationProbe(coordinator)
    webView.navigationDelegate = probe
    _ = evaluate("window.stillHere = true", webView)
    let click = "document.querySelector('.sgw-event-export').click()"
    let saved = folder.appendingPathComponent("saved.csv")
    let existing = folder.appendingPathComponent("existing.csv")
    let readOnly = folder.appendingPathComponent("read-only")
    print("REACHED_EXPORT_CLICK")

    panelAnswer = saved
    _ = evaluate(click, webView)
    guard waitUntil(5, { FileManager.default.fileExists(atPath: saved.path) }) else {
      fail("export saved no file (save panels shown: \(panelCount))")
    }
    _ = waitUntil(1) { false }
    guard evaluate("window.stillHere === true", webView) as? Bool == true else { fail("saving reloaded the console page") }
    guard suggestedName == "s-gw-audit.csv" else { fail("suggested name was \(suggestedName)") }

    panelAnswer = folder.appendingPathComponent("palette.csv")
    _ = evaluate("document.dispatchEvent(new KeyboardEvent('keydown',{key:'k',metaKey:true,bubbles:true}))", webView)
    guard waitUntil(5, { evaluate("[...document.querySelectorAll('[cmdk-item]')].some(i => i.textContent.includes('Download audit CSV'))", webView) as? Bool == true }) else { fail("palette entry missing") }
    _ = evaluate("[...document.querySelectorAll('[cmdk-item]')].find(i => i.textContent.includes('Download audit CSV')).click()", webView)
    guard waitUntil(5, { FileManager.default.fileExists(atPath: folder.appendingPathComponent("palette.csv").path) }) else { fail("palette export saved no file") }

    // The person already agreed to replace this one in the panel.
    panelAnswer = existing
    _ = evaluate(click, webView)
    guard waitUntil(5, { (try? String(contentsOf: existing, encoding: .utf8)) != "old" }) else { fail("existing file was not replaced") }

    panelAnswer = nil
    _ = evaluate(click, webView)
    guard waitUntil(5, { panelCount == 4 }) else { fail("cancel case showed no save panel") }
    _ = waitUntil(1) { false }
    guard window.sheets.isEmpty else { fail("cancel showed an error") }

    panelAnswer = readOnly.appendingPathComponent("refused.csv")
    _ = evaluate(click, webView)
    guard waitUntil(5, { !window.sheets.isEmpty }) else { fail("failed save showed no error") }
    window.endSheet(window.sheets[0])

    let raced = folder.appendingPathComponent("raced.csv")
    panelAnswer = raced
    createAfterApproval = true
    _ = evaluate(click, webView)
    guard waitUntil(5, { !window.sheets.isEmpty }) else { fail("racing file showed no error") }
    guard (try? String(contentsOf: raced, encoding: .utf8)) == "raced" else { fail("racing file was replaced") }
    createAfterApproval = false
    window.endSheet(window.sheets[0])

    // Nothing but the console's own export may reach the panel.
    for href in ["data:text/csv,x", "/api/audit.csv"] {
      let before = probe.downloads
      _ = evaluate("(() => { const a = document.createElement('a'); a.href = '\(href)'; a.download = 'x.csv'; document.body.append(a); a.click(); })()", webView)
      guard waitUntil(5, { probe.downloads > before }) else { fail("\(href) did not start a download") }
      guard probe.lastPolicy == .cancel else { fail("\(href) was not refused") }
      guard panelCount == 6 else { fail("\(href) reached the save panel") }
      guard evaluate("window.stillHere === true", webView) as? Bool == true else { fail("\(href) reloaded the console page") }
    }
    for spec in [("wrong.csv", "text/csv"), ("s-gw-audit.csv", "text/plain")] {
      let before = probe.downloads
      _ = evaluate("(() => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(['x'], {type: '\(spec.1)'})); a.download = '\(spec.0)'; a.click(); })()", webView)
      guard waitUntil(5, { probe.downloads > before }) else { fail("wrong name or type did not start a download") }
      _ = waitUntil(1) { false }
      guard panelCount == 6 else { fail("wrong name or type reached the save panel") }
    }
    guard !ConsoleWebAppView.Coordinator.isConsoleBlobURL(URL(string: "blob:http://127.0.0.1:9/x")!, console: url) else { fail("other-port blob accepted") }
    webView.loadHTMLString("<html><body>ready</body></html>", baseURL: url)
    guard waitUntil(5, { evaluate("document.body?.textContent === 'ready'", webView) as? Bool == true }) else { fail("subframe test page did not load") }
    let beforeSubframe = probe.downloads
    let subframeClicked = evaluate("(() => { const frame = document.createElement('iframe'); document.body.append(frame); const doc = frame.contentDocument; const a = doc.createElement('a'); a.href = frame.contentWindow.URL.createObjectURL(new Blob(['x'], {type:'text/csv'})); a.download = 's-gw-audit.csv'; doc.body.append(a); let clicked = false; a.addEventListener('click', () => { clicked = true; }); a.click(); return clicked; })()", webView) as? Bool == true
    guard subframeClicked else { fail("subframe click did not run") }
    guard waitUntil(5, { probe.downloads > beforeSubframe }) else { fail("subframe download did not start") }
    guard probe.lastPolicy == .cancel else { fail("subframe download was not refused") }
    guard panelCount == 6 else { fail("subframe download reached the save panel") }
    guard !probe.temporaryFiles.isEmpty else { fail("no temporary files were observed") }
    let leftover = probe.temporaryFiles.filter { FileManager.default.fileExists(atPath: $0.path) }
    for file in leftover { try? FileManager.default.removeItem(at: file) }
    guard leftover.isEmpty else { fail("temporary CSV was not removed") }
    print("AUDIT_DOWNLOAD_TESTS_OK")
  }
}
