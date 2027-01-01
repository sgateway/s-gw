import AppKit
import SwiftUI
import WebKit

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
    let url = URL(string: CommandLine.arguments[1] + "audit?native-shell=1")!
    let view = NSHostingView(rootView: ConsoleWebAppView(url: url))
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1200, height: 800), styleMask: [.titled], backing: .buffered, defer: false)
    window.contentView = view
    window.orderFront(nil)
    _ = waitUntil(5) { findWebView(view) != nil }
    guard let webView = findWebView(view), waitUntil(15, { evaluate("Boolean(document.querySelector('.sgw-event-export'))", webView) as? Bool == true }) else {
      fputs("FAIL: audit control did not load\n", stderr)
      exit(1)
    }
    _ = evaluate("document.querySelector('.sgw-event-export').click()", webView)
    guard waitUntil(5, { !window.sheets.isEmpty }) else {
      fputs("FAIL: audit export did not present a save dialog\n", stderr)
      exit(1)
    }
    print("AUDIT_DOWNLOAD_TESTS_OK")
  }
}
