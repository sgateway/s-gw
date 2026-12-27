import AppKit
import SwiftUI
import WebKit

enum ConsoleLaunchOutcome {
  case ready(URL)
  case failed(String)
}

struct ConsoleWebAppView: NSViewRepresentable {
  let url: URL
  // Set only when console pairing is on: turns the URL into a one-time launch link.
  var prepare: (@MainActor (URL) async -> ConsoleLaunchOutcome)? = nil

  func pairing(_ prepare: (@MainActor (URL) async -> ConsoleLaunchOutcome)?) -> ConsoleWebAppView {
    var copy = self
    copy.prepare = prepare
    return copy
  }

  func makeCoordinator() -> Coordinator {
    Coordinator()
  }

  func makeNSView(context: Context) -> WKWebView {
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    let webView = ConsoleWebView(frame: .zero, configuration: configuration)
    webView.navigationDelegate = context.coordinator
    webView.allowsBackForwardNavigationGestures = true
    webView.underPageBackgroundColor = NSColor(red: 0.02, green: 0.04, blue: 0.07, alpha: 1)
    context.coordinator.prepare = prepare
    context.coordinator.load(url, in: webView)
    return webView
  }

  func updateNSView(_ webView: WKWebView, context: Context) {
    context.coordinator.prepare = prepare
    context.coordinator.load(url, in: webView)
  }

  @MainActor
  final class Coordinator: NSObject, WKNavigationDelegate {
    private var requestedURL: URL?
    private var retryTask: Task<Void, Never>?
    var prepare: (@MainActor (URL) async -> ConsoleLaunchOutcome)?
    private var prepareTask: Task<Void, Never>?
    private var pairingRetryTask: Task<Void, Never>?

    func load(_ url: URL, in webView: WKWebView) {
      if requestedURL == url {
        if webView.isLoading || shownURL(webView) == url || retryTask != nil || prepareTask != nil || pairingRetryTask != nil
          || (prepare != nil && webView.url?.path == "/pair") {
          return
        }
      } else {
        retryTask?.cancel()
        retryTask = nil
        pairingRetryTask?.cancel()
        pairingRetryTask = nil
        requestedURL = url
      }
      start(url, in: webView)
    }

    private func shownURL(_ webView: WKWebView) -> URL? {
      // A paired launch link differs from the requested URL only by its one-time fragment.
      guard prepare != nil, let shown = webView.url,
            var components = URLComponents(url: shown, resolvingAgainstBaseURL: false) else {
        return webView.url
      }
      components.fragment = nil
      return components.url
    }

    private func start(_ url: URL, in webView: WKWebView) {
      guard let prepare else {
        webView.load(URLRequest(url: url))
        return
      }
      prepareTask?.cancel()
      prepareTask = Task { @MainActor [weak self, weak webView] in
        let outcome = await prepare(url)
        guard let self, !Task.isCancelled else { return }
        self.prepareTask = nil
        guard let webView else { return }
        switch outcome {
        case .ready(let target):
          webView.load(URLRequest(url: target))
        case .failed(let message):
          // Pairing is on: show why and try again, never the plain console URL.
          self.showPairingFailure(message, in: webView)
        }
      }
    }

    private func showPairingFailure(_ message: String, in webView: WKWebView) {
      let text = message
        .replacingOccurrences(of: "&", with: "&amp;")
        .replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
      let html = """
      <!doctype html><meta charset="utf-8"><body style="font:15px -apple-system,sans-serif;background:#05090f;color:#e2e8f0;padding:3rem">
      <h2>The console could not be opened</h2><p>\(text)</p><p>Retrying every few seconds.</p></body>
      """
      webView.loadHTMLString(html, baseURL: nil)
      // Separate from retryTask, which a finished navigation (this very page) cancels.
      pairingRetryTask?.cancel()
      pairingRetryTask = Task { @MainActor [weak self, weak webView] in
        do {
          try await Task.sleep(for: .seconds(3))
        } catch {
          return
        }
        guard let self, let webView, let requestedURL else { return }
        pairingRetryTask = nil
        start(requestedURL, in: webView)
      }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
      retryTask?.cancel()
      retryTask = nil
    }

    func webView(
      _ webView: WKWebView,
      didFail navigation: WKNavigation!,
      withError error: any Error
    ) {
      retry(webView)
    }

    func webView(
      _ webView: WKWebView,
      didFailProvisionalNavigation navigation: WKNavigation!,
      withError error: any Error
    ) {
      retry(webView)
    }

    private func retry(_ webView: WKWebView) {
      guard retryTask == nil else { return }
      retryTask = Task { @MainActor [weak self, weak webView] in
        do {
          try await Task.sleep(for: .milliseconds(500))
        } catch {
          return
        }
        guard let self, let webView, let requestedURL else { return }
        retryTask = nil
        if prepare == nil {
          webView.load(URLRequest(url: requestedURL))
        } else {
          start(requestedURL, in: webView)
        }
      }
    }
  }
}

final class ConsoleWebView: WKWebView {
  static let dragSurfaceSelector = "[data-sgw-window-drag]"
  static let interactiveSelector = "button, a, input, select, textarea, summary, [role='button'], [role='link'], [contenteditable='true'], [data-sgw-window-no-drag]"

  override func mouseDown(with event: NSEvent) {
    guard let window, shouldStartWindowDrag(at: convert(event.locationInWindow, from: nil)) else {
      super.mouseDown(with: event)
      return
    }

    window.performDrag(with: event)
  }

  func shouldStartWindowDrag(at point: NSPoint) -> Bool {
    let clientY = isFlipped ? point.y : bounds.height - point.y
    guard clientY >= 0, clientY <= 84 else {
      return false
    }

    let script = """
    (() => {
      const hit = document.elementFromPoint(\(point.x), \(clientY));
      if (!hit || hit.closest(\(Self.javaScriptString(Self.interactiveSelector)))) return false;
      return Boolean(hit.closest(\(Self.javaScriptString(Self.dragSurfaceSelector))));
    })()
    """

    var isDragSurface = false
    let wait = DispatchSemaphore(value: 0)
    evaluateJavaScript(script) { value, _ in
      isDragSurface = value as? Bool ?? false
      wait.signal()
    }

    let deadline = Date(timeIntervalSinceNow: 0.1)
    while Date() < deadline {
      if wait.wait(timeout: .now()) == .success {
        return isDragSurface
      }
      RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.001))
    }
    return false
  }

  private static func javaScriptString(_ value: String) -> String {
    let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
    return data.flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
  }
}
