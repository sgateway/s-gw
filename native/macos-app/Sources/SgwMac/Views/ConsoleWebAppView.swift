import AppKit
import SwiftUI
import WebKit

struct ConsoleWebAppView: NSViewRepresentable {
  let url: URL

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
    context.coordinator.load(url, in: webView)
    return webView
  }

  func updateNSView(_ webView: WKWebView, context: Context) {
    context.coordinator.load(url, in: webView)
  }

  @MainActor
  final class Coordinator: NSObject, WKNavigationDelegate, WKDownloadDelegate {
    private var requestedURL: URL?
    private var retryTask: Task<Void, Never>?
    private static var activeDownloads: [ObjectIdentifier: Coordinator] = [:]
    private var downloadWindows: [ObjectIdentifier: NSWindow] = [:]
    private var pendingSaves: [ObjectIdentifier: (temp: URL, target: URL, replace: Bool)] = [:]

    func load(_ url: URL, in webView: WKWebView) {
      if requestedURL == url {
        if webView.isLoading || webView.url == url || retryTask != nil {
          return
        }
      } else {
        retryTask?.cancel()
        retryTask = nil
        requestedURL = url
      }
      webView.load(URLRequest(url: url))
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

    func webView(
      _ webView: WKWebView,
      decidePolicyFor action: WKNavigationAction,
      decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
    ) {
      guard action.shouldPerformDownload else { return decisionHandler(.allow) }
      decisionHandler(isConsoleBlob(action) ? .download : .cancel)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
      let id = ObjectIdentifier(download)
      Self.activeDownloads[id] = self
      if let window = webView.window { downloadWindows[id] = window }
      download.delegate = self
    }

    func download(
      _ download: WKDownload,
      decideDestinationUsing response: URLResponse,
      suggestedFilename: String,
      completionHandler: @escaping @MainActor (URL?) -> Void
    ) {
      let id = ObjectIdentifier(download)
      guard suggestedFilename == "s-gw-audit.csv", response.mimeType?.lowercased() == "text/csv" else {
        releaseDownload(id)
        return completionHandler(nil)
      }
      guard let window = downloadWindows[id] else {
        releaseDownload(id)
        return completionHandler(nil)
      }
      let panel = NSSavePanel()
      panel.nameFieldStringValue = "s-gw-audit.csv"
      panel.beginSheetModal(for: window) { answer in
        guard answer == .OK, let target = panel.url else {
          self.releaseDownload(id)
          return completionHandler(nil)
        }
        // WKDownload refuses a destination that exists, so replace only once the bytes are here.
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let replace = FileManager.default.fileExists(atPath: target.path)
        self.pendingSaves[id] = (temp, target, replace)
        completionHandler(temp)
      }
    }

    func downloadDidFinish(_ download: WKDownload) {
      let id = ObjectIdentifier(download)
      guard let save = pendingSaves.removeValue(forKey: id) else { releaseDownload(id); return }
      defer { try? FileManager.default.removeItem(at: save.temp); releaseDownload(id) }
      do {
        let data = try Data(contentsOf: save.temp)
        try data.write(to: save.target, options: save.replace ? .atomic : .withoutOverwriting)
      } catch {
        showFailure(error, window: downloadWindows[id])
      }
    }

    func download(_ download: WKDownload, didFailWithError error: any Error, resumeData: Data?) {
      let id = ObjectIdentifier(download)
      guard let save = pendingSaves.removeValue(forKey: id) else { releaseDownload(id); return }
      defer { releaseDownload(id) }
      try? FileManager.default.removeItem(at: save.temp)
      showFailure(error, window: downloadWindows[id])
    }

    private func releaseDownload(_ id: ObjectIdentifier) {
      downloadWindows.removeValue(forKey: id)
      Self.activeDownloads.removeValue(forKey: id)
    }

    private func showFailure(_ error: any Error, window: NSWindow?) {
      guard let window else { return }
      let alert = NSAlert(error: error)
      alert.messageText = "Could not save the audit CSV"
      alert.informativeText = error.localizedDescription
      alert.beginSheetModal(for: window)
    }

    private func isConsoleBlob(_ action: WKNavigationAction) -> Bool {
      guard let url = action.request.url, let requestedURL else { return false }
      let origin = action.sourceFrame.securityOrigin
      return action.sourceFrame.isMainFrame && origin.protocol == requestedURL.scheme
        && origin.host == requestedURL.host && origin.port == (requestedURL.port ?? 80)
        && Self.isConsoleBlobURL(url, console: requestedURL)
    }

    static func isConsoleBlobURL(_ url: URL, console requestedURL: URL) -> Bool {
      guard url.scheme == "blob", let inner = URL(string: String(url.absoluteString.dropFirst(5))) else { return false }
      return inner.scheme == requestedURL.scheme
        && inner.host == requestedURL.host && inner.port == requestedURL.port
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
        webView.load(URLRequest(url: requestedURL))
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
