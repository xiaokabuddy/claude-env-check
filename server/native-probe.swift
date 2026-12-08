import Foundation

// This executable reads local settings and uses the system URL loading stack.
// It never enables location services or changes proxies, routes, or preferences.
let chinese = Locale(identifier: "zh_CN")
final class ProbeResult: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false
    private var value: [String: Any]
    init(_ value: [String: Any]) { self.value = value }
    func finish(_ update: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        guard !finished else { return }
        finished = true
        value.merge(update) { _, new in new }
    }
    func snapshot() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}
func emit(_ object: [String: Any]) {
    if let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
       let text = String(data: data, encoding: .utf8) { print(text) }
}
func device() -> [String: Any] {
    let current = Locale.current
    let zone = TimeZone.current
    let offset = zone.secondsFromGMT()
    let hours = abs(offset) / 3600
    let minutes = (abs(offset) % 3600) / 60
    let region = current.region?.identifier ?? ""
    let languages = Locale.preferredLanguages
    return [
        "locale": current.identifier,
        "regionCode": region,
        "region": chinese.localizedString(forRegionCode: region) ?? region,
        "timeZone": zone.identifier,
        "utcOffset": String(format: "UTC%@%02d:%02d", offset < 0 ? "-" : "+", hours, minutes),
        "language": languages.first.flatMap { chinese.localizedString(forIdentifier: $0) } ?? "",
        "languages": languages
    ]
}

func classifyURLError(_ error: Error) -> String {
    guard let urlError = error as? URLError else { return "network_error" }
    switch urlError.code {
    case .timedOut: return "timeout"
    case .cannotFindHost, .dnsLookupFailed: return "dns_failed"
    case .cannotConnectToHost: return "connect_failed"
    case .networkConnectionLost: return "connection_closed"
    case .notConnectedToInternet: return "no_route"
    case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasUnknownRoot: return "tls_failed"
    default: return "network_error"
    }
}

func runProbe(target: String, family: String, timeoutSec: TimeInterval) {
    let start = Date()
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let result = ProbeResult(["id": family == "IPv6" ? "mac-ipv6" : "mac", "name": "Mac 系统请求", "status": "failed", "ip": NSNull(), "target": target, "addressFamily": family, "date": formatter.string(from: start)])
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = timeoutSec
    configuration.timeoutIntervalForResource = timeoutSec + 2
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.urlCache = nil
    // No connectionProxyDictionary override: URLSession uses macOS system proxy settings.
    let session = URLSession(configuration: configuration)
    var request = URLRequest(url: URL(string: target + "&nonce=" + UUID().uuidString)!)
    request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
    let semaphore = DispatchSemaphore(value: 0)
    let task = session.dataTask(with: request) { data, response, error in
        defer { semaphore.signal() }
        let duration = Int(Date().timeIntervalSince(start) * 1000)
        if let error {
            let reason = classifyURLError(error)
            result.finish(["reason": reason, "error": "系统请求失败或超时", "durationMs": duration])
            return
        }
        guard let response = response as? HTTPURLResponse else {
            result.finish(["reason": "invalid_response", "error": "探针响应无效", "durationMs": duration])
            return
        }
        if response.statusCode != 200 {
            result.finish(["reason": "http_error", "httpStatus": response.statusCode, "error": "探针返回异常", "durationMs": duration])
            return
        }
        guard let data, data.count < 8192,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ip = object["ip"] as? String else {
            result.finish(["reason": "invalid_response", "error": "探针响应无效", "durationMs": duration])
            return
        }
        result.finish(["status": "complete", "ip": ip, "durationMs": duration])
    }
    task.resume()
    if semaphore.wait(timeout: .now() + timeoutSec + 3) == .timedOut {
        result.finish(["reason": "timeout", "error": "系统请求超时", "durationMs": Int(Date().timeIntervalSince(start) * 1000)])
        task.cancel()
    }
    session.invalidateAndCancel()
    emit(result.snapshot())
}

if CommandLine.arguments.contains("--device") {
    emit(device())
} else if CommandLine.arguments.contains("--probe") {
    runProbe(target: "https://api.ipify.org?format=json", family: "IPv4", timeoutSec: 12)
} else if CommandLine.arguments.contains("--probe-ipv6") {
    runProbe(target: "https://api6.ipify.org?format=json", family: "IPv6", timeoutSec: 6)
} else {
    emit(["error": "Unsupported operation"])
}
