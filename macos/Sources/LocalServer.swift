import Foundation
import Security
import Darwin

final class LocalServer {
    private let webRoot: URL
    private var listenFD: Int32 = -1
    private(set) var port: UInt16 = 0
    private var running = false
    private let acceptQueue = DispatchQueue(label: "ipcheck.server.accept")
    private let connQueue = DispatchQueue(label: "ipcheck.server.conn", attributes: .concurrent)

    private let stateLock = NSLock()
    private var sessions: [(token: String, expiresAt: TimeInterval)] = []
    private var scanning = false
    private var querying = false

    init(webRoot: URL) {
        self.webRoot = webRoot.standardizedFileURL
    }

    func start() throws -> UInt16 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: "LocalServer", code: 1) }

        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0 // OS-assigned ephemeral port
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            Darwin.close(fd)
            throw NSError(domain: "LocalServer", code: 2)
        }
        guard Darwin.listen(fd, 32) == 0 else {
            Darwin.close(fd)
            throw NSError(domain: "LocalServer", code: 3)
        }

        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &len)
            }
        }

        self.listenFD = fd
        self.port = UInt16(bigEndian: actual.sin_port)
        self.running = true

        acceptQueue.async { [weak self] in
            self?.acceptLoop()
        }
        return self.port
    }

    func stop() {
        running = false
        if listenFD >= 0 {
            Darwin.shutdown(listenFD, SHUT_RDWR)
            Darwin.close(listenFD)
            listenFD = -1
        }
    }

    private func acceptLoop() {
        while running && listenFD >= 0 {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                if !running { break }
                continue
            }
            // Enforce strict loopback peer
            guard clientAddr.sin_addr.s_addr == INADDR_LOOPBACK.bigEndian else {
                Darwin.close(clientFD)
                continue
            }
            connQueue.async { [weak self] in
                self?.handleClient(fd: clientFD)
            }
        }
    }

    private struct HTTPRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let body: Data
    }

    private func readRequest(fd: Int32) -> HTTPRequest? {
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buffer = Data()
        var tmp = [UInt8](repeating: 0, count: 8192)
        let sep = Data("\r\n\r\n".utf8)
        var headerEnd: Data.Index?

        while headerEnd == nil {
            let n = Darwin.recv(fd, &tmp, tmp.count, 0)
            if n <= 0 { return nil }
            buffer.append(contentsOf: tmp[0..<n])
            if let r = buffer.range(of: sep) {
                headerEnd = r.upperBound
            } else if buffer.count > 32768 {
                return nil
            }
        }

        guard let split = headerEnd else { return nil }
        let headerData = buffer.subdata(in: 0..<(split - 4))
        guard let headerStr = String(data: headerData, encoding: .utf8) else { return nil }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let rawTarget = String(parts[1])
        let path = rawTarget.components(separatedBy: "?").first ?? "/"

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let idx = line.firstIndex(of: ":") {
                let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }

        let contentLength = Int(headers["content-length"] ?? "0") ?? 0
        if contentLength < 0 || contentLength > 4096 { return nil }

        var body = buffer.subdata(in: split..<buffer.count)
        while body.count < contentLength {
            let n = Darwin.recv(fd, &tmp, min(tmp.count, contentLength - body.count), 0)
            if n <= 0 { break }
            body.append(contentsOf: tmp[0..<n])
        }
        if body.count > contentLength {
            body = body.subdata(in: 0..<contentLength)
        }
        return HTTPRequest(method: method, path: path, headers: headers, body: body)
    }

    private func sendResponse(fd: Int32, status: Int, statusText: String, contentType: String, body: Data, extraHeaders: [String: String] = [:]) {
        var headerLines = [
            "HTTP/1.1 \(status) \(statusText)",
            "Content-Type: \(contentType)",
            "Content-Length: \(body.count)",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Cross-Origin-Resource-Policy: same-origin",
            "Connection: close"
        ]
        for (k, v) in extraHeaders { headerLines.append("\(k): \(v)") }
        let head = (headerLines.joined(separator: "\r\n") + "\r\n\r\n").data(using: .utf8)!
        var payload = Data()
        payload.append(head)
        payload.append(body)

        payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < payload.count {
                let n = Darwin.send(fd, base.advanced(by: sent), payload.count - sent, 0)
                if n <= 0 { break }
                sent += n
            }
        }
    }

    private func sendJSON(fd: Int32, status: Int, object: [String: Any]) {
        let statusText = [200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 415: "Unsupported Media Type", 429: "Too Many Requests"][status] ?? "Error"
        let data = (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{}".utf8)
        sendResponse(fd: fd, status: status, statusText: statusText, contentType: "application/json; charset=utf-8", body: data)
    }

    private func authorizedOrigin(_ headers: [String: String]) -> Bool {
        guard let host = headers["host"]?.lowercased(),
              host == "127.0.0.1:\(port)" || host == "localhost:\(port)" else {
            return false
        }
        let expectedOrigin = "http://\(host)"
        let origin = headers["origin"]?.lowercased()
        let site = headers["sec-fetch-site"]?.lowercased()
        if let origin, origin != expectedOrigin { return false }
        if let site, site != "same-origin" { return false }
        if origin == expectedOrigin || site == "same-origin" { return true }
        // Fallback for WebKit builds omitting Origin/Sec-Fetch-Site on same-origin GET
        if origin == nil && site == nil, let referer = headers["referer"]?.lowercased(),
           referer == expectedOrigin || referer.hasPrefix(expectedOrigin + "/") {
            return true
        }
        return false
    }

    private func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        guard ab.count == bb.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count { diff |= ab[i] ^ bb[i] }
        return diff == 0
    }

    private func handleAPI(fd: Int32, req: HTTPRequest) {
        guard authorizedOrigin(req.headers) else {
            sendJSON(fd: fd, status: 403, object: ["error": "仅允许本机同源请求"])
            return
        }

        if req.path == "/api/local/session" && req.method == "GET" {
            let now = Date().timeIntervalSince1970 * 1000
            let expiresAt = now + 30 * 60 * 1000
            let token = randomToken()
            stateLock.lock()
            sessions.removeAll { $0.expiresAt <= now }
            while sessions.count >= 20 { sessions.removeFirst() }
            sessions.append((token, expiresAt))
            stateLock.unlock()
            sendJSON(fd: fd, status: 200, object: [
                "token": token,
                "expiresAt": Int64(expiresAt),
                "ready": true,
                "nativeReady": true,
                "probe": [
                    "url": Collector.probeTarget,
                    "target": Collector.probeTarget,
                    "addressFamily": "IPv4"
                ]
            ])
            return
        }

        guard req.path == "/api/local/scan" || req.path == "/api/local/intelligence" else {
            sendJSON(fd: fd, status: 404, object: ["error": "接口不存在"])
            return
        }
        guard req.method == "POST" else {
            sendJSON(fd: fd, status: 405, object: ["error": "请求方法不支持"])
            return
        }

        let supplied = req.headers["x-local-token"] ?? ""
        let now = Date().timeIntervalSince1970 * 1000
        stateLock.lock()
        sessions.removeAll { $0.expiresAt <= now }
        let validToken = !supplied.isEmpty && sessions.contains { constantTimeEqual($0.token, supplied) }
        stateLock.unlock()
        guard validToken else {
            sendJSON(fd: fd, status: 403, object: ["error": "本地会话无效或过期，请重新检测"])
            return
        }

        guard (req.headers["content-type"] ?? "").lowercased().hasPrefix("application/json") else {
            sendJSON(fd: fd, status: 415, object: ["error": "需要 JSON 请求"])
            return
        }

        let bodyData = req.body.isEmpty ? Data("{}".utf8) : req.body
        guard let body = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any] else {
            sendJSON(fd: fd, status: 400, object: ["error": "请求参数无效"])
            return
        }

        if req.path == "/api/local/scan" {
            guard body.isEmpty else {
                sendJSON(fd: fd, status: 400, object: ["error": "不支持自定义检测目标"])
                return
            }
            stateLock.lock()
            if scanning {
                stateLock.unlock()
                sendJSON(fd: fd, status: 429, object: ["error": "检测已在进行中"])
                return
            }
            scanning = true
            stateLock.unlock()
            defer { stateLock.lock(); scanning = false; stateLock.unlock() }

            let result = Collector.collectLocal()
            sendJSON(fd: fd, status: 200, object: result)
            return
        }

        // /api/local/intelligence
        guard body.keys.allSatisfy({ $0 == "ips" }),
              let ips = body["ips"] as? [String],
              ips.count <= 5,
              ips.allSatisfy({ Collector.isPublicIP($0) }) else {
            sendJSON(fd: fd, status: 400, object: ["error": "只接受最多 5 个有效公网 IP 地址"])
            return
        }
        stateLock.lock()
        if querying {
            stateLock.unlock()
            sendJSON(fd: fd, status: 429, object: ["error": "情报查询已在进行中"])
            return
        }
        querying = true
        stateLock.unlock()
        defer { stateLock.lock(); querying = false; stateLock.unlock() }

        var seen = Set<String>()
        let uniqueIPs = ips.filter { seen.insert($0).inserted }
        let result = Collector.collectIntelligence(ips: uniqueIPs)
        sendJSON(fd: fd, status: 200, object: result)
    }

    private func mimeType(for ext: String) -> String {
        switch ext.lowercased() {
        case "html": return "text/html; charset=utf-8"
        case "js", "mjs": return "application/javascript; charset=utf-8"
        case "css": return "text/css; charset=utf-8"
        case "json": return "application/json; charset=utf-8"
        case "svg": return "image/svg+xml"
        case "png": return "image/png"
        case "woff2": return "font/woff2"
        case "woff": return "font/woff"
        case "ico": return "image/x-icon"
        default: return "application/octet-stream"
        }
    }

    private func handleStatic(fd: Int32, req: HTTPRequest) {
        guard req.method == "GET" || req.method == "HEAD" else {
            sendResponse(fd: fd, status: 405, statusText: "Method Not Allowed", contentType: "text/plain", body: Data())
            return
        }
        var rel = req.path == "/" ? "index.html" : String(req.path.dropFirst())
        if let decoded = rel.removingPercentEncoding { rel = decoded }
        let target = webRoot.appendingPathComponent(rel).standardizedFileURL
        guard target.path == webRoot.path || target.path.hasPrefix(webRoot.path + "/") else {
            sendResponse(fd: fd, status: 403, statusText: "Forbidden", contentType: "text/plain", body: Data())
            return
        }
        let fileURL = FileManager.default.fileExists(atPath: target.path) && !target.hasDirectoryPath
            ? target
            : webRoot.appendingPathComponent("index.html")
        guard let data = try? Data(contentsOf: fileURL) else {
            sendResponse(fd: fd, status: 404, statusText: "Not Found", contentType: "text/plain", body: Data("Not Found".utf8))
            return
        }
        let body = req.method == "HEAD" ? Data() : data
        sendResponse(fd: fd, status: 200, statusText: "OK", contentType: mimeType(for: fileURL.pathExtension), body: body)
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }
        guard let req = readRequest(fd: fd) else { return }
        if req.path.hasPrefix("/api/local/") {
            handleAPI(fd: fd, req: req)
        } else {
            handleStatic(fd: fd, req: req)
        }
    }
}
