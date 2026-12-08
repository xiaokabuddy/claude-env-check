import Foundation
import Darwin

enum Collector {
    static let probeTarget = "https://api.ipify.org?format=json"
    private static let ipv6Target = "https://api6.ipify.org?format=json"
    private static let stunHost = "stun.cloudflare.com"
    private static let stunPort: UInt16 = 3478
    private static let stunMagicCookie: UInt32 = 0x2112a442
    private static let chinese = Locale(identifier: "zh_CN")

    static func isoNow() -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: Date())
    }

    // MARK: - Public IP validation (mirrors server/local-collector.mjs)

    static func isPublicIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        guard inet_pton(AF_INET, ip, &addr) == 1 else { return false }
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        let (a, b, c) = (parts[0], parts[1], parts[2])
        if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
        if a == 169 && b == 254 { return false }
        if a == 172 && b >= 16 && b <= 31 { return false }
        if a == 192 && b == 168 { return false }
        if a == 100 && b >= 64 && b <= 127 { return false }
        if a == 192 && b == 0 && (c == 0 || c == 2) { return false }
        if a == 192 && b == 88 && c == 99 { return false }
        if a == 198 && (b == 18 || b == 19) { return false }
        if a == 198 && b == 51 && c == 100 { return false }
        if a == 203 && b == 0 && c == 113 { return false }
        return true
    }

    static func isPublicIP(_ ip: String) -> Bool {
        if isPublicIPv4(ip) { return true }
        guard !ip.contains("%") else { return false }
        var addr6 = in6_addr()
        guard inet_pton(AF_INET6, ip, &addr6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
        let first = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        let second = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        if first < 0x2000 || first > 0x3fff { return false }
        if first == 0x2001 && (second == 0x0db8 || second <= 0x01ff) { return false }
        if first == 0x3fff && second <= 0x0fff { return false }
        return true
    }

    // MARK: - Subprocess execution (read-only, fixed commands, bounded timeout)

    private static func execute(_ path: String, _ args: [String], timeout: TimeInterval = 6.0) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do {
            try process.run()
        } catch {
            return nil
        }

        let group = DispatchGroup()
        var output = Data()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            output = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning {
            process.terminate()
            return nil
        }
        _ = group.wait(timeout: .now() + 1.0)
        guard process.terminationStatus == 0 else { return nil }
        return String(data: output, encoding: .utf8)
    }

    // MARK: - Device info & native URLSession probes

    static func deviceInfo() -> [String: Any] {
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

    private static func classifyURLError(_ error: Error) -> String {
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

    private static func urlSessionProbe(target: String, family: String, timeoutSec: TimeInterval) -> [String: Any] {
        let start = Date()
        var result: [String: Any] = [
            "id": family == "IPv6" ? "mac-ipv6" : "mac",
            "name": "Mac 系统请求",
            "status": "failed",
            "ip": NSNull(),
            "target": target,
            "addressFamily": family,
            "date": isoNow()
        ]
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSec
        config.timeoutIntervalForResource = timeoutSec + 2
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        guard let url = URL(string: target + "&nonce=" + UUID().uuidString) else {
            result["reason"] = "invalid_response"
            return result
        }
        var request = URLRequest(url: url)
        request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")

        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var finished = false
        let finish: ([String: Any]) -> Void = { update in
            lock.lock(); defer { lock.unlock() }
            guard !finished else { return }
            finished = true
            result.merge(update) { _, new in new }
        }

        let task = session.dataTask(with: request) { data, response, error in
            defer { sem.signal() }
            let duration = Int(Date().timeIntervalSince(start) * 1000)
            if let error {
                finish(["reason": classifyURLError(error), "error": "系统请求失败或超时", "durationMs": duration])
                return
            }
            guard let http = response as? HTTPURLResponse else {
                finish(["reason": "invalid_response", "error": "探针响应无效", "durationMs": duration])
                return
            }
            if http.statusCode != 200 {
                finish(["reason": "http_error", "httpStatus": http.statusCode, "error": "探针返回异常", "durationMs": duration])
                return
            }
            guard let data, data.count < 8192,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = obj["ip"] as? String else {
                finish(["reason": "invalid_response", "error": "探针响应无效", "durationMs": duration])
                return
            }
            let valid = family == "IPv6" ? isPublicIP(ip) && ip.contains(":") : isPublicIPv4(ip)
            guard valid else {
                finish(["reason": "invalid_response", "error": "探针响应无效", "durationMs": duration])
                return
            }
            finish(["status": "complete", "ip": ip, "durationMs": duration])
        }
        task.resume()
        if sem.wait(timeout: .now() + timeoutSec + 3) == .timedOut {
            finish(["reason": "timeout", "error": "系统请求超时", "durationMs": Int(Date().timeIntervalSince(start) * 1000)])
            task.cancel()
        }
        return result
    }

    private static func terminalProbe() -> [String: Any] {
        let start = Date()
        var source: [String: Any] = [
            "id": "terminal",
            "name": "检测进程",
            "status": "failed",
            "ip": NSNull(),
            "target": probeTarget,
            "addressFamily": "IPv4",
            "date": isoNow()
        ]
        let url = "\(probeTarget)&nonce=\(UUID().uuidString)"
        let args = [
            "--disable", "--fail", "--silent", "--show-error",
            "--max-time", "12", "--connect-timeout", "5",
            "--proto", "=https", "--max-redirs", "0",
            "--header", "Cache-Control: no-cache", url
        ]
        if let text = execute("/usr/bin/curl", args, timeout: 13),
           let data = text.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ip = obj["ip"] as? String, isPublicIPv4(ip) {
            source["status"] = "complete"
            source["ip"] = ip
            source["durationMs"] = Int(Date().timeIntervalSince(start) * 1000)
        } else {
            source["durationMs"] = Int(Date().timeIntervalSince(start) * 1000)
            source["error"] = "探针请求失败或超时"
        }
        return source
    }

    // MARK: - Proxy & System Network Parsing

    private static func sanitizeProxy(_ raw: String?, pac: Bool = false) -> String {
        guard let raw, !raw.isEmpty else { return "未设置" }
        let hasScheme = raw.contains("://")
        let hostPortRegex = try? NSRegularExpression(pattern: #"^([^\s/@?#]+):\d+$"#)
        if !hasScheme {
            let range = NSRange(raw.startIndex..., in: raw)
            if hostPortRegex?.firstMatch(in: raw, range: range) == nil {
                return "已配置（详情隐藏）"
            }
        }
        let candidate = hasScheme ? raw : "http://\(raw)"
        guard let comps = URLComponents(string: candidate),
              let scheme = comps.scheme?.lowercased(),
              ["http", "https", "socks", "socks4", "socks4a", "socks5", "socks5h"].contains(scheme),
              let host = comps.host, !host.isEmpty else {
            return "已配置（详情隐藏）"
        }
        let hostPart = comps.port.map { "\(host):\($0)" } ?? host
        let hasCreds = (comps.user != nil && !comps.user!.isEmpty)
            || (comps.password != nil && !comps.password!.isEmpty)
            || (comps.query != nil && !comps.query!.isEmpty)
        return "\(scheme)://\(hostPart)\(pac ? "/…" : "")\(hasCreds ? "（凭据已隐藏）" : "")"
    }

    private static func parseProxy(_ text: String) -> [[String]] {
        var root: [String: String] = [:]
        var depth = 0
        var exceptionStart = -1
        let lines = text.components(separatedBy: "\n")
        for (idx, line) in lines.enumerated() {
            if depth == 1 {
                if let range = line.range(of: #"^\s*(\w+)\s*:\s*(.+)$"#, options: .regularExpression) {
                    let sub = String(line[range])
                    if let colon = sub.firstIndex(of: ":") {
                        let k = sub[..<colon].trimmingCharacters(in: .whitespaces)
                        let v = sub[sub.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        root[k] = v
                        if k == "ExceptionsList" { exceptionStart = idx }
                    }
                }
            }
            depth += line.filter { $0 == "{" }.count - line.filter { $0 == "}" }.count
        }
        func enabled(_ name: String) -> Bool { root["\(name)Enable"] == "1" }
        func endpoint(_ name: String) -> String {
            guard enabled(name) else { return "未配置" }
            guard let host = root["\(name)Proxy"], let port = root["\(name)Port"],
                  !host.isEmpty, port.allSatisfy(\.isNumber), !port.isEmpty else {
                return "已开启（地址缺测）"
            }
            let scheme = name == "SOCKS" ? "socks5" : "http"
            let sanitized = sanitizeProxy("\(scheme)://\(host):\(port)")
            if let r = sanitized.range(of: "://") {
                return String(sanitized[r.upperBound...])
            }
            return sanitized
        }
        var exceptions: [String] = []
        if exceptionStart >= 0 && exceptionStart + 1 < lines.count {
            for line in lines[(exceptionStart + 1)...] {
                if line.contains("}") { break }
                if let colon = line.firstIndex(of: ":") {
                    let left = line[..<colon].trimmingCharacters(in: .whitespaces)
                    let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if !left.isEmpty && left.allSatisfy(\.isNumber) && val.range(of: #"^[\w.*<>:/,\-]+$"#, options: .regularExpression) != nil {
                        exceptions.append(val)
                    }
                }
            }
        }
        return [
            ["HTTP 代理", endpoint("HTTP"), enabled("HTTP") ? "mono" : "muted"],
            ["HTTPS 代理", endpoint("HTTPS"), enabled("HTTPS") ? "mono" : "muted"],
            ["SOCKS 代理", endpoint("SOCKS"), enabled("SOCKS") ? "mono" : "muted"],
            ["自动代理 PAC", enabled("ProxyAutoConfig") ? sanitizeProxy(root["ProxyAutoConfigURLString"], pac: true) : "未配置", enabled("ProxyAutoConfig") ? "" : "muted"],
            ["自动代理发现", enabled("ProxyAutoDiscovery") ? "已开启" : "已关闭", ""],
            ["代理绕过", exceptions.isEmpty ? "未配置" : exceptions.joined(separator: ", "), exceptions.isEmpty ? "muted" : "mono"]
        ]
    }

    private static func parseResolvers(_ text: String) -> [[String: String]] {
        var seen = Set<String>()
        var out: [[String: String]] = []
        let regex = try? NSRegularExpression(pattern: #"nameserver\[\d+\]\s*:\s*(\S+)"#)
        let ns = text as NSString
        for match in regex?.matches(in: text, range: NSRange(location: 0, length: ns.length)) ?? [] {
            let ip = ns.substring(with: match.range(at: 1))
            let bare = ip.components(separatedBy: "%").first ?? ip
            var a4 = in_addr(), a6 = in6_addr()
            if (inet_pton(AF_INET, bare, &a4) == 1 || inet_pton(AF_INET6, bare, &a6) == 1) && seen.insert(ip).inserted {
                out.append(["ip": ip, "name": "系统配置"])
            }
        }
        return out
    }

    private struct NetInterface {
        let name: String
        let active: Bool
        let up: Bool
        let ipv6: [String]
    }

    private static func parseInterfaces(_ text: String) -> [NetInterface] {
        let lines = text.components(separatedBy: "\n")
        var blocks: [(String, [String])] = []
        for line in lines {
            if let r = line.range(of: #"^([a-z][\w.]*):\s+flags="#, options: .regularExpression) {
                let prefix = String(line[r])
                let name = String(prefix.prefix(while: { $0 != ":" }))
                blocks.append((name, [line]))
            } else if !blocks.isEmpty {
                blocks[blocks.count - 1].1.append(line)
            }
        }
        return blocks.map { name, blockLines in
            let joined = blockLines.joined(separator: "\n")
            let active = joined.range(of: #"status:\s+active"#, options: .regularExpression) != nil
            let up = joined.range(of: #"<[^>]*\bUP\b"#, options: .regularExpression) != nil
            var ipv6s: [String] = []
            for l in blockLines {
                let trimmed = l.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("inet6 ") {
                    let parts = trimmed.split(separator: " ")
                    if parts.count >= 2 { ipv6s.append(String(parts[1])) }
                }
            }
            return NetInterface(name: name, active: active, up: up, ipv6: ipv6s)
        }
    }

    private static func proxyEnvironment() -> [[String]] {
        let env = ProcessInfo.processInfo.environment
        let keys = ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"]
        return keys.map { key in
            let label = key == "HTTP_PROXY" ? "HTTP_PROXY（curl 不采用）" : key
            guard let raw = env[key], !raw.isEmpty else { return [label, "未设置", "muted"] }
            if key.lowercased() == "no_proxy" {
                let entries = raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { $0.range(of: #"^[\w.*:\[\]/-]+$"#, options: .regularExpression) != nil }
                return [key, entries.isEmpty ? "已配置（详情隐藏）" : entries.joined(separator: ", "), "mono"]
            }
            return [label, sanitizeProxy(raw), "mono"]
        }
    }

    // MARK: - RFC 5389 UDP STUN Reachability Probe

    private static func probeStunUDP(timeoutSec: TimeInterval = 3.5) -> [String: Any] {
        let start = Date()
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(stunHost, String(stunPort), &hints, &res) == 0, let info = res else {
            return ["status": "dns_failed", "durationMs": Int(Date().timeIntervalSince(start) * 1000)]
        }
        defer { freeaddrinfo(res) }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            return ["status": "network_error", "durationMs": Int(Date().timeIntervalSince(start) * 1000)]
        }
        defer { Darwin.close(fd) }

        let sec = Int(timeoutSec)
        let usec = Int32((timeoutSec - Double(sec)) * 1_000_000)
        var tv = timeval(tv_sec: sec, tv_usec: usec)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var txId = [UInt8](repeating: 0, count: 12)
        for i in 0..<12 { txId[i] = UInt8.random(in: 0...255) }
        var packet = [UInt8](repeating: 0, count: 20)
        packet[0] = 0x00; packet[1] = 0x01 // Binding Request
        packet[4] = 0x21; packet[5] = 0x12; packet[6] = 0xa4; packet[7] = 0x42
        for i in 0..<12 { packet[8 + i] = txId[i] }

        let sent = Darwin.sendto(fd, packet, packet.count, 0, info.pointee.ai_addr, info.pointee.ai_addrlen)
        guard sent == packet.count else {
            return ["status": "network_error", "durationMs": Int(Date().timeIntervalSince(start) * 1000)]
        }

        var buf = [UInt8](repeating: 0, count: 1024)
        let n = Darwin.recv(fd, &buf, buf.count, 0)
        let duration = Int(Date().timeIntervalSince(start) * 1000)
        if n < 0 {
            if errno == EAGAIN || errno == EWOULDBLOCK {
                return ["status": "timeout", "durationMs": duration]
            }
            return ["status": "network_error", "durationMs": duration]
        }
        guard n >= 20, buf[0] == 0x01, buf[1] == 0x01,
              buf[4] == 0x21, buf[5] == 0x12, buf[6] == 0xa4, buf[7] == 0x42,
              Array(buf[8..<20]) == txId else {
            return ["status": "network_error", "durationMs": duration]
        }

        let msgLen = min((Int(buf[2]) << 8) | Int(buf[3]), n - 20)
        var offset = 20
        let end = 20 + msgLen
        while offset + 4 <= end {
            let attrType = (Int(buf[offset]) << 8) | Int(buf[offset + 1])
            let attrLen = (Int(buf[offset + 2]) << 8) | Int(buf[offset + 3])
            let valStart = offset + 4
            if valStart + attrLen > end { break }
            if (attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8 && buf[valStart + 1] == 0x01 {
                let cookie: [UInt8] = [0x21, 0x12, 0xa4, 0x42]
                let ip = (0..<4).map { i -> String in
                    let b = attrType == 0x0020 ? (buf[valStart + 4 + i] ^ cookie[i]) : buf[valStart + 4 + i]
                    return String(b)
                }.joined(separator: ".")
                if isPublicIPv4(ip) {
                    return ["status": "complete", "addressFamily": "IPv4", "hasPublicAddress": true, "durationMs": duration]
                }
            }
            let pad = (4 - (attrLen % 4)) % 4
            offset = valStart + attrLen + pad
        }
        return ["status": "complete", "hasPublicAddress": false, "durationMs": duration]
    }

    // MARK: - Main local scan & intelligence

    static func collectLocal() -> [String: Any] {
        let date = isoNow()
        let group = DispatchGroup()
        let lock = NSLock()
        var errors: [[String: String]] = []

        var mac: [String: Any] = [:]
        var macIPv6: [String: Any] = [:]
        var terminal: [String: Any] = [:]
        var proxyText = ""
        var dnsText = ""
        var ifconfigText = ""
        var routeText = ""
        var route6Text = ""
        var portsText = ""
        var nativeStun: [String: Any] = [:]

        let q = DispatchQueue.global(qos: .userInitiated)
        func runAsync(_ body: @escaping () -> Void) {
            group.enter()
            q.async { body(); group.leave() }
        }

        runAsync { let r = urlSessionProbe(target: probeTarget, family: "IPv4", timeoutSec: 12); lock.lock(); mac = r; lock.unlock() }
        runAsync { let r = urlSessionProbe(target: ipv6Target, family: "IPv6", timeoutSec: 6); lock.lock(); macIPv6 = r; lock.unlock() }
        runAsync { let r = terminalProbe(); lock.lock(); terminal = r; lock.unlock() }
        runAsync {
            if let t = execute("/usr/sbin/scutil", ["--proxy"]) { lock.lock(); proxyText = t; lock.unlock() }
            else { lock.lock(); errors.append(["item": "系统代理", "message": "未能读取"]); lock.unlock() }
        }
        runAsync {
            if let t = execute("/usr/sbin/scutil", ["--dns"]) { lock.lock(); dnsText = t; lock.unlock() }
            else { lock.lock(); errors.append(["item": "系统 DNS", "message": "未能读取"]); lock.unlock() }
        }
        runAsync {
            if let t = execute("/sbin/ifconfig", []) { lock.lock(); ifconfigText = t; lock.unlock() }
            else { lock.lock(); errors.append(["item": "网络接口", "message": "未能读取"]); lock.unlock() }
        }
        runAsync {
            if let t = execute("/sbin/route", ["-n", "get", "default"]) { lock.lock(); routeText = t; lock.unlock() }
            else { lock.lock(); errors.append(["item": "默认路由", "message": "未能读取"]); lock.unlock() }
        }
        runAsync {
            if let t = execute("/sbin/route", ["-n", "get", "-inet6", "default"], timeout: 3) { lock.lock(); route6Text = t; lock.unlock() }
        }
        runAsync {
            if let t = execute("/usr/sbin/networksetup", ["-listallhardwareports"]) { lock.lock(); portsText = t; lock.unlock() }
            else { lock.lock(); errors.append(["item": "硬件接口", "message": "未能读取"]); lock.unlock() }
        }
        runAsync { let r = probeStunUDP(timeoutSec: 3.5); lock.lock(); nativeStun = r; lock.unlock() }

        let device = deviceInfo()
        group.wait()

        let interfaces = parseInterfaces(ifconfigText)
        let physical = interfaces.filter { $0.name.range(of: #"^en\d+$"#, options: .regularExpression) != nil && $0.active }
        let tunnels = interfaces.filter { $0.name.range(of: #"^utun\d+$"#, options: .regularExpression) != nil && $0.up }
        let hasPublicIPv6 = (physical + tunnels).contains { iface in
            iface.ipv6.contains { addr in isPublicIP(addr.components(separatedBy: "%").first ?? addr) }
        }

        func firstInterface(in text: String) -> String? {
            for line in text.components(separatedBy: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("interface:") {
                    let v = t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                    if !v.isEmpty { return v }
                }
            }
            return nil
        }

        let routeInterface = firstInterface(in: routeText)
        let ipv6DefaultRoute = firstInterface(in: route6Text)

        var hardwareMap: [String: String] = [:]
        var currentPort: String?
        for line in portsText.components(separatedBy: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("Hardware Port:") {
                currentPort = t.dropFirst("Hardware Port:".count).trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("Device:"), let p = currentPort {
                let dev = t.dropFirst("Device:".count).trimmingCharacters(in: .whitespaces)
                hardwareMap[dev] = p
                currentPort = nil
            }
        }
        let hardwareNames = physical.compactMap { hardwareMap[$0.name] }

        var connection: [[String]] = [
            ["网络接入", hardwareNames.isEmpty ? "未取得样本" : hardwareNames.joined(separator: " / "), hardwareNames.isEmpty ? "muted" : ""],
            ["物理接口", physical.isEmpty ? "未取得样本" : physical.map(\.name).joined(separator: ", "), physical.isEmpty ? "muted" : "mono"],
            ["隧道接口", tunnels.isEmpty ? (ifconfigText.isEmpty ? "未能读取" : "未观察到") : tunnels.map(\.name).joined(separator: ", "), tunnels.isEmpty ? "muted" : "mono"],
            ["IPv4 默认路由", routeInterface ?? "未取得样本", routeInterface == nil ? "muted" : "mono"]
        ]
        if !proxyText.isEmpty {
            connection.append(contentsOf: parseProxy(proxyText))
        } else {
            for label in ["HTTP 代理", "HTTPS 代理", "SOCKS 代理", "自动代理 PAC", "自动代理发现", "代理绕过"] {
                connection.append([label, "未能读取", "muted"])
            }
        }

        let dnsResolvers = parseResolvers(dnsText)
        var expectedPort: Int? = nil
        if let httpsProxy = connection.first(where: { $0[0] == "HTTPS 代理" })?[1] {
            for prefix in ["127.0.0.1:", "localhost:", "[::1]:"] {
                if httpsProxy.hasPrefix(prefix), let port = Int(httpsProxy.dropFirst(prefix.count)) {
                    expectedPort = port
                }
            }
        }

        let proxyChain = ProxyChain.collect(expectedPort: expectedPort)
        let caps = proxyChain["capabilities"] as? [String: Any]
        let nativeProbeSummary: [String: Any] = (macIPv6["status"] as? String) == "complete"
            ? ["status": "complete", "ip": macIPv6["ip"] ?? NSNull(), "durationMs": macIPv6["durationMs"] ?? NSNull()]
            : ["status": "failed", "reason": macIPv6["reason"] ?? "network_error", "httpStatus": macIPv6["httpStatus"] ?? NSNull(), "durationMs": macIPv6["durationMs"] ?? NSNull()]

        let diagnostics: [String: Any] = [
            "ipv6": [
                "hasPublicAddress": ifconfigText.isEmpty ? NSNull() : hasPublicIPv6,
                "defaultRoute": ipv6DefaultRoute ?? NSNull(),
                "proxyConfigured": expectedPort != nil,
                "proxyIPv6Enabled": caps?["ipv6"] ?? NSNull(),
                "nativeProbe": nativeProbeSummary
            ],
            "webrtc": [
                "proxyUdpEnabled": caps?["udp"] ?? NSNull(),
                "udpDisabledNodes": (caps?["udpDisabledNodes"] as? [String]) ?? [],
                "proxyTunEnabled": caps?["tun"] ?? NSNull(),
                "nativeStun": nativeStun
            ]
        ]

        return [
            "id": UUID().uuidString.lowercased(),
            "date": date,
            "device": device,
            "sources": [mac, terminal],
            "connection": connection,
            "terminalProxy": proxyEnvironment(),
            "proxyChain": proxyChain,
            "diagnostics": diagnostics,
            "dnsResolvers": dnsResolvers,
            "dnsStatus": dnsResolvers.isEmpty ? "unavailable" : "configured",
            "dnsSummary": dnsResolvers.isEmpty ? "系统 DNS 未能读取" : "已读取 \(dnsResolvers.count) 个系统 DNS 地址",
            "errors": errors
        ]
    }

    private static func fetchJSONSync(session: URLSession, urlString: String) -> (obj: [String: Any]?, err: String) {
        guard let url = URL(string: urlString) else { return (nil, "bad_url") }
        var req = URLRequest(url: url)
        req.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        let sem = DispatchSemaphore(value: 0)
        var out: [String: Any]? = nil
        var errCode = "timeout"
        let task = session.dataTask(with: req) { data, response, error in
            defer { sem.signal() }
            if let error {
                errCode = classifyURLError(error)
                return
            }
            guard let http = response as? HTTPURLResponse else {
                errCode = "no_http"
                return
            }
            guard http.statusCode == 200 else {
                errCode = "HTTP \(http.statusCode)"
                return
            }
            guard let data, data.count < 65536,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                errCode = "invalid_json"
                return
            }
            out = obj
            errCode = ""
        }
        task.resume()
        if sem.wait(timeout: .now() + 7) == .timedOut {
            task.cancel()
            return (nil, "timeout")
        }
        return (out, errCode)
    }

    private static func fetchJSONCurl(urlString: String) -> [String: Any]? {
        let args = [
            "--disable", "--fail", "--silent",
            "--max-time", "6", "--connect-timeout", "4",
            "--proto", "=https", "--max-redirs", "1",
            "--header", "Accept: application/json",
            urlString
        ]
        guard let text = execute("/usr/bin/curl", args, timeout: 7),
              let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return obj
    }

    private static func validCC(_ value: Any?) -> String? {
        guard let cc = value as? String, cc.count == 2, cc.allSatisfy({ $0 >= "A" && $0 <= "Z" }) else { return nil }
        return cc
    }

    private static func jsonVal(_ value: Any?) -> Any { value ?? NSNull() }

    private static let proxyCheckTypes: [String: String] = [
        "Residential": "住宅 / 家宽",
        "Hosting": "机房 / 数据中心",
        "DCH": "机房 / 数据中心",
        "Business": "商业宽带",
        "Wireless": "移动网络",
        "Mobile": "移动网络",
        "VPN": "VPN / 代理",
        "Compromised Server": "受控服务器",
        "TOR": "Tor 出口"
    ]

    private static func parseGeoRecord(provider: String, ip: String, obj: [String: Any]) -> [String: Any]? {
        if provider == "proxycheck.io" {
            guard (obj["status"] as? String) == "ok",
                  let entry = obj[ip] as? [String: Any] else { return nil }
            let cc = validCC(entry["isocode"]) ?? ""
            let country = cc.isEmpty ? "" : (chinese.localizedString(forRegionCode: cc) ?? cc)
            let city = (entry["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (entry["timezone"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let rawAsn = ((entry["asn"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            let asn: String? = (rawAsn.hasPrefix("AS") && rawAsn.dropFirst(2).allSatisfy(\.isNumber) && rawAsn.count > 2) ? rawAsn : nil
            let org = (entry["provider"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (entry["organisation"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let proxyStr = entry["proxy"] as? String
            let proxyFlag: Bool? = proxyStr == "yes" ? true : (proxyStr == "no" ? false : nil)
            let rawType = ((entry["type"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            let mappedType = proxyCheckTypes[rawType]
            let riskInt = (entry["risk"] as? Int).flatMap { ($0 >= 0 && $0 <= 100) ? $0 : nil }
            let subnetDevices = ((entry["devices"] as? [String: Any])?["subnet"] as? Int).flatMap { $0 >= 0 ? $0 : nil }
            let isVpn: Bool? = rawType == "VPN" ? true : (proxyFlag == false ? false : nil)
            let isTor: Bool? = rawType == "TOR" ? true : (proxyFlag == false ? false : nil)
            let isDC: Bool? = (rawType == "Hosting" || rawType == "DCH") ? true : ((rawType == "Residential" || rawType == "Wireless") ? false : nil)
            let isMob: Bool? = (rawType == "Wireless" || rawType == "Mobile") ? true : nil
            let signals: [String: Any] = [
                "source": "proxycheck.io",
                "score": jsonVal(riskInt),
                "isProxy": jsonVal(proxyFlag),
                "isVpn": jsonVal(isVpn),
                "isTor": jsonVal(isTor),
                "isDatacenter": jsonVal(isDC),
                "isMobile": jsonVal(isMob),
                "subnetDevices": jsonVal(subnetDevices)
            ]
            return [
                "ip": ip, "status": "complete", "source": "proxycheck.io", "sourceUrl": "https://proxycheck.io/api/", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asn ?? NSNull(),
                "org": org ?? NSNull(), "organization": org ?? NSNull(), "isp": org ?? NSNull(),
                "networkType": mappedType ?? NSNull(),
                "puritySignals": signals
            ]
        }
        guard (obj["ip"] as? String) == ip else { return nil }
        if provider == "ipquery.io" {
            guard let loc = obj["location"] as? [String: Any],
                  let cc = validCC(loc["country_code"]) else { return nil }
            let country = chinese.localizedString(forRegionCode: cc) ?? (loc["country"] as? String ?? cc)
            let city = (loc["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (loc["timezone"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let ispDict = obj["isp"] as? [String: Any]
            let rawAsn = ((ispDict?["asn"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            var asn: String? = nil
            if rawAsn.hasPrefix("AS") && rawAsn.dropFirst(2).allSatisfy(\.isNumber) && rawAsn.count > 2 {
                asn = rawAsn
            } else if !rawAsn.isEmpty && rawAsn.allSatisfy(\.isNumber) {
                asn = "AS\(rawAsn)"
            }
            let org = (ispDict?["org"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (ispDict?["isp"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let isp = (ispDict?["isp"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? org
            let r = obj["risk"] as? [String: Any]
            let isDC = r?["is_datacenter"] as? Bool
            let isMob = r?["is_mobile"] as? Bool
            let isVpn = r?["is_vpn"] as? Bool
            let isProxy = r?["is_proxy"] as? Bool
            let isTor = r?["is_tor"] as? Bool
            let riskScore = (r?["risk_score"] as? Int).flatMap { ($0 >= 0 && $0 <= 100) ? $0 : nil }
            let netType: String?
            if isDC == true { netType = "机房 / 数据中心" }
            else if isMob == true { netType = "移动网络" }
            else if isDC == false && isMob == false { netType = "非机房（疑似宽带）" }
            else { netType = nil }
            var rec: [String: Any] = [
                "ip": ip, "status": "complete", "source": "ipquery.io", "sourceUrl": "https://ipquery.io/", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asn ?? NSNull(),
                "org": org ?? NSNull(), "organization": org ?? NSNull(), "isp": isp ?? NSNull(),
                "networkType": netType ?? NSNull()
            ]
            if r != nil {
                rec["puritySignals"] = [
                    "source": "ipquery.io",
                    "score": jsonVal(riskScore),
                    "isProxy": jsonVal(isProxy),
                    "isVpn": jsonVal(isVpn),
                    "isTor": jsonVal(isTor),
                    "isDatacenter": jsonVal(isDC),
                    "isMobile": jsonVal(isMob),
                    "subnetDevices": NSNull()
                ]
            }
            return rec
        }
        if provider == "ipwho.is" {
            guard (obj["success"] as? Bool) == true, let cc = validCC(obj["country_code"]) else { return nil }
            let country = chinese.localizedString(forRegionCode: cc) ?? (obj["country"] as? String ?? cc)
            let city = (obj["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (obj["timezone"] as? [String: Any])?["id"] as? String
            let conn = obj["connection"] as? [String: Any]
            let asnInt = conn?["asn"] as? Int
            let org = conn?["org"] as? String
            let isp = conn?["isp"] as? String
            return [
                "ip": ip, "status": "complete", "source": "ipwho.is", "sourceUrl": "https://ipwhois.io/documentation", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asnInt.map { "AS\($0)" } ?? NSNull(),
                "org": org ?? NSNull(), "organization": org ?? NSNull(), "isp": isp ?? NSNull(), "networkType": NSNull()
            ]
        }
        if provider == "ipinfo.io" {
            guard let cc = validCC(obj["country"]) else { return nil }
            let country = chinese.localizedString(forRegionCode: cc) ?? cc
            let city = (obj["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (obj["timezone"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let rawOrg = ((obj["org"] as? String) ?? "").trimmingCharacters(in: .whitespaces)
            var asn: String? = nil
            var org: String? = rawOrg.isEmpty ? nil : rawOrg
            if rawOrg.hasPrefix("AS") {
                let parts = rawOrg.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
                if let first = parts.first, first.dropFirst(2).allSatisfy(\.isNumber), first.count > 2 {
                    asn = String(first)
                    if parts.count > 1 {
                        let rest = String(parts[1]).trimmingCharacters(in: .whitespaces)
                        if !rest.isEmpty { org = rest }
                    }
                }
            }
            return [
                "ip": ip, "status": "complete", "source": "ipinfo.io", "sourceUrl": "https://ipinfo.io/developers", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asn ?? NSNull(),
                "org": org ?? NSNull(), "organization": org ?? NSNull(), "isp": org ?? NSNull(), "networkType": NSNull()
            ]
        }
        if provider == "geojs.io" {
            guard let cc = validCC(obj["country_code"]) else { return nil }
            let country = chinese.localizedString(forRegionCode: cc) ?? (obj["country"] as? String ?? cc)
            let city = (obj["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (obj["timezone"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let asnInt = obj["asn"] as? Int
            let rawOrg = (obj["organization_name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (obj["organization"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            return [
                "ip": ip, "status": "complete", "source": "geojs.io", "sourceUrl": "https://www.geojs.io/", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asnInt.map { "AS\($0)" } ?? NSNull(),
                "org": rawOrg ?? NSNull(), "organization": rawOrg ?? NSNull(), "isp": rawOrg ?? NSNull(), "networkType": NSNull()
            ]
        }
        if provider == "ip.sb" {
            guard let cc = validCC(obj["country_code"]) else { return nil }
            let country = chinese.localizedString(forRegionCode: cc) ?? (obj["country"] as? String ?? cc)
            let city = (obj["city"] as? String) ?? ""
            let location = [country, city].filter { !$0.isEmpty }.joined(separator: " · ")
            let tz = (obj["timezone"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let asnInt = obj["asn"] as? Int
            let org = (obj["asn_organization"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (obj["organization"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            let isp = (obj["isp"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? org
            return [
                "ip": ip, "status": "complete", "source": "ip.sb", "sourceUrl": "https://ip.sb/api/", "date": isoNow(),
                "countryCode": cc, "country": country, "city": city, "location": location,
                "timeZone": tz ?? NSNull(), "asn": asnInt.map { "AS\($0)" } ?? NSNull(),
                "org": org ?? NSNull(), "organization": org ?? NSNull(), "isp": isp ?? NSNull(), "networkType": NSNull()
            ]
        }
        return nil
    }

    private static func mergeGeoRecords(_ valid: [[String: Any]]) -> [String: Any]? {
        let geoValid = valid.filter { validCC($0["countryCode"]) != nil }
        guard var best = geoValid.first(where: { !($0["timeZone"] is NSNull) && !($0["asn"] is NSNull) })
            ?? geoValid.first(where: { !($0["timeZone"] is NSNull) })
            ?? geoValid.first else {
            return nil
        }

        var countrySet = Set<String>()
        var countries: [String] = []
        var consensusSources: [[String: String]] = []
        for rec in geoValid {
            if let cc = rec["countryCode"] as? String {
                if countrySet.insert(cc).inserted { countries.append(cc) }
                consensusSources.append([
                    "name": (rec["source"] as? String) ?? "",
                    "countryCode": cc,
                    "city": (rec["city"] as? String) ?? ""
                ])
            }
        }
        best["geoConsensus"] = [
            "sourceCount": geoValid.count,
            "countries": countries,
            "consistent": countries.count == 1,
            "sources": consensusSources
        ]

        let proxyCheck = valid.first(where: { ($0["source"] as? String) == "proxycheck.io" })
        let ipQuery = valid.first(where: { ($0["source"] as? String) == "ipquery.io" })
        let signals = [proxyCheck?["puritySignals"] as? [String: Any], ipQuery?["puritySignals"] as? [String: Any]].compactMap { $0 }

        var netType = (proxyCheck?["networkType"] as? String) ?? (ipQuery?["networkType"] as? String)
        var netTypeSource: String? = (proxyCheck?["networkType"] is String) ? "proxycheck.io" : ((ipQuery?["networkType"] is String) ? "ipquery.io" : nil)
        if netType == "商业宽带", ((ipQuery?["puritySignals"] as? [String: Any])?["isDatacenter"] as? Bool) == true {
            netType = "机房 / 商宽"
            netTypeSource = "proxycheck.io + ipquery.io"
        }
        best["networkType"] = netType ?? NSNull()
        best["networkTypeSource"] = netTypeSource ?? NSNull()

        func combineBool(_ key: String) -> Bool? {
            let vals = signals.compactMap { $0[key] as? Bool }
            return vals.isEmpty ? nil : vals.contains(true)
        }
        let isVpn = combineBool("isVpn")
        let isProxy = combineBool("isProxy")
        let isTor = combineBool("isTor")
        let isDC = combineBool("isDatacenter")
        let isMob = combineBool("isMobile")

        if !signals.isEmpty {
            let scoreEntries: [[String: Any]] = signals.compactMap { sig in
                guard let score = sig["score"] as? Int, let name = sig["source"] as? String else { return nil }
                return ["name": name, "score": score]
            }
            let maxScore = scoreEntries.compactMap { $0["score"] as? Int }.max()
            let subnetDevices = (proxyCheck?["puritySignals"] as? [String: Any])?["subnetDevices"] as? Int
            best["purity"] = [
                "score": jsonVal(maxScore),
                "sources": scoreEntries,
                "isDatacenter": jsonVal(isDC),
                "isMobile": jsonVal(isMob),
                "isVpn": jsonVal(isVpn),
                "isProxy": jsonVal(isProxy),
                "isTor": jsonVal(isTor),
                "subnetDevices": jsonVal(subnetDevices)
            ]
        }

        if let v = isVpn, let p = isProxy, let t = isTor {
            let srcNames = signals.compactMap { $0["source"] as? String }.joined(separator: " + ")
            best["privacy"] = [
                "status": "complete",
                "vpn": v,
                "proxy": p,
                "tor": t,
                "source": srcNames
            ]
        }

        best.removeValue(forKey: "puritySignals")
        return best
    }

    static func collectIntelligence(ips: [String]) -> [String: Any] {
        let group = DispatchGroup()
        let lock = NSLock()
        var records = Array<[String: Any]>(repeating: [:], count: ips.count)

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 7
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let q = DispatchQueue.global(qos: .userInitiated)
        for (index, ip) in ips.enumerated() {
            group.enter()
            q.async {
                defer { group.leave() }
                let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ip
                let providers: [(String, String)] = [
                    ("ipquery.io", "https://api.ipquery.io/\(encoded)"),
                    ("ipwho.is", "https://ipwho.is/\(encoded)"),
                    ("ipinfo.io", "https://ipinfo.io/\(encoded)/json"),
                    ("geojs.io", "https://get.geojs.io/v1/ip/geo/\(encoded).json"),
                    ("ip.sb", "https://api.ip.sb/geoip/\(encoded)"),
                    ("proxycheck.io", "https://proxycheck.io/v2/\(encoded)?vpn=1&asn=1&risk=1")
                ]

                let subGroup = DispatchGroup()
                let subLock = NSLock()
                var validResults: [(Int, [String: Any])] = []
                var diagErrors: [String] = []

                for (pIdx, (name, urlString)) in providers.enumerated() {
                    subGroup.enter()
                    q.async {
                        defer { subGroup.leave() }
                        let (obj, err) = fetchJSONSync(session: session, urlString: urlString)
                        if let obj, let parsed = parseGeoRecord(provider: name, ip: ip, obj: obj) {
                            subLock.lock(); validResults.append((pIdx, parsed)); subLock.unlock()
                        } else {
                            let reason = err.isEmpty ? "invalid_data" : err
                            subLock.lock(); diagErrors.append("\(name): \(reason)"); subLock.unlock()
                        }
                    }
                }
                subGroup.wait()

                validResults.sort { $0.0 < $1.0 }
                var resolved = mergeGeoRecords(validResults.map(\.1))

                // Final curl fallback in case URLSession proxy/TLS failed while process/TUN curl succeeds
                if resolved == nil {
                    var curlValid: [[String: Any]] = []
                    for (name, urlString) in [providers[0], providers[5], providers[3], providers[2]] {
                        if let obj = fetchJSONCurl(urlString: urlString),
                           let parsed = parseGeoRecord(provider: name, ip: ip, obj: obj) {
                            curlValid.append(parsed)
                        }
                    }
                    resolved = mergeGeoRecords(curlValid)
                }

                let errorSummary = diagErrors.isEmpty ? "情报查询失败或超时" : "查询失败（\(diagErrors.prefix(3).joined(separator: "; "))）"
                let finalRecord = resolved ?? [
                    "ip": ip, "status": "failed", "source": "ipquery.io",
                    "sourceUrl": "https://ipquery.io/", "date": isoNow(),
                    "error": errorSummary
                ]
                lock.lock(); records[index] = finalRecord; lock.unlock()
            }
        }

        group.wait()
        let errs = records.compactMap { rec -> [String: String]? in
            guard (rec["status"] as? String) != "complete",
                  let ip = rec["ip"] as? String,
                  let msg = rec["error"] as? String else { return nil }
            return ["item": ip, "message": msg]
        }
        return ["records": records, "errors": errs]
    }
}
