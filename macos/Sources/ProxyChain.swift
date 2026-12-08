import Foundation
import Darwin

enum ProxyChain {
    private static let allowedPaths: Set<String> = ["/version", "/configs", "/rules", "/proxies", "/connections"]
    private static let probeHosts: Set<String> = ["api.ipify.org", "api6.ipify.org", "api64.ipify.org"]
    private static let clientName = "Clash Verge / Mihomo"

    private static func isoNow() -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: Date())
    }

    private static func safeLabel(_ value: Any?) -> String {
        guard let str = value as? String else { return "" }
        let lower = str.lowercased()
        if str.contains("://") || str.contains("@") || lower.contains("token=") || lower.contains("secret=") || lower.contains("password=") {
            return "节点名称已隐藏"
        }
        let cleaned = str.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7f }
        return String(String.UnicodeScalarView(cleaned).prefix(120))
    }

    private static func unavailable(_ error: String, checkedAt: String = isoNow(), capabilities: [String: Any]? = nil) -> [String: Any] {
        var out: [String: Any] = [
            "status": "unavailable",
            "client": clientName,
            "nodes": [] as [[String: Any]],
            "basis": "configuration",
            "rule": NSNull(),
            "checkedAt": checkedAt,
            "observations": [] as [[String: Any]],
            "error": error
        ]
        if let capabilities { out["capabilities"] = capabilities }
        return out
    }

    private static func discoverSocket() -> (path: String?, error: String?) {
        let uid = getuid()
        var candidates: [String] = [
            "/var/run/clash-verge-service/users/\(uid)/verge-mihomo.sock",
            URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("verge-mihomo.sock").path,
            "/tmp/verge-mihomo.sock"
        ]
        // Deduplicate preserving order
        var seen = Set<String>()
        candidates = candidates.filter { seen.insert($0).inserted }

        var denied = false
        for path in candidates {
            var st = stat()
            if lstat(path, &st) == 0 {
                let isSock = (st.st_mode & S_IFMT) == S_IFSOCK
                let isLink = (st.st_mode & S_IFMT) == S_IFLNK
                if isSock && !isLink && (st.st_uid == 0 || st.st_uid == uid) {
                    return (path, nil)
                }
            } else if errno == EACCES || errno == EPERM {
                denied = true
            }
        }
        return (nil, denied ? "没有读取代理接口的权限" : "未找到可读取的代理接口")
    }

    private enum SocketError: Error {
        case unsupportedPath, permissionDenied, timeout, unavailable, tooLarge, invalidJSON
    }

    private static func getJSON(socketPath: String, path: String) throws -> [String: Any] {
        guard allowedPaths.contains(path) else { throw SocketError.unsupportedPath }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketError.unavailable }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 500_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        let utf8 = Array(socketPath.utf8)
        guard utf8.count < maxPathLen else { throw SocketError.unavailable }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: utf8)
            raw[utf8.count] = 0
        }

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connectResult != 0 {
            if errno == EACCES || errno == EPERM { throw SocketError.permissionDenied }
            throw SocketError.unavailable
        }

        let reqText = "GET \(path) HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        let reqBytes = Array(reqText.utf8)
        var sent = 0
        while sent < reqBytes.count {
            let n = reqBytes.withUnsafeBytes { ptr in
                Darwin.send(fd, ptr.baseAddress!.advanced(by: sent), reqBytes.count - sent, 0)
            }
            if n <= 0 { throw SocketError.unavailable }
            sent += n
        }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 16384)
        let deadline = Date().addingTimeInterval(2.0)
        while true {
            if Date() > deadline { throw SocketError.timeout }
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n > 0 {
                data.append(contentsOf: buf[0..<n])
                if data.count > 1024 * 1024 + 8192 { throw SocketError.tooLarge }
            } else if n == 0 {
                break
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK { throw SocketError.timeout }
                throw SocketError.unavailable
            }
        }

        let separator = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: separator) else { throw SocketError.invalidJSON }
        let headerData = data.subdata(in: 0..<range.lowerBound)
        guard let headerText = String(data: headerData, encoding: .utf8),
              let statusLine = headerText.components(separatedBy: "\r\n").first,
              statusLine.contains(" 200 ") else {
            throw SocketError.unavailable
        }

        var bodyData = data.subdata(in: range.upperBound..<data.count)
        if headerText.lowercased().contains("transfer-encoding: chunked") {
            bodyData = decodeChunked(bodyData)
        }
        guard bodyData.count <= 1024 * 1024 else { throw SocketError.tooLarge }
        guard let obj = try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any] else {
            throw SocketError.invalidJSON
        }
        return obj
    }

    private static func decodeChunked(_ input: Data) -> Data {
        var out = Data()
        var idx = input.startIndex
        let crlf = Data("\r\n".utf8)
        while idx < input.endIndex {
            guard let lineEnd = input.range(of: crlf, in: idx..<input.endIndex) else { break }
            let sizeStr = String(data: input.subdata(in: idx..<lineEnd.lowerBound), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .components(separatedBy: ";").first ?? ""
            guard let size = Int(sizeStr, radix: 16), size > 0 else { break }
            let chunkStart = lineEnd.upperBound
            let chunkEnd = min(chunkStart + size, input.endIndex)
            out.append(input.subdata(in: chunkStart..<chunkEnd))
            idx = min(chunkEnd + 2, input.endIndex)
        }
        return out
    }

    private static func resolveDefaultChain(configs: [String: Any], rules: [String: Any], proxies: [String: Any], checkedAt: String) -> [String: Any] {
        let ipv6Cap: Any = (configs["ipv6"] as? Bool) ?? NSNull()
        let tunDict = configs["tun"] as? [String: Any]
        let tunCap: Any = (tunDict?["enable"] as? Bool) ?? NSNull()
        let baseCaps: [String: Any] = [
            "ipv6": ipv6Cap,
            "tun": tunCap,
            "udp": NSNull(),
            "udpDisabledNodes": [] as [String]
        ]

        guard (configs["mode"] as? String) == "rule" else {
            return unavailable("当前代理未使用规则模式", checkedAt: checkedAt, capabilities: baseCaps)
        }
        guard let rulesList = rules["rules"] as? [[String: Any]],
              let match = rulesList.first(where: { ($0["type"] as? String) == "Match" && ($0["disabled"] as? Bool) != true }),
              let matchProxy = match["proxy"] as? String, !matchProxy.isEmpty else {
            return unavailable("没有可读取的默认代理规则", checkedAt: checkedAt, capabilities: baseCaps)
        }
        guard let map = proxies["proxies"] as? [String: [String: Any]] else {
            return unavailable("未能读取默认节点信息", checkedAt: checkedAt, capabilities: baseCaps)
        }

        var visited = Set<String>()
        var udpFlags: [Bool] = []
        var udpDisabledNodes: [String] = []

        func visit(_ name: String, depth: Int) throws -> [[String: String]] {
            if depth > 12 || visited.contains(name) {
                throw NSError(domain: "ProxyChain", code: 1, userInfo: [NSLocalizedDescriptionKey: "代理配置存在循环或过长的依赖"])
            }
            guard let item = map[name], let type = item["type"] as? String else {
                throw NSError(domain: "ProxyChain", code: 2, userInfo: [NSLocalizedDescriptionKey: "默认规则指向的节点未能读取"])
            }
            visited.insert(name)
            if item["all"] is [Any] {
                guard let now = item["now"] as? String, !now.isEmpty else {
                    throw NSError(domain: "ProxyChain", code: 3, userInfo: [NSLocalizedDescriptionKey: "默认策略没有固定选中的节点"])
                }
                return try visit(now, depth: depth + 1)
            }
            let label = safeLabel(name)
            if let udp = item["udp"] as? Bool {
                udpFlags.append(udp)
                if !udp { udpDisabledNodes.append(label) }
            }
            var preceding: [[String: String]] = []
            if let dep = item["dialer-proxy"] as? String, !dep.isEmpty {
                preceding = try visit(dep, depth: depth + 1)
            }
            return preceding + [["name": label, "type": safeLabel(type)]]
        }

        do {
            let nodes = try visit(matchProxy, depth: 0)
            let udpCap: Any
            if !udpDisabledNodes.isEmpty {
                udpCap = false
            } else if udpFlags.count == nodes.count && !udpFlags.isEmpty {
                udpCap = true
            } else {
                udpCap = NSNull()
            }
            let caps: [String: Any] = [
                "ipv6": ipv6Cap,
                "tun": tunCap,
                "udp": udpCap,
                "udpDisabledNodes": udpDisabledNodes
            ]
            return [
                "status": "complete",
                "client": clientName,
                "nodes": nodes,
                "capabilities": caps,
                "basis": "configuration",
                "rule": ["type": "Match", "target": safeLabel(matchProxy)],
                "checkedAt": checkedAt,
                "observations": [] as [[String: Any]]
            ]
        } catch {
            return unavailable(error.localizedDescription, checkedAt: checkedAt, capabilities: baseCaps)
        }
    }

    private static func selectProbeObservations(_ data: [String: Any]) -> [[String: Any]] {
        guard let list = data["connections"] as? [[String: Any]] else { return [] }
        let now = Date()
        let parser = ISO8601DateFormatter()
        parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let fallbackParser = ISO8601DateFormatter()
        fallbackParser.formatOptions = [.withInternetDateTime]

        var out: [[String: Any]] = []
        for conn in list {
            guard let meta = conn["metadata"] as? [String: Any],
                  let host = meta["host"] as? String, probeHosts.contains(host),
                  let startStr = conn["start"] as? String,
                  let startDate = parser.date(from: startStr) ?? fallbackParser.date(from: startStr),
                  startDate <= now, now.timeIntervalSince(startDate) <= 30,
                  let chains = conn["chains"] as? [String], !chains.isEmpty else { continue }
            out.append([
                "target": host,
                "nodes": Array(chains.prefix(12)).map { safeLabel($0) },
                "startedAt": startStr,
                "basis": "target-connection",
                "associatedWithCurrentScan": false
            ])
            if out.count >= 12 { break }
        }
        return out
    }

    static func collect(expectedPort: Int?) -> [String: Any] {
        let checkedAt = isoNow()
        let found = discoverSocket()
        guard let socketPath = found.path else {
            return unavailable(found.error ?? "未找到可读取的代理接口", checkedAt: checkedAt)
        }
        do {
            let version = try getJSON(socketPath: socketPath, path: "/version")
            guard (version["meta"] as? Bool) == true, version["version"] is String else {
                return unavailable("当前代理接口暂不支持读取节点", checkedAt: checkedAt)
            }
            let configs = try getJSON(socketPath: socketPath, path: "/configs")
            if let expectedPort {
                let ports = ["mixed-port", "port", "socks-port"].compactMap { configs[$0] as? Int }
                if !ports.contains(expectedPort) {
                    return unavailable("代理核心端口与系统代理不一致", checkedAt: checkedAt)
                }
            }
            let rules = try getJSON(socketPath: socketPath, path: "/rules")
            let proxies = try getJSON(socketPath: socketPath, path: "/proxies")
            var chain = resolveDefaultChain(configs: configs, rules: rules, proxies: proxies, checkedAt: checkedAt)
            if let conns = try? getJSON(socketPath: socketPath, path: "/connections") {
                chain["observations"] = selectProbeObservations(conns)
            }
            return chain
        } catch SocketError.timeout {
            return unavailable("读取代理接口超时", checkedAt: checkedAt)
        } catch SocketError.tooLarge {
            return unavailable("代理节点过多，暂时无法读取", checkedAt: checkedAt)
        } catch SocketError.invalidJSON {
            return unavailable("代理接口返回的数据无法识别", checkedAt: checkedAt)
        } catch SocketError.permissionDenied {
            return unavailable("没有读取代理接口的权限", checkedAt: checkedAt)
        } catch {
            return unavailable("代理接口未响应，请确认代理软件正在运行", checkedAt: checkedAt)
        }
    }
}
