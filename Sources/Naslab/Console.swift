import Foundation
import Security
import CryptoKit

/// Secrets of the Tenable consoles, kept in the macOS keychain and nowhere else.
enum Keychain {
    private static let service = "io.github.blckdvc.Naslab.consoles"

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func load(_ account: String) -> String? {
        guard !Demo.enabled else { return nil }
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func save(_ account: String, _ value: String) {
        guard !Demo.enabled else { return }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        SecItemDelete(query(account) as CFDictionary)
        guard !trimmed.isEmpty else { return }
        var q = query(account)
        q[kSecValueData as String] = Data(trimmed.utf8)
        SecItemAdd(q as CFDictionary, nil)
    }

    static func delete(_ account: String) {
        guard !Demo.enabled else { return }
        SecItemDelete(query(account) as CFDictionary)
    }
}

/// The Tenable console that manages the scanners.
enum ConsoleKind: String, CaseIterable, Identifiable {
    case securityCenter, vulnerabilityManagement
    var id: String { rawValue }

    var title: String {
        switch self {
        case .securityCenter: return "Tenable Security Center"
        case .vulnerabilityManagement: return "Tenable Vulnerability Management"
        }
    }

    var accessAccount: String { self == .securityCenter ? "sc-access" : "tvm-access" }
    var secretAccount: String { self == .securityCenter ? "sc-secret" : "tvm-secret" }
    var urlKey: String { self == .securityCenter ? "scURL" : "tvmURL" }
    static let cloudURL = "https://cloud.tenable.com"

    /// The address of the console, cleaned up; nil when it is missing or not HTTPS.
    var baseURL: URL? {
        if Demo.enabled { return URL(string: self == .securityCenter ? "https://sc.demo.example" : ConsoleKind.cloudURL) }
        var s = (NessusSettings.store.string(forKey: urlKey) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { s = self == .vulnerabilityManagement ? ConsoleKind.cloudURL : "" }
        guard !s.isEmpty else { return nil }
        if !s.contains("://") { s = "https://" + s }
        while s.hasSuffix("/") { s.removeLast() }
        if s.lowercased().hasSuffix("/rest") { s.removeLast(5) }
        guard let url = URL(string: s), url.scheme?.lowercased() == "https", url.host != nil else { return nil }
        return url
    }

    var hasKeys: Bool {
        Demo.enabled || (Keychain.load(accessAccount) != nil && Keychain.load(secretAccount) != nil)
    }

    var isConfigured: Bool { baseURL != nil && hasKeys }
}

/// Accepts the self-signed certificate of a lab Security Center, when the user asked for it in Settings.
/// The first certificate seen is remembered; a different one later is refused until the user forgets it.
final class SelfSignedTrust: NSObject, URLSessionDelegate, @unchecked Sendable {
    static let shared = SelfSignedTrust()
    static let enabledKey = "scAllowSelfSigned"
    static let pinKey = "scPinnedCertificate"
    lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
    /// Set when a connection was refused because the certificate is not the remembered one.
    var changed = false

    /// Used by `--console-selftest` only: a host and a pin kept in memory, away from the user's settings.
    nonisolated(unsafe) static var test: (host: String, on: Bool, pin: String?)?

    static var enabled: Bool { test?.on ?? (!Demo.enabled && NessusSettings.store.bool(forKey: enabledKey)) }
    static var pinned: String? { test != nil ? test?.pin : NessusSettings.store.string(forKey: pinKey) }
    private static func remember(_ print: String) {
        if test != nil { test?.pin = print } else { NessusSettings.store.set(print, forKey: pinKey) }
    }
    static func forget() { NessusSettings.store.removeObject(forKey: pinKey) }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              challenge.protectionSpace.host == (SelfSignedTrust.test?.host ?? ConsoleKind.securityCenter.baseURL?.host) else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        // A certificate macOS already trusts needs no exception.
        if SecTrustEvaluateWithError(trust, nil) {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let print = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02X", $0) }.joined(separator: ":")
        if let pinned = SelfSignedTrust.pinned, pinned != print {
            changed = true
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        SelfSignedTrust.remember(print)
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}

enum ConsoleError: LocalizedError {
    case certificateChanged
    case notConfigured
    case http(Int, String)
    case api(String)
    case network(String)
    case package(String)

    var errorDescription: String? {
        switch self {
        case .certificateChanged:
            return L("Le certificat de Security Center n'est plus celui que NASLab avait retenu. Si c'est attendu, cliquez sur « Oublier le certificat » dans les réglages, puis renvoyez.")
        case .notConfigured:
            return L("Cette console n'est pas configurée. Indiquez son adresse et ses clés d'API dans les réglages, section « Consoles Tenable ».")
        case .network(let m):
            return L("Connexion à la console impossible : %@ Si Security Center utilise un certificat auto-signé, cochez « Accepter un certificat auto-signé » dans les réglages.", m)
        case .api(let m):
            return L("La console a refusé la demande : %@", m)
        case .package(let m):
            return L("Le paquet n'a pas pu être créé : %@", m)
        case .http(let code, let m):
            switch code {
            case 401, 403: return L("Les clés d'API sont refusées, ou ce compte n'a pas le droit de faire cette opération.")
            case 404: return L("La console ne connaît pas cette opération : vérifiez son adresse et sa version.")
            default: return L("La console a répondu par une erreur %d : %@", code, m)
            }
        }
    }
}

/// Builds the package Tenable Security Center expects for custom plugins, and talks to the consoles.
enum Console {
    // MARK: Package

    /// A plain ustar archive: no extended attributes or resource forks, which the consoles reject.
    static func tar(_ files: [(name: String, data: Data)]) -> Data {
        var out = Data()
        let now = Int(Date().timeIntervalSince1970)
        for f in files {
            var h = [UInt8](repeating: 0, count: 512)
            func put(_ s: String, _ offset: Int, _ length: Int) {
                let bytes = Array(s.utf8.prefix(length))
                h.replaceSubrange(offset..<(offset + bytes.count), with: bytes)
            }
            put(f.name, 0, 100)
            put("0000644", 100, 8)
            put("0000000", 108, 8)
            put("0000000", 116, 8)
            put(String(format: "%011o", f.data.count), 124, 12)
            put(String(format: "%011o", now), 136, 12)
            put("        ", 148, 8)
            h[156] = 48
            put("ustar", 257, 6)
            put("00", 263, 2)
            put("root", 265, 32)
            put("root", 297, 32)
            let sum = h.reduce(0) { $0 + Int($1) }
            put(String(format: "%06o", sum), 148, 6)
            h[154] = 0
            h[155] = 32
            out.append(contentsOf: h)
            out.append(f.data)
            out.append(Data(count: (512 - f.data.count % 512) % 512))
        }
        out.append(Data(count: 1024))
        return out
    }

    static func gzip(_ data: Data) throws -> Data {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("naslab-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let input = dir.appendingPathComponent("archive.tar")
        try data.write(to: input)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        p.arguments = ["-n", "-c", input.path]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = Pipe()
        try p.run()
        let out = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0, !out.isEmpty else { throw ConsoleError.package("gzip") }
        return out
    }

    /// PLUGIN_SET: a date two minutes in the future, as Security Center asks.
    static func feedInfo(date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMddHHmm"
        return "PLUGIN_SET = \"\(f.string(from: date.addingTimeInterval(120)))\";\nPLUGIN_FEED = \"Custom\";\n"
    }

    /// The .tar.gz to upload in Security Center: custom_feed_info.inc and custom_nasl_archive.tar.gz.
    static func pluginPackage(_ plugins: [(name: String, source: String)]) throws -> Data {
        guard !plugins.isEmpty else { throw ConsoleError.package(L("aucun plugin choisi")) }
        if let long = plugins.first(where: { $0.name.utf8.count > 99 }) { throw ConsoleError.package(long.name) }
        let inner = try gzip(tar(plugins.map { ($0.name, Data($0.source.utf8)) }))
        return try gzip(tar([("custom_feed_info.inc", Data(feedInfo().utf8)), ("custom_nasl_archive.tar.gz", inner)]))
    }

    static var packageName: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmm"
        return "naslab-custom-plugins-\(f.string(from: Date())).tar.gz"
    }

    // MARK: HTTP

    /// Used by `--console-selftest` only: a local server and dummy keys instead of the user's console.
    nonisolated(unsafe) static var testTarget: (url: URL, access: String, secret: String)?

    private static func request(_ kind: ConsoleKind, _ path: String) throws -> URLRequest {
        let base: URL, access: String, secret: String
        if let t = testTarget {
            (base, access, secret) = (t.url, t.access, t.secret)
        } else if let b = kind.baseURL, let a = Keychain.load(kind.accessAccount), let s = Keychain.load(kind.secretAccount) {
            (base, access, secret) = (b, a, s)
        } else {
            throw ConsoleError.notConfigured
        }
        var req = URLRequest(url: base.appendingPathComponent(path))
        req.httpMethod = "POST"
        req.timeoutInterval = 120
        switch kind {
        case .securityCenter:
            req.setValue("accesskey=\(access); secretkey=\(secret);", forHTTPHeaderField: "x-apikey")
        case .vulnerabilityManagement:
            req.setValue("accessKey=\(access);secretKey=\(secret)", forHTTPHeaderField: "X-ApiKeys")
        }
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        return req
    }

    private static func send(_ req: URLRequest, selfSigned: Bool = false) async throws -> [String: Any] {
        let data: Data
        let response: URLResponse
        let lenient = selfSigned && SelfSignedTrust.enabled
        do {
            if lenient { SelfSignedTrust.shared.changed = false }
            (data, response) = try await (lenient ? SelfSignedTrust.shared.session : URLSession.shared).data(for: req)
        } catch {
            if lenient && SelfSignedTrust.shared.changed { throw ConsoleError.certificateChanged }
            throw ConsoleError.network(error.localizedDescription)
        }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let message = (json["error_msg"] as? String) ?? (json["message"] as? String) ?? (json["error"] as? String) ?? ""
        guard (200...299).contains(status) else { throw ConsoleError.http(status, message) }
        if let code = json["error_code"] as? Int, code != 0 { throw ConsoleError.api(message.isEmpty ? "error_code \(code)" : message) }
        return json
    }

    private static func multipart(_ req: inout URLRequest, fields: [String: String], fileName: String, data: Data) {
        let boundary = "naslab-" + UUID().uuidString
        var body = Data()
        func add(_ s: String) { body.append(Data(s.utf8)) }
        for (k, v) in fields.sorted(by: { $0.key < $1.key }) {
            add("--\(boundary)\r\nContent-Disposition: form-data; name=\"\(k)\"\r\n\r\n\(v)\r\n")
        }
        let safe = fileName.replacingOccurrences(of: "\"", with: "_")
        add("--\(boundary)\r\nContent-Disposition: form-data; name=\"Filedata\"; filename=\"\(safe)\"\r\nContent-Type: application/octet-stream\r\n\r\n")
        body.append(data)
        add("\r\n--\(boundary)--\r\n")
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        req.httpBody = body
    }

    private static func json(_ req: inout URLRequest, _ body: [String: Any]) throws {
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
    }

    /// Uploads a file to Security Center and returns the name the server gave it.
    private static func scUpload(fileName: String, data: Data, context: String?) async throws -> String {
        var req = try request(.securityCenter, "rest/file/upload")
        multipart(&req, fields: context.map { ["context": $0] } ?? [:], fileName: fileName, data: data)
        let json = try await send(req, selfSigned: true)
        guard let name = (json["response"] as? [String: Any])?["filename"] as? String, !name.isEmpty else {
            throw ConsoleError.api(L("la console n'a pas renvoyé le nom du fichier déposé"))
        }
        return name
    }

    // MARK: Operations

    /// Sends a custom plugin package to Security Center, which installs it and pushes it to its managed scanners.
    static func sendPlugins(_ package: Data) async throws {
        let name = try await scUpload(fileName: packageName, data: package, context: nil)
        var req = try request(.securityCenter, "rest/customPlugins/active/process")
        try json(&req, ["filename": name])
        _ = try await send(req, selfSigned: true)
    }

    /// Adds a custom audit file to Security Center. Returns its identifier there.
    static func sendAuditToSecurityCenter(name: String, fileName: String, source: String) async throws -> String {
        let uploaded = try await scUpload(fileName: fileName, data: Data(source.utf8), context: "auditfile")
        var req = try request(.securityCenter, "rest/auditFile")
        try json(&req, ["name": name, "description": "Uploaded with NASLab", "type": "",
                        "filename": uploaded, "originalFilename": fileName])
        let json = try await send(req, selfSigned: true)
        return ((json["response"] as? [String: Any])?["id"]).map { "\($0)" } ?? ""
    }

    /// Uploads an audit file to Tenable Vulnerability Management. Returns the name to reference in a scan.
    static func sendAuditToCloud(fileName: String, source: String) async throws -> String {
        var req = try request(.vulnerabilityManagement, "file/upload")
        multipart(&req, fields: [:], fileName: fileName, data: Data(source.utf8))
        let json = try await send(req)
        guard let name = json["fileuploaded"] as? String, !name.isEmpty else {
            throw ConsoleError.api(L("la console n'a pas renvoyé le nom du fichier déposé"))
        }
        return name
    }

    /// What to put in a scan or policy of Tenable Vulnerability Management to use an uploaded audit file.
    static func cloudSnippet(file: String, platform: String?) -> String {
        let category = platform ?? "Unix"
        return """
        "audits": {
          "custom": {
            "add": [
              { "type": "custom", "category": "\(category)", "file": "\(file)" }
            ]
          }
        }
        """
    }
}
