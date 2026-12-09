import Foundation
import Security

/// The user's Claude API key, kept in the macOS keychain and nowhere else.
enum APIKeyStore {
    private static let service = "io.github.blckdvc.Naslab.anthropic"
    private static let account = "api-key"

    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    static func load() -> String? {
        guard !Demo.enabled else { return nil }
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static var hasKey: Bool { Demo.enabled || load() != nil }

    @discardableResult
    static func save(_ key: String) -> Bool {
        guard !Demo.enabled else { return false }
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        SecItemDelete(query as CFDictionary)
        guard !trimmed.isEmpty else { return true }
        var q = query
        q[kSecValueData as String] = Data(trimmed.utf8)
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    static func delete() {
        guard !Demo.enabled else { return }
        SecItemDelete(query as CFDictionary)
    }
}

struct AIRequest {
    var description = ""
    var scriptID = 900_001
    var risk = "Medium"
    var family = "Misc."
    var author = NSUserName()
}

enum AIError: LocalizedError {
    case noKey, refused, truncated, empty
    case http(Int, String)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .noKey: return L("Aucune clé d'API n'est enregistrée. Ajoutez-la dans les réglages, section « Génération par IA ».")
        case .refused: return L("Le modèle a refusé cette demande. Reformulez la description du contrôle.")
        case .truncated: return L("La réponse a été coupée avant la fin. Décrivez un contrôle plus simple.")
        case .empty: return L("Le modèle n'a renvoyé aucun code.")
        case .network(let message): return L("Connexion à l'API impossible : %@", message)
        case .http(let code, let message):
            switch code {
            case 401: return L("La clé d'API est refusée. Vérifiez-la dans les réglages.")
            case 403: return L("Cette clé d'API n'a pas accès au modèle demandé.")
            case 404: return L("Le modèle indiqué dans les réglages est inconnu de l'API.")
            case 429: return L("Trop de demandes ou crédit épuisé. Réessayez dans un instant.")
            case 500...599: return L("L'API est momentanément indisponible. Réessayez dans un instant.")
            default: return L("L'API a répondu par une erreur %d : %@", code, message)
            }
        }
    }
}

/// Writes a plugin from a free description with the Claude API, then has NASLab's own checks review it.
enum AIGenerator {
    static let defaultModel = "claude-opus-5-5"
    static var model: String {
        let m = (UserDefaults.standard.string(forKey: "aiModel") ?? "").trimmingCharacters(in: .whitespaces)
        return m.isEmpty ? defaultModel : m
    }

    /// The conventions the model must follow, with four plugins made by the rule-based generators as examples.
    static var systemPrompt: String {
        func example(_ t: PluginTemplate, auth: WebAuth = .off) -> String {
            var s = PluginSpec()
            s.template = t
            s.values["auth"] = auth.rawValue
            s.name = "Example " + t.rawValue
            s.author = "Example"
            return t.render(s)
        }
        return """
        You write custom NASL plugins for the Nessus vulnerability scanner. The user describes a check in plain language; \
        you answer with one complete plugin file.

        Output rules:
        - Answer with the NASL source only: no Markdown fences, no explanation before or after.
        - Follow the structure of the examples below exactly: header comment, include("compat.inc"), the \
        "if (description) { ... exit(0); }" block, the includes, then the numbered and commented steps of the check.
        - Use the script_id, risk_factor, family and author given by the user. Choose a short script_name in English.
        - Write synopsis, description and solution in English, for the person who will read the scan report.
        - The description block must contain script_id, script_version, script_name, script_summary, the synopsis, \
        description, solution, risk_factor and plugin_type attributes, script_end_attributes(), script_category, \
        script_family, script_copyright, and end with exit(0);
        - Use script_category(ACT_GATHER_INFO) and write a check that only reads: never change, stop, exploit or \
        disrupt anything on the target.
        - Report with security_report_v4(port:, severity:, extra:) where severity is SECURITY_HOLE for Critical and \
        High, SECURITY_WARNING for Medium, SECURITY_NOTE otherwise. Port 0 means the host itself.
        - Leave with audit(AUDIT_..., ...) when the target is not concerned, as the examples do.
        - Only call functions that appear in the examples or that are NASL built-ins (get_kb_item, get_kb_list, \
        open_sock_tcp, send, recv, recv_line, close, preg, pregmatch, ereg_replace, split, keys, make_list, strlen, \
        tolower, chomp, isnull, string, int, substr, max_index, base64, script_get_preference). Do not invent library \
        functions.
        - String literals: double quotes are raw; single quotes interpret \\n and need \\\\ for a backslash.
        - If the request cannot be checked without credentials, use the SSH or the Windows registry approach of the \
        examples: the account comes from the credentials of the scan policy.
        - Never write a login, password, token or API key in the plugin. When a web check must sign in, take the \
        account from the scan policy, as example 4 does: either the HTTP credentials (get_kb_item("http/login") and \
        get_kb_item("http/password"), with "logins.nasl" in script_dependencies), the session of the policy's web \
        login form (get_kb_item("/tmp/http/auth/" + port), with "http_login.nasl" in script_dependencies), or the \
        plugin's own preferences (script_add_preference in the description block, script_get_preference in the \
        check). Send them with the add_headers argument of http_send_recv3.

        Example 1, a remote web check:

        \(example(.httpVersion))

        Example 2, a credentialed Linux check:

        \(example(.sshFile))

        Example 3, a credentialed Windows check:

        \(example(.windowsRegistry))

        Example 4, a web check that signs in with an account set in the scan policy:

        \(example(.httpCheck, auth: .preference))
        """
    }

    /// Stands for the author in the request, so that the user's account name is not sent.
    static let authorMark = "PLUGIN_AUTHOR"

    static func userPrompt(_ r: AIRequest) -> String {
        """
        Write the plugin for this check:

        \(r.description.trimmingCharacters(in: .whitespacesAndNewlines))

        script_id: \(r.scriptID)
        risk_factor: \(r.risk)
        family: \(r.family)
        author (for script_copyright): \(authorMark)
        """
    }

    /// Generates the plugin, and asks the model once to correct what the checks report as errors.
    static func generate(_ request: AIRequest, otherIDs: [Int: String]) async throws -> String {
        guard let key = APIKeyStore.load() else { throw AIError.noKey }
        var messages: [[String: Any]] = [["role": "user", "content": userPrompt(request)]]
        var (content, source) = try await send(messages, key: key)

        let errors = Linter.lint(source, otherIDs: otherIDs).issues.filter { $0.severity == .error }
        if !errors.isEmpty {
            // Thinking blocks go back unchanged with the assistant turn.
            messages.append(["role": "assistant", "content": content])
            let list = errors.map { "- line \($0.line): \($0.title)" }.joined(separator: "\n")
            messages.append(["role": "user", "content":
                "A static check of this plugin found the problems below. Answer with the complete corrected file only.\n\n" + list])
            (content, source) = try await send(messages, key: key)
        }
        return source.replacingOccurrences(of: authorMark, with: request.author)
    }

    private static func send(_ messages: [[String: Any]], key: String) async throws -> (content: [Any], source: String) {
        var req = URLRequest(url: URL(string: "https://api.anthropic.com/v1/messages")!)
        req.httpMethod = "POST"
        req.timeoutInterval = 600
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(key, forHTTPHeaderField: "x-api-key")
        req.setValue("2026-10-21", forHTTPHeaderField: "anthropic-version")
        var body: [String: Any] = [
            "model": model,
            "max_tokens": 16000,
            "system": systemPrompt,
            "output_config": ["effort": "medium"],
            "messages": messages
        ]
        // If a safety classifier declines, the API retries on its default fallback model within the same call.
        if model == defaultModel {
            req.setValue("server-side-fallback-2026-07-01", forHTTPHeaderField: "anthropic-beta")
            body["fallbacks"] = "default"
        }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: req)
        } catch {
            throw AIError.network(error.localizedDescription)
        }
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            let message = ((json["error"] as? [String: Any])?["message"] as? String) ?? ""
            throw AIError.http(status, message)
        }
        let stop = json["stop_reason"] as? String
        if stop == "refusal" { throw AIError.refused }
        if stop == "max_tokens" { throw AIError.truncated }
        let content = json["content"] as? [Any] ?? []
        let text = content.compactMap { $0 as? [String: Any] }
            .filter { $0["type"] as? String == "text" }
            .compactMap { $0["text"] as? String }
            .joined()
        let source = clean(text)
        if source.isEmpty { throw AIError.empty }
        return (content, source)
    }

    /// Removes a Markdown fence if the model added one despite the instructions.
    static func clean(_ text: String) -> String {
        var lines = text.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "\n")
        if let first = lines.first, first.hasPrefix("```") { lines.removeFirst() }
        if let last = lines.last, last.trimmingCharacters(in: .whitespaces) == "```" { lines.removeLast() }
        let out = lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        return out.isEmpty ? "" : out + "\n"
    }
}
