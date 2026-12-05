import Foundation

/// What a file of the working folder is: a NASL plugin or a compliance audit file.
enum FileKind {
    case nasl, audit
    static func of(_ name: String) -> FileKind { name.lowercased().hasSuffix(".audit") ? .audit : .nasl }
}

/// One check of an audit file, for the outline.
struct AuditEntry: Identifiable {
    let id = UUID()
    let line: Int
    let title: String
    let type: String
    let depth: Int
}

struct AuditSpan {
    enum Kind { case comment, tag, key, string, constant, number }
    let range: NSRange
    let kind: Kind
}

struct AuditParse {
    var issues: [LintIssue] = []
    var entries: [AuditEntry] = []
    var spans: [AuditSpan] = []
    var platform: String?
}

/// Reads Nessus compliance audit files (.audit): structure checks, outline and colours in one pass.
enum Audit {
    static let tags: Set<String> = ["check_type", "group_policy", "if", "condition", "then", "else", "custom_item", "item", "report"]

    /// Fields a check needs, by platform then type. `true` marks the ones NASLab is sure about (reported as errors).
    static let required: [String: [String: (fields: [String], sure: Bool)]] = [
        "Unix": [
            "FILE_CONTENT_CHECK": (["file", "regex", "expect"], true),
            "FILE_CONTENT_CHECK_NOT": (["file", "regex", "expect"], true),
            "CMD_EXEC": (["cmd"], true),
            "FILE_CHECK": (["file"], true),
            "FILE_CHECK_NOT": (["file"], true),
            "PROCESS_CHECK": (["name", "status"], true),
            "RPM_CHECK": (["rpm", "operator"], true),
            "PKG_CHECK": (["pkg"], true),
            "CHKCONFIG": (["service", "levels", "status"], true),
            "XINETD_SVC": (["service", "status"], true),
            "SVC_PROP": (["service"], false),
            "GRAMMAR_CHECK": (["file", "regex"], false),
            "MACOSX_DEFAULTS_READ": ([], false),
            "AUDIT_XML": ([], false),
            "BANNER_CHECK": ([], false)
        ],
        "Windows": [
            "REGISTRY_SETTING": (["value_type", "value_data", "reg_key", "reg_item"], true),
            "AUDIT_POWERSHELL": (["value_type", "value_data", "powershell_args"], true),
            "PASSWORD_POLICY": (["value_type", "value_data", "password_policy"], false),
            "LOCKOUT_POLICY": (["value_type", "value_data", "lockout_policy"], false),
            "KERBEROS_POLICY": (["value_type", "value_data", "kerberos_policy"], false),
            "AUDIT_POLICY": (["value_type", "value_data", "audit_policy"], false),
            "AUDIT_POLICY_SUBCATEGORY": (["value_type", "value_data", "audit_policy_subcategory"], false),
            "USER_RIGHTS_POLICY": (["value_type", "value_data", "right_type"], false),
            "SERVICE_POLICY": (["value_type", "value_data", "service_name"], false),
            "REG_CHECK": (["value_type", "value_data"], false),
            "REGISTRY_TYPE": (["value_type", "value_data", "reg_key", "reg_item"], false),
            "GUID_REGISTRY_SETTING": ([], false), "REGISTRY_PERMISSIONS": ([], false), "REGISTRY_AUDIT": ([], false),
            "FILE_CHECK": ([], false), "FILE_VERSION": ([], false), "FILE_PERMISSIONS": ([], false), "FILE_AUDIT": ([], false),
            "FILE_CONTENT_CHECK": ([], false), "FILE_CONTENT_CHECK_NOT": ([], false),
            "SERVICE_PERMISSIONS": ([], false), "SERVICE_AUDIT": ([], false), "WMI_POLICY": ([], false),
            "BANNER_CHECK": ([], false), "CHECK_ACCOUNT": ([], false), "CHECK_LOCAL_GROUP": ([], false),
            "ANONYMOUS_SID_SETTING": ([], false), "GROUP_MEMBERS_POLICY": ([], false), "USER_GROUPS_POLICY": ([], false),
            "AUDIT_FILEHASH_POWERSHELL": ([], false), "AUDIT_IIS_APPCMD": ([], false),
            "AUDIT_ALLOWED_OPEN_PORTS": ([], false), "AUDIT_DENIED_OPEN_PORTS": ([], false),
            "AUDIT_PROCESS_ON_PORT": ([], false), "AUDIT_USER_TIMESTAMPS": ([], false)
        ]
    ]

    private struct Frame {
        let name: String
        let line: Int
        var children: Set<String> = []
        var fields: [String: String] = [:]
    }

    static func lint(_ source: String) -> LintResult {
        var r = LintResult()
        r.issues = parse(source, spans: false).issues
        return r
    }

    static func parse(_ source: String, spans wantSpans: Bool) -> AuditParse {
        var out = AuditParse()
        let ns = source as NSString
        var stack: [Frame] = []
        var openString: (quote: unichar, line: Int)?
        var sawCheckType = false
        var seenDescriptions: [String: Int] = [:]
        let quoteD: unichar = 34, quoteS: unichar = 39, backslash: unichar = 92, hash: unichar = 35
        let lt: unichar = 60, gt: unichar = 62, colon: unichar = 58, slash: unichar = 47

        func add(_ sev: Severity, _ line: Int, _ title: String, _ detail: String) {
            guard out.issues.count < 300 else { return }
            out.issues.append(LintIssue(severity: sev, line: line, title: title, detail: detail))
        }
        func span(_ loc: Int, _ len: Int, _ kind: AuditSpan.Kind) {
            if wantSpans && len > 0 { out.spans.append(AuditSpan(range: NSRange(location: loc, length: len), kind: kind)) }
        }
        func isSpace(_ c: unichar) -> Bool { c == 32 || c == 9 }
        func isWord(_ c: unichar) -> Bool { (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95 || (c >= 48 && c <= 57) }
        /// Index of the first unescaped `quote` at or after `from`, or nil.
        func closing(_ u: [unichar], _ from: Int, _ quote: unichar) -> Int? {
            var i = from
            while i < u.count {
                if u[i] == backslash { i += 2; continue }
                if u[i] == quote { return i }
                i += 1
            }
            return nil
        }
        func text(_ u: ArraySlice<unichar>) -> String { String(utf16CodeUnits: Array(u), count: u.count) }
        func attribute(_ name: String, in tag: String) -> String? {
            guard let r = tag.range(of: name + #"\s*:\s*["']([^"']*)["']"#, options: .regularExpression) else { return nil }
            let m = tag[r]
            guard let q = m.firstIndex(where: { $0 == "\"" || $0 == "'" }) else { return nil }
            return String(m[m.index(after: q)...].dropLast())
        }

        func closeItem(_ f: Frame, endLine: Int) {
            guard f.name == "custom_item" || f.name == "item" || f.name == "report" else { return }
            let description = f.fields["description"]
            if f.name == "report" { return }
            let depth = stack.filter { $0.name == "if" || $0.name == "then" || $0.name == "else" }.isEmpty ? 0 : 1
            let type = f.fields["type"] ?? (f.name == "item" ? "item" : "")
            out.entries.append(AuditEntry(line: f.line, title: description ?? f.fields["name"] ?? L("(sans description)"),
                                          type: type, depth: depth))
            if f.name == "item" {
                if f.fields["name"] == nil {
                    add(.warning, f.line, L("Contrôle prédéfini sans nom"),
                        L("Un bloc <item> désigne un contrôle prédéfini de Nessus par son champ « name »."))
                }
                return
            }
            if f.fields["type"] == nil {
                add(.error, f.line, L("Contrôle sans type"),
                    L("Chaque <custom_item> commence par un champ « type » qui dit ce qu'il vérifie, par exemple « type : FILE_CONTENT_CHECK »."))
            }
            if let description {
                let conditional = stack.contains { $0.name == "if" }
                if let first = seenDescriptions[description], !conditional {
                    add(.info, f.line, L("Description déjà utilisée"),
                        L("Le contrôle de la ligne %d porte la même description. Nessus identifie chaque contrôle par sa description : donnez-leur des textes différents.", first))
                } else if !conditional {
                    seenDescriptions[description] = f.line
                }
            } else {
                add(.error, f.line, L("Contrôle sans description"),
                    L("Le champ « description » est le titre du contrôle dans le rapport de scan. Il est obligatoire."))
            }
            if let type = f.fields["type"], let platform = out.platform, let table = required[platform] {
                if let rule = table[type] {
                    for field in rule.fields where f.fields[field] == nil {
                        add(rule.sure ? .error : .warning, f.line, L("Champ « %@ » manquant", field),
                            L("Un contrôle de type %@ a besoin du champ « %@ ».", type, field))
                    }
                } else {
                    add(.info, f.line, L("Type « %@ » inconnu de NASLab", type),
                        L("Vérifiez son orthographe. NASLab ne connaît pas tous les types : s'il existe dans la documentation de Tenable, ignorez cette remarque."))
                }
            }
            if let status = f.fields["status"], f.fields["type"] == "PROCESS_CHECK", status != "ON", status != "OFF" {
                add(.warning, f.line, L("Valeur de « status » inattendue"), L("« status » vaut ON ou OFF, sans guillemets."))
            }
        }

        var loc = 0
        var lineNo = 0
        while loc < ns.length {
            let lr = ns.lineRange(for: NSRange(location: loc, length: 0))
            loc = NSMaxRange(lr)
            lineNo += 1
            var end = NSMaxRange(lr)
            while end > lr.location, ns.character(at: end - 1) == 10 || ns.character(at: end - 1) == 13 { end -= 1 }
            let count = end - lr.location
            if count == 0 { continue }
            var u = [unichar](repeating: 0, count: count)
            ns.getCharacters(&u, range: NSRange(location: lr.location, length: count))
            let base = lr.location

            // Inside a text that runs over several lines.
            if let open = openString {
                if let c = closing(u, 0, open.quote) {
                    span(base, c + 1, .string)
                    openString = nil
                } else {
                    span(base, count, .string)
                }
                continue
            }

            var i = 0
            while i < count, isSpace(u[i]) { i += 1 }
            if i == count { continue }
            if u[i] == hash { span(base + i, count - i, .comment); continue }

            if u[i] == lt {
                var e = count
                while e > i, isSpace(u[e - 1]) { e -= 1 }
                let tag = text(u[i..<e])
                span(base + i, e - i, .tag)
                var j = i + 1
                let isClosing = j < count && u[j] == slash
                if isClosing { j += 1 }
                let nameStart = j
                while j < count, isWord(u[j]) { j += 1 }
                let name = text(u[nameStart..<j]).lowercased()
                if u[e - 1] != gt {
                    add(.error, lineNo, L("Balise non fermée par « > »"), L("Une balise s'écrit sur une ligne et se termine par « > », par exemple <custom_item>."))
                }
                // Quoted attributes keep the colour of texts.
                var q = j
                while q < e {
                    if u[q] == quoteD || u[q] == quoteS, let c = closing(u, q + 1, u[q]) {
                        span(base + q, c - q + 1, .string)
                        q = c + 1
                    } else { q += 1 }
                }
                guard tags.contains(name) else {
                    add(.warning, lineNo, L("Balise « %@ » inconnue", name.isEmpty ? tag : name),
                        L("Les balises d'un fichier d'audit sont check_type, group_policy, if, condition, then, else, custom_item, item et report."))
                    continue
                }
                if isClosing {
                    if let last = stack.last, last.name == name {
                        stack.removeLast()
                        closeItem(last, endLine: lineNo)
                        if name == "if" {
                            if !last.children.contains("condition") {
                                add(.error, last.line, L("<if> sans <condition>"), L("Un bloc <if> contient une <condition> (les contrôles à évaluer), puis <then> et éventuellement <else>."))
                            }
                            if !last.children.contains("then") {
                                add(.error, last.line, L("<if> sans <then>"), L("Un bloc <if> contient un <then> : ce qui s'applique quand la condition est vraie."))
                            }
                        }
                    } else if let idx = stack.lastIndex(where: { $0.name == name }) {
                        for f in stack[(idx + 1)...].reversed() {
                            add(.error, f.line, L("Balise <%@> jamais fermée", f.name), L("Ajoutez </%@> avant la ligne %d.", f.name, lineNo))
                        }
                        let f = stack[idx]
                        stack.removeSubrange(idx...)
                        closeItem(f, endLine: lineNo)
                    } else {
                        add(.error, lineNo, L("</%@> sans balise ouvrante", name), L("Cette balise ferme un bloc <%@> qui n'a pas été ouvert.", name))
                    }
                } else {
                    if !stack.isEmpty { stack[stack.count - 1].children.insert(name) }
                    if let parent = stack.last, parent.name == "custom_item" || parent.name == "item" || parent.name == "report" {
                        add(.error, parent.line, L("Balise <%@> jamais fermée", parent.name), L("Ajoutez </%@> avant la ligne %d.", parent.name, lineNo))
                        stack.removeLast()
                        closeItem(parent, endLine: lineNo)
                    }
                    stack.append(Frame(name: name, line: lineNo))
                    switch name {
                    case "check_type":
                        sawCheckType = true
                        if let r = tag.range(of: #"check_type\s*:\s*["']([^"']*)["']"#, options: .regularExpression) {
                            let m = tag[r]
                            if let q = m.firstIndex(where: { $0 == "\"" || $0 == "'" }) {
                                out.platform = String(m[m.index(after: q)...].dropLast())
                            }
                        } else {
                            add(.error, lineNo, L("check_type sans plateforme"), L("La première balise dit à quel système le fichier s'applique, par exemple <check_type:\"Unix\"> ou <check_type:\"Windows\" version:\"2\">."))
                        }
                    case "condition":
                        let t = attribute("type", in: tag)?.uppercased()
                        if t != "AND" && t != "OR" {
                            add(.error, lineNo, L("Condition sans type AND ou OR"), L("Écrivez <condition type:\"AND\"> (tous les contrôles doivent réussir) ou <condition type:\"OR\"> (un seul suffit)."))
                        }
                    case "report":
                        let t = attribute("type", in: tag)?.uppercased()
                        if t != "PASSED" && t != "FAILED" && t != "WARNING" {
                            add(.error, lineNo, L("Rapport sans type"), L("Écrivez <report type:\"PASSED\">, \"FAILED\" ou \"WARNING\"."))
                        }
                    case "custom_item", "item":
                        if !stack.contains(where: { $0.name == "check_type" }) {
                            add(.error, lineNo, L("Contrôle en dehors de <check_type>"), L("Tous les contrôles se placent entre <check_type:…> et </check_type>."))
                        }
                    default: break
                    }
                }
                continue
            }

            // A "key : value" line.
            var k = i
            while k < count, isWord(u[k]) { k += 1 }
            var c = k
            while c < count, isSpace(u[c]) { c += 1 }
            guard k > i, c < count, u[c] == colon else {
                if out.issues.count < 300 {
                    add(.warning, lineNo, L("Ligne non reconnue"),
                        L("Entre les balises, chaque ligne s'écrit « champ : valeur ». Un texte sur plusieurs lignes doit rester entre ses guillemets."))
                }
                continue
            }
            let key = text(u[i..<k]).lowercased()
            span(base + i, k - i, .key)
            var v = c + 1
            while v < count, isSpace(u[v]) { v += 1 }
            var value = ""
            if v < count, u[v] == quoteD || u[v] == quoteS {
                if let close = closing(u, v + 1, u[v]) {
                    value = text(u[(v + 1)..<close])
                    span(base + v, close - v + 1, .string)
                    var q = close + 1
                    while q < count {
                        if u[q] == quoteD || u[q] == quoteS, let c2 = closing(u, q + 1, u[q]) {
                            span(base + q, c2 - q + 1, .string)
                            q = c2 + 1
                        } else { q += 1 }
                    }
                } else {
                    value = text(u[(v + 1)..<count])
                    span(base + v, count - v, .string)
                    openString = (u[v], lineNo)
                }
            } else if v < count {
                var e = count
                while e > v, isSpace(u[e - 1]) { e -= 1 }
                value = text(u[v..<e])
                let digits = value.allSatisfy { $0.isNumber }
                span(base + v, e - v, digits ? .number : .constant)
            }
            if let top = stack.last, top.name == "custom_item" || top.name == "item" || top.name == "report" {
                if stack[stack.count - 1].fields[key] == nil { stack[stack.count - 1].fields[key] = value }
            } else {
                add(.warning, lineNo, L("Champ en dehors d'un contrôle"),
                    L("Le champ « %@ » doit se trouver entre <custom_item> et </custom_item>.", key))
            }
        }

        if let open = openString {
            add(.error, open.line, L("Texte jamais refermé"),
                L("Le texte commencé à cette ligne n'a pas de guillemet fermant. Un guillemet à l'intérieur du texte s'écrit \\\"."))
        }
        for f in stack.reversed() {
            add(.error, f.line, L("Balise <%@> jamais fermée", f.name), L("Ajoutez </%@> à la fin du bloc.", f.name))
        }
        if !sawCheckType {
            add(.error, 1, L("Balise <check_type> absente"),
                L("Un fichier d'audit commence par <check_type:\"Unix\"> ou <check_type:\"Windows\" version:\"2\"> et se termine par </check_type>."))
        } else if out.entries.isEmpty {
            add(.warning, 1, L("Aucun contrôle"), L("Le fichier ne contient encore aucun <custom_item>. Ajoutez un contrôle."))
        }
        out.issues.sort { a, b in a.severity != b.severity ? a.severity > b.severity : a.line < b.line }
        return out
    }

    // MARK: Writing

    /// A value between double quotes; quotes inside are escaped and line breaks removed.
    static func quoted(_ s: String) -> String {
        let flat = s.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " ")
        var out = ""
        var previous: Character = " "
        for ch in flat {
            if ch == "\"" && previous != "\\" { out.append("\\") }
            out.append(ch)
            previous = ch
        }
        if out.hasSuffix("\\") { out.append("\\") }
        return "\"" + out + "\""
    }

    static func item(_ fields: [(String, String)]) -> String {
        let width = (fields.map { $0.0.count }.max() ?? 0)
        let lines = fields.map { "  " + $0.0.padding(toLength: width, withPad: " ", startingAt: 0) + " : " + $0.1 }
        return "<custom_item>\n" + lines.joined(separator: "\n") + "\n</custom_item>\n"
    }

    static func newFile(platform: String, title: String, item: String) -> String {
        let windows = platform == "Windows"
        var s = "#\n# \(title.replacingOccurrences(of: "\n", with: " "))\n#\n# Custom audit file generated with NASLab.\n"
        s += "# Use it in a Nessus scan policy: Compliance > upload a custom \(platform) audit file.\n#\n\n"
        s += windows ? "<check_type:\"Windows\" version:\"2\">\n<group_policy:\(quoted(title))>\n\n" : "<check_type:\"Unix\">\n\n"
        s += item + "\n"
        s += windows ? "</group_policy>\n</check_type>\n" : "</check_type>\n"
        return s
    }

    /// Adds a check at the end of the file, before the closing tags. Returns the new text and the line of the check.
    static func insert(_ item: String, into source: String) -> (String, Int) {
        var lines = source.components(separatedBy: "\n")
        var at = lines.count
        for name in ["</group_policy>", "</check_type>"] {
            if let i = lines.lastIndex(where: { $0.trimmingCharacters(in: .whitespaces).lowercased() == name }) { at = i; break }
        }
        var block = item.components(separatedBy: "\n")
        if block.last == "" { block.removeLast() }
        if at > 0, !lines[at - 1].trimmingCharacters(in: .whitespaces).isEmpty { block.insert("", at: 0) }
        let line = at + 1 + (block.first == "" ? 1 : 0)
        block.append("")
        lines.insert(contentsOf: block, at: at)
        return (lines.joined(separator: "\n"), line)
    }
}

// MARK: Check generators

struct AuditSpec {
    var template: AuditTemplate = .fileContent
    var title = ""
    var description = ""
    var info = ""
    var solution = ""
    var values: [String: String] = [:]

    func value(_ key: String) -> String {
        let v = (values[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !v.isEmpty { return v }
        return template.fields.first { $0.key == key }?.fallback ?? ""
    }

    var fileName: String {
        var p = PluginSpec()
        p.name = title
        let base = p.fileName.replacingOccurrences(of: ".nasl", with: "")
        return (base.hasPrefix("plugin_") ? "audit" : base) + ".audit"
    }
}

enum AuditTemplate: String, CaseIterable, Identifiable {
    case fileContent, fileContentNot, cmdExec, fileCheck, process, rpm
    case registry, powershell, passwordPolicy
    var id: String { rawValue }

    var platform: String {
        switch self {
        case .registry, .powershell, .passwordPolicy: return "Windows"
        default: return "Unix"
        }
    }

    var title: String {
        switch self {
        case .fileContent: return L("Réglage attendu dans un fichier")
        case .fileContentNot: return L("Réglage interdit dans un fichier")
        case .cmdExec: return L("Résultat d'une commande")
        case .fileCheck: return L("Propriétaire et droits d'un fichier")
        case .process: return L("Processus en cours d'exécution")
        case .rpm: return L("Version d'un paquet RPM")
        case .registry: return L("Valeur du registre")
        case .powershell: return L("Résultat d'une commande PowerShell")
        case .passwordPolicy: return L("Politique de mots de passe")
        }
    }

    var summary: String {
        switch self {
        case .fileContent: return L("Conforme si le fichier contient la ligne cherchée et qu'elle a la forme attendue.")
        case .fileContentNot: return L("Conforme si le fichier ne contient pas la ligne interdite.")
        case .cmdExec: return L("Lance une commande sur la machine et compare sa sortie à ce qui est attendu.")
        case .fileCheck: return L("Conforme si le fichier a le propriétaire, le groupe et les droits indiqués.")
        case .process: return L("Conforme si le processus tourne (ON) ou ne tourne pas (OFF).")
        case .rpm: return L("Compare la version installée d'un paquet RPM à celle indiquée.")
        case .registry: return L("Conforme si la valeur du registre a la donnée attendue.")
        case .powershell: return L("Lance une commande PowerShell en lecture (cmdlets get-) et compare sa sortie à ce qui est attendu.")
        case .passwordPolicy: return L("Vérifie un réglage de la politique de mots de passe de Windows.")
        }
    }

    var symbol: String {
        switch self {
        case .fileContent: return "doc.text.magnifyingglass"
        case .fileContentNot: return "doc.badge.ellipsis"
        case .cmdExec: return "terminal"
        case .fileCheck: return "lock.doc"
        case .process: return "gearshape.2"
        case .rpm: return "shippingbox"
        case .registry: return "list.bullet.rectangle"
        case .powershell: return "chevron.left.forwardslash.chevron.right"
        case .passwordPolicy: return "key"
        }
    }

    var fields: [TemplateField] {
        switch self {
        case .fileContent:
            return [
                TemplateField(key: "file", label: L("Fichier à lire"), fallback: "/etc/ssh/sshd_config"),
                TemplateField(key: "regex", label: L("Ligne à trouver"), hint: L("expression régulière"), fallback: "^[\\s]*PermitRootLogin[\\s]"),
                TemplateField(key: "expect", label: L("Forme attendue de cette ligne"), hint: L("expression régulière"), fallback: "^[\\s]*PermitRootLogin[\\s]+no[\\s]*$")
            ]
        case .fileContentNot:
            return [
                TemplateField(key: "file", label: L("Fichier à lire"), fallback: "/etc/ssh/sshd_config"),
                TemplateField(key: "regex", label: L("Ligne interdite"), hint: L("expression régulière"), fallback: "^[\\s]*PermitEmptyPasswords[\\s]+yes"),
            ]
        case .cmdExec:
            return [
                TemplateField(key: "cmd", label: L("Commande à lancer"), hint: L("lecture seule"), fallback: "/sbin/sysctl net.ipv4.ip_forward"),
                TemplateField(key: "expect", label: L("Sortie attendue"), hint: L("expression régulière"), fallback: "^net\\.ipv4\\.ip_forward[\\s]*=[\\s]*0[\\s]*$")
            ]
        case .fileCheck:
            return [
                TemplateField(key: "file", label: L("Fichier"), fallback: "/etc/shadow"),
                TemplateField(key: "owner", label: L("Propriétaire"), fallback: "root", short: true),
                TemplateField(key: "group", label: L("Groupe"), fallback: "root", short: true),
                TemplateField(key: "mode", label: L("Droits"), hint: L("en octal"), fallback: "600", short: true)
            ]
        case .process:
            return [
                TemplateField(key: "name", label: L("Nom du processus"), fallback: "auditd"),
                TemplateField(key: "status", label: L("Le processus doit"), options: [("ON", L("tourner")), ("OFF", L("ne pas tourner"))])
            ]
        case .rpm:
            return [
                TemplateField(key: "rpm", label: L("Paquet et version"), hint: L("nom-version-release"), fallback: "openssl-3.0.7-1"),
                TemplateField(key: "operator", label: L("La version installée doit être"),
                              options: [("gte", L("supérieure ou égale")), ("gt", L("supérieure")), ("eq", L("égale")), ("lte", L("inférieure ou égale")), ("lt", L("inférieure"))])
            ]
        case .registry:
            return [
                TemplateField(key: "reg_key", label: L("Clé du registre"), fallback: "HKLM\\Software\\Policies\\Larkspur\\Desktop"),
                TemplateField(key: "reg_item", label: L("Nom de la valeur"), fallback: "LegacyMode"),
                TemplateField(key: "value_type", label: L("Type de donnée"), options: [("POLICY_DWORD", L("nombre (DWORD)")), ("POLICY_TEXT", L("texte"))]),
                TemplateField(key: "value_data", label: L("Donnée attendue"), hint: L("un nombre, ou un intervalle comme [1..5]"), fallback: "0"),
                TemplateField(key: "reg_option", label: L("Si la valeur n'existe pas"), options: [("CAN_NOT_BE_NULL", L("non conforme")), ("CAN_BE_NULL", L("conforme"))])
            ]
        case .powershell:
            return [
                TemplateField(key: "powershell_args", label: L("Commande PowerShell"), hint: L("cmdlets get- uniquement"), fallback: "(Get-Service -Name WinRM).Status"),
                TemplateField(key: "value_data", label: L("Sortie attendue"), hint: L("expression régulière"), fallback: "Running")
            ]
        case .passwordPolicy:
            return [
                TemplateField(key: "password_policy", label: L("Réglage"),
                              options: [("MINIMUM_PASSWORD_LENGTH", L("longueur minimale")), ("ENFORCE_PASSWORD_HISTORY", L("historique conservé")),
                                        ("MAXIMUM_PASSWORD_AGE", L("durée de vie maximale")), ("MINIMUM_PASSWORD_AGE", L("durée de vie minimale"))]),
                TemplateField(key: "value_data", label: L("Valeur attendue"), hint: L("un nombre, ou un intervalle comme [14..MAX]"), fallback: "[14..MAX]")
            ]
        }
    }

    /// The report texts proposed when the fields are left empty (in English, as Nessus reports are).
    func defaultTexts(_ s: AuditSpec) -> (description: String, info: String, solution: String) {
        switch self {
        case .fileContent:
            return ("Ensure \(s.value("file")) contains the expected setting",
                    "The file \(s.value("file")) must contain a line matching the expected form.",
                    "Edit \(s.value("file")) and set the expected value.")
        case .fileContentNot:
            return ("Ensure \(s.value("file")) does not contain a forbidden setting",
                    "The file \(s.value("file")) must not contain the forbidden line.",
                    "Edit \(s.value("file")) and remove the forbidden line.")
        case .cmdExec:
            return ("Ensure the output of '\(s.value("cmd"))' is as expected",
                    "The command is run on the host and its output is compared with the expected value.",
                    "Change the configuration so that the command returns the expected output.")
        case .fileCheck:
            return ("Ensure permissions on \(s.value("file")) are configured",
                    "The file \(s.value("file")) must belong to \(s.value("owner")):\(s.value("group")) with mode \(s.value("mode")).",
                    "Run chown \(s.value("owner")):\(s.value("group")) and chmod \(s.value("mode")) on \(s.value("file")).")
        case .process:
            let on = s.value("status") != "OFF"
            return ("Ensure the \(s.value("name")) process is \(on ? "running" : "not running")",
                    "The process \(s.value("name")) must \(on ? "" : "not ")be running on the host.",
                    on ? "Start \(s.value("name")) and enable it at boot." : "Stop \(s.value("name")) and disable it at boot.")
        case .rpm:
            return ("Ensure the package \(s.value("rpm")) is at the expected version",
                    "The installed version of the package is compared with \(s.value("rpm")).",
                    "Install the expected version of the package.")
        case .registry:
            return ("Ensure '\(s.value("reg_item"))' is set to '\(s.value("value_data"))'",
                    "The registry value \(s.value("reg_key"))\\\(s.value("reg_item")) must be \(s.value("value_data")).",
                    "Set the registry value, preferably through a group policy.")
        case .powershell:
            return ("Ensure the output of a PowerShell command is as expected",
                    "The command is run on the host and its output is compared with the expected value.",
                    "Change the configuration so that the command returns the expected output.")
        case .passwordPolicy:
            let p = s.value("password_policy").replacingOccurrences(of: "_", with: " ").lowercased()
            return ("Ensure '\(p)' is set to \(s.value("value_data"))",
                    "The password policy of the host must meet this requirement.",
                    "Set the value in the password policy (Computer Configuration > Windows Settings > Security Settings > Account Policies).")
        }
    }

    private func option(_ s: AuditSpec, _ key: String) -> String {
        let options = fields.first { $0.key == key }?.options ?? []
        let v = s.values[key] ?? ""
        return options.contains { $0.0 == v } ? v : (options.first?.0 ?? "")
    }

    /// A number or a range, written without quotes; anything else falls back to the default.
    private func bare(_ s: AuditSpec, _ key: String) -> String {
        let v = s.value(key)
        let ok = !v.isEmpty && v.allSatisfy { $0.isNumber || $0.isLetter || "[].".contains($0) }
        return ok ? v : (fields.first { $0.key == key }?.fallback ?? "0")
    }

    func render(_ s: AuditSpec) -> String {
        let auto = defaultTexts(s)
        func pick(_ own: String, _ fallback: String) -> String {
            own.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? fallback : own
        }
        let q = Audit.quoted
        var f: [(String, String)] = []
        func texts() {
            f.append(("description", q(pick(s.description, auto.description))))
            f.append(("info", q(pick(s.info, auto.info))))
            f.append(("solution", q(pick(s.solution, auto.solution))))
        }
        switch self {
        case .fileContent:
            f.append(("type", "FILE_CONTENT_CHECK")); texts()
            f += [("file", q(s.value("file"))), ("regex", q(s.value("regex"))), ("expect", q(s.value("expect")))]
        case .fileContentNot:
            f.append(("type", "FILE_CONTENT_CHECK_NOT")); texts()
            f += [("file", q(s.value("file"))), ("regex", q(s.value("regex"))), ("expect", q(s.value("regex")))]
        case .cmdExec:
            f.append(("type", "CMD_EXEC")); texts()
            f += [("cmd", q(s.value("cmd"))), ("expect", q(s.value("expect")))]
        case .fileCheck:
            f.append(("type", "FILE_CHECK")); texts()
            f += [("file", q(s.value("file"))), ("owner", q(s.value("owner"))), ("group", q(s.value("group"))), ("mode", q(s.value("mode")))]
        case .process:
            f.append(("type", "PROCESS_CHECK")); texts()
            f += [("name", q(s.value("name"))), ("status", option(s, "status"))]
        case .rpm:
            f.append(("type", "RPM_CHECK")); texts()
            f += [("rpm", q(s.value("rpm"))), ("operator", q(option(s, "operator")))]
        case .registry:
            let type = option(s, "value_type")
            f.append(("type", "REGISTRY_SETTING")); texts()
            f += [("value_type", type),
                  ("value_data", type == "POLICY_DWORD" ? bare(s, "value_data") : q(s.value("value_data"))),
                  ("reg_key", q(s.value("reg_key"))), ("reg_item", q(s.value("reg_item"))),
                  ("reg_option", option(s, "reg_option"))]
        case .powershell:
            f.append(("type", "AUDIT_POWERSHELL")); texts()
            f += [("value_type", "POLICY_TEXT"), ("value_data", q(s.value("value_data"))),
                  ("powershell_args", q(s.value("powershell_args"))), ("check_type", "CHECK_REGEX")]
        case .passwordPolicy:
            f.append(("type", "PASSWORD_POLICY")); texts()
            f += [("value_type", "POLICY_DWORD"), ("value_data", bare(s, "value_data")),
                  ("password_policy", option(s, "password_policy"))]
        }
        return Audit.item(f)
    }
}

// MARK: Help

enum AuditHelp {
    static let entries: [HelpEntry] = [
        HelpEntry(name: "check_type", signature: "<check_type:\"Unix\"> … </check_type>",
                  summary: L("Entoure tout le fichier et dit à quel système il s'applique : Unix, Windows (avec version:\"2\"), ou un autre type d'équipement. À l'intérieur d'un contrôle Windows, « check_type : CHECK_REGEX » change la façon de comparer."),
                  example: "<check_type:\"Windows\" version:\"2\">\n<group_policy:\"Larkspur baseline\">\n…\n</group_policy>\n</check_type>"),
        HelpEntry(name: "custom_item", signature: "<custom_item> champ : valeur … </custom_item>",
                  summary: L("Un contrôle. Il commence par son type, puis sa description, puis les champs propres à ce type."),
                  example: "<custom_item>\n  type        : FILE_CHECK\n  description : \"Permissions on /etc/shadow\"\n  file        : \"/etc/shadow\"\n  mode        : \"600\"\n</custom_item>"),
        HelpEntry(name: "if", signature: "<if> <condition type:\"AND\"> … </condition> <then> … </then> <else> … </else> </if>",
                  summary: L("Applique des contrôles selon le résultat d'autres contrôles. Les contrôles de la condition n'apparaissent pas dans le rapport ; ceux de <then> ou de <else> oui."),
                  example: "<if>\n  <condition type:\"AND\">\n    <custom_item> … </custom_item>\n  </condition>\n  <then>\n    <report type:\"PASSED\">\n      description : \"Larkspur is not installed\"\n    </report>\n  </then>\n  <else> … </else>\n</if>"),
        HelpEntry(name: "condition", signature: "<condition type:\"AND\"> … </condition>",
                  summary: L("Les contrôles évalués par un <if>. Avec AND tous doivent réussir ; avec OR un seul suffit."),
                  example: "<condition type:\"OR\">\n  <custom_item> … </custom_item>\n  <custom_item> … </custom_item>\n</condition>"),
        HelpEntry(name: "report", signature: "<report type:\"PASSED\"> description : \"…\" </report>",
                  summary: L("Inscrit un résultat fixe dans le rapport, sans rien vérifier : PASSED, FAILED ou WARNING. S'utilise dans <then> ou <else>."),
                  example: "<report type:\"WARNING\">\n  description : \"Larkspur console: review manually\"\n</report>"),
        HelpEntry(name: "type", signature: "type : FILE_CONTENT_CHECK",
                  summary: L("Ce que fait le contrôle. C'est le premier champ ; il décide des autres champs attendus."),
                  example: "type : CMD_EXEC"),
        HelpEntry(name: "description", signature: "description : \"texte\"",
                  summary: L("Le titre du contrôle dans le rapport. Nessus identifie le contrôle par ce texte : il doit être unique dans le fichier."),
                  example: "description : \"Ensure SSH root login is disabled\""),
        HelpEntry(name: "info", signature: "info : \"texte\"",
                  summary: L("L'explication affichée sous le titre : pourquoi ce réglage compte. Peut s'étendre sur plusieurs lignes entre ses guillemets."),
                  example: "info : \"Root logins over SSH hide who did what.\""),
        HelpEntry(name: "solution", signature: "solution : \"texte\"",
                  summary: L("Comment corriger. Affiché dans le rapport quand le contrôle échoue."),
                  example: "solution : \"Set PermitRootLogin to no in /etc/ssh/sshd_config.\""),
        HelpEntry(name: "reference", signature: "reference : \"REF|id,REF|id\"",
                  summary: L("Les référentiels auxquels le contrôle se rattache, pour filtrer les résultats."),
                  example: "reference : \"LEVEL|1A,ISO27001|A.9.2\""),
        HelpEntry(name: "see_also", signature: "see_also : \"url\"",
                  summary: L("Un lien vers le document de référence."),
                  example: "see_also : \"https://docs.demo.example/baseline\""),
        HelpEntry(name: "FILE_CONTENT_CHECK", signature: "file, regex, expect",
                  summary: L("Cherche dans « file » les lignes qui correspondent à « regex », puis vérifie qu'elles correspondent à « expect ». Échoue si aucune ligne n'est trouvée."),
                  example: "type   : FILE_CONTENT_CHECK\nfile   : \"/etc/ssh/sshd_config\"\nregex  : \"^[\\s]*PermitRootLogin[\\s]\"\nexpect : \"^[\\s]*PermitRootLogin[\\s]+no[\\s]*$\""),
        HelpEntry(name: "FILE_CONTENT_CHECK_NOT", signature: "file, regex, expect",
                  summary: L("L'inverse de FILE_CONTENT_CHECK : conforme si aucune ligne du fichier ne correspond."),
                  example: "type   : FILE_CONTENT_CHECK_NOT\nfile   : \"/etc/ssh/sshd_config\"\nregex  : \"^[\\s]*PermitEmptyPasswords[\\s]+yes\"\nexpect : \"^[\\s]*PermitEmptyPasswords[\\s]+yes\""),
        HelpEntry(name: "CMD_EXEC", signature: "cmd, expect",
                  summary: L("Lance « cmd » sur la machine et compare sa sortie à « expect ». À réserver aux commandes en lecture : elle s'exécute avec les droits du scan."),
                  example: "type   : CMD_EXEC\ncmd    : \"/sbin/sysctl net.ipv4.ip_forward\"\nexpect : \"=[\\s]*0\""),
        HelpEntry(name: "FILE_CHECK", signature: "file, owner, group, mode, mask…",
                  summary: L("Vérifie qu'un fichier existe avec le propriétaire, le groupe et les droits indiqués. « mask » accepte tout ce qui est au moins aussi strict."),
                  example: "type  : FILE_CHECK\nfile  : \"/etc/shadow\"\nowner : \"root\"\nmode  : \"600\""),
        HelpEntry(name: "PROCESS_CHECK", signature: "name, status",
                  summary: L("Vérifie qu'un processus tourne (status : ON) ou ne tourne pas (status : OFF)."),
                  example: "type   : PROCESS_CHECK\nname   : \"auditd\"\nstatus : ON"),
        HelpEntry(name: "RPM_CHECK", signature: "rpm, operator",
                  summary: L("Compare la version installée d'un paquet RPM : operator vaut lt, lte, gte, gt ou eq."),
                  example: "type     : RPM_CHECK\nrpm      : \"openssl-3.0.7-1\"\noperator : \"gte\""),
        HelpEntry(name: "regex", signature: "regex : \"expression\"",
                  summary: L("Sélectionne les lignes à examiner. Les caractères + \\ * ( ) ^ se neutralisent avec deux barres obliques inverses ou entre crochets."),
                  example: "regex : \"^[\\s]*PermitRootLogin[\\s]\""),
        HelpEntry(name: "expect", signature: "expect : \"expression\"",
                  summary: L("La forme que doivent avoir les lignes sélectionnées pour que le contrôle réussisse."),
                  example: "expect : \"^[\\s]*PermitRootLogin[\\s]+no[\\s]*$\""),
        HelpEntry(name: "not_expect", signature: "not_expect : \"expression\"",
                  summary: L("La forme que les lignes sélectionnées ne doivent pas avoir."),
                  example: "not_expect : \"yes\""),
        HelpEntry(name: "required", signature: "required : YES | NO",
                  summary: L("Avec NO, le contrôle réussit quand l'élément cherché n'existe pas."),
                  example: "required : NO"),
        HelpEntry(name: "severity", signature: "severity : LOW | MEDIUM | HIGH",
                  summary: L("La gravité d'un échec. Par défaut HIGH ; MEDIUM produit un avertissement."),
                  example: "severity : MEDIUM"),
        HelpEntry(name: "system", signature: "system : \"Linux\"",
                  summary: L("Limite le contrôle à un système, tel que le renvoie la commande uname."),
                  example: "system : \"Linux\""),
        HelpEntry(name: "REGISTRY_SETTING", signature: "value_type, value_data, reg_key, reg_item",
                  summary: L("Lit une valeur du registre Windows et la compare à « value_data »."),
                  example: "type       : REGISTRY_SETTING\nvalue_type : POLICY_DWORD\nvalue_data : 0\nreg_key    : \"HKLM\\Software\\Policies\\Larkspur\"\nreg_item   : \"LegacyMode\""),
        HelpEntry(name: "AUDIT_POWERSHELL", signature: "value_type, value_data, powershell_args",
                  summary: L("Lance PowerShell sur la machine avec « powershell_args » et compare la sortie à « value_data ». Seules les cmdlets get- sont acceptées."),
                  example: "type            : AUDIT_POWERSHELL\nvalue_type      : POLICY_TEXT\nvalue_data      : \"Running\"\npowershell_args : \"(Get-Service -Name WinRM).Status\"\ncheck_type      : CHECK_REGEX"),
        HelpEntry(name: "value_type", signature: "value_type : POLICY_DWORD | POLICY_TEXT | POLICY_SET…",
                  summary: L("Le genre de donnée comparée dans un contrôle Windows : un nombre (POLICY_DWORD), un texte (POLICY_TEXT), Enabled ou Disabled (POLICY_SET)."),
                  example: "value_type : POLICY_DWORD"),
        HelpEntry(name: "value_data", signature: "value_data : valeur",
                  summary: L("La donnée attendue. Un nombre peut être un intervalle, comme [14..MAX] ; plusieurs valeurs acceptées se séparent par ||."),
                  example: "value_data : [14..MAX]"),
        HelpEntry(name: "reg_option", signature: "reg_option : CAN_BE_NULL | CAN_NOT_BE_NULL",
                  summary: L("Dit si le contrôle réussit (CAN_BE_NULL) ou échoue (CAN_NOT_BE_NULL) quand la valeur du registre n'existe pas."),
                  example: "reg_option : CAN_NOT_BE_NULL")
    ]

    static let byName: [String: HelpEntry] = Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0) })

    static var anatomy: [(String, String)] {
        [
            (L("1. La plateforme"), L("<check_type:\"…\"> ouvre le fichier et </check_type> le ferme. Un fichier vise un seul type de système.")),
            (L("2. Les contrôles"), L("Chaque <custom_item> est un contrôle : son type, sa description, puis ce qu'il faut lire et ce qui est attendu.")),
            (L("3. Les conditions"), L("<if>, <condition>, <then> et <else> n'appliquent des contrôles que dans certains cas, par exemple si un logiciel est installé.")),
            (L("4. L'utilisation"), L("Le fichier se téléverse dans une politique de scan Nessus, onglet Compliance, avec des identifiants pour la machine. Nessus ne l'installe pas comme un plugin."))
        ]
    }

    static var notes: [(String, String)] {
        [
            ("\"…\"", L("Les valeurs se mettent entre guillemets ; un guillemet à l'intérieur s'écrit \\\".")),
            ("YES  ON  HIGH", L("Les mots-clés (YES, NO, ON, OFF, POLICY_DWORD…) s'écrivent sans guillemets.")),
            ("[14..MAX]", L("Un intervalle de nombres, bornes comprises ; MIN et MAX sont acceptés.")),
            ("\"a\" || \"b\"", L("Plusieurs valeurs acceptées."))
        ]
    }
}
