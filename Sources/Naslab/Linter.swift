import Foundation

enum Severity: Int, Comparable {
    case info = 0, warning = 1, error = 2
    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }
}

struct LintIssue: Identifiable, Equatable {
    let id = UUID()
    let severity: Severity
    let line: Int
    let title: String
    let detail: String

    static func == (a: LintIssue, b: LintIssue) -> Bool {
        a.severity == b.severity && a.line == b.line && a.title == b.title
    }
}

struct LintResult {
    var issues: [LintIssue] = []
    var scriptID: Int?
    var scriptName: String?

    var errors: Int { issues.filter { $0.severity == .error }.count }
    var warnings: Int { issues.filter { $0.severity == .warning }.count }
}

enum Linter {
    static let customIDRange = 900_001...999_999
    static let riskFactors = ["None", "Low", "Medium", "High", "Critical"]

    /// Static checks on one plugin. `otherIDs` maps script IDs used elsewhere in the workspace to their file name.
    static func lint(_ source: String, otherIDs: [Int: String] = [:]) -> LintResult {
        var result = LintResult()
        let all = Nasl.tokenize(source)
        let t = all.filter { $0.kind != .comment }

        func add(_ sev: Severity, _ line: Int, _ title: String, _ detail: String) {
            result.issues.append(LintIssue(severity: sev, line: line, title: title, detail: detail))
        }

        // 1. Strings and brackets
        for tok in t where tok.kind == .string && tok.unterminated {
            add(.error, tok.line, L("Chaîne de caractères non fermée"),
                L("Cette chaîne commence par %@ mais n'a pas de guillemet de fin. Tout le reste du fichier est lu comme du texte.", String(tok.text.prefix(1))))
        }
        var stack: [Token] = []
        let pairs: [String: String] = [")": "(", "}": "{", "]": "["]
        for tok in t where tok.kind == .punct {
            if ["(", "{", "["].contains(tok.text) {
                stack.append(tok)
            } else if let open = pairs[tok.text] {
                if let last = stack.last, last.text == open {
                    stack.removeLast()
                } else {
                    add(.error, tok.line, L("« %@ » en trop", tok.text),
                        L("Ce caractère ferme un bloc qui n'a pas été ouvert. Vérifiez les parenthèses et accolades des lignes précédentes."))
                }
            }
        }
        for tok in stack {
            add(.error, tok.line, L("« %@ » jamais refermé", tok.text),
                L("Ce bloc ouvert ici n'est pas refermé avant la fin du fichier."))
        }

        // Helpers over the token stream
        func isCall(_ i: Int) -> Bool {
            (t[i].kind == .identifier || t[i].kind == .keyword) && i + 1 < t.count && t[i + 1].text == "("
        }
        func closing(of openIndex: Int) -> Int? {
            let open = t[openIndex].text
            let close = open == "(" ? ")" : (open == "{" ? "}" : "]")
            var depth = 0
            var i = openIndex
            while i < t.count {
                if t[i].kind == .punct {
                    if t[i].text == open { depth += 1 }
                    if t[i].text == close { depth -= 1; if depth == 0 { return i } }
                }
                i += 1
            }
            return nil
        }
        func unquote(_ s: String) -> String {
            s.count >= 2 ? String(s.dropFirst().dropLast()) : s
        }

        var calls: [String: [Int]] = [:]   // name -> token indexes
        for i in t.indices where isCall(i) {
            calls[t[i].text, default: []].append(i)
        }
        func firstLine(_ name: String) -> Int? { calls[name]?.first.map { t[$0].line } }

        // 2. Description block
        var descRange: ClosedRange<Int>?
        for i in t.indices where t[i].text == "if" && i + 4 < t.count {
            if t[i + 1].text == "(" && t[i + 2].text == "description" && t[i + 3].text == ")" && t[i + 4].text == "{" {
                if let end = closing(of: i + 4) { descRange = (i + 4)...end }
                break
            }
        }
        if descRange == nil {
            add(.error, 1, L("Bloc de description absent"),
                L("Un plugin commence par « if (description) { … exit(0); } ». Nessus lit ce bloc pour connaître l'identifiant, le nom et la famille du plugin sans exécuter le test."))
        } else if let r = descRange {
            // must end with exit(0);
            let inner = Array(t[r])
            let tail = inner.suffix(6).map(\.text).joined()
            if !tail.hasSuffix("exit(0);}") {
                add(.error, t[r.upperBound].line, L("Le bloc de description ne se termine pas par exit(0)"),
                    L("Sans « exit(0); » à la fin du bloc, Nessus exécuterait le test pendant qu'il construit sa base de plugins."))
            }
        }

        // 3. Metadata
        if let idx = calls["script_id"]?.first {
            let arg = idx + 2 < t.count ? t[idx + 2] : nil
            if let arg, arg.kind == .number, let id = Int(arg.text) {
                result.scriptID = id
                if !customIDRange.contains(id) {
                    add(.error, arg.line, L("Identifiant %d hors de la plage réservée", id),
                        L("Les plugins personnalisés doivent utiliser un script_id entre 900001 et 999999. En dehors, il peut entrer en conflit avec un plugin officiel et être écrasé à la prochaine mise à jour."))
                }
                if let other = otherIDs[id] {
                    add(.error, arg.line, L("Identifiant %d déjà utilisé", id),
                        L("Le plugin « %@ » de ce dossier utilise le même script_id. Deux plugins avec le même identifiant : un seul sera chargé.", other))
                }
            } else {
                add(.error, t[idx].line, L("script_id doit être un nombre"),
                    L("Écrivez par exemple script_id(900001); avec un nombre entier entre 900001 et 999999."))
            }
        } else if descRange != nil {
            add(.error, 1, L("script_id manquant"),
                L("Chaque plugin a un identifiant unique. Ajoutez script_id(9xxxxx); dans le bloc de description, entre 900001 et 999999."))
        }

        if let idx = calls["script_name"]?.first {
            if let close = closing(of: idx + 1),
               let str = t[(idx + 2)..<close].first(where: { $0.kind == .string }) {
                result.scriptName = unquote(str.text)
            }
        } else if descRange != nil {
            add(.error, 1, L("script_name manquant"),
                L("Le nom affiché dans les résultats de scan. Ajoutez script_name(english:\"…\");"))
        }

        if let idx = calls["script_category"]?.first {
            let arg = idx + 2 < t.count ? t[idx + 2] : nil
            if let arg, !Nasl.categories.contains(arg.text) {
                add(.error, arg.line, L("Catégorie « %@ » inconnue", arg.text),
                    L("Utilisez une catégorie connue : ACT_GATHER_INFO pour un test sans danger (le cas le plus courant), ACT_ATTACK pour un test actif, ACT_DESTRUCTIVE_ATTACK s'il peut perturber la cible."))
            }
        } else if descRange != nil {
            add(.error, 1, L("script_category manquant"),
                L("La catégorie indique à Nessus quand lancer le plugin et s'il est sans danger. Ajoutez script_category(ACT_GATHER_INFO);"))
        }

        if calls["script_family"] == nil, descRange != nil {
            add(.warning, 1, L("script_family manquant"),
                L("La famille range le plugin dans l'interface de Nessus. Ajoutez par exemple script_family(english:\"Misc.\");"))
        }
        if calls["script_version"] == nil, descRange != nil {
            add(.info, 1, L("script_version manquant"),
                L("Un numéro de version aide à savoir quelle révision du plugin tourne. Ajoutez script_version(\"1.0\");"))
        }
        if calls["script_copyright"] == nil, descRange != nil {
            add(.info, 1, L("script_copyright manquant"),
                L("Indiquez l'auteur du plugin : script_copyright(english:\"…\");"))
        }

        // script_set_attribute
        var attributes: [String: (line: Int, value: String?)] = [:]
        for idx in calls["script_set_attribute"] ?? [] {
            guard let close = closing(of: idx + 1) else { continue }
            let args = Array(t[(idx + 2)..<close])
            var name: String?
            var value: String?
            for (k, a) in args.enumerated() where a.kind == .identifier && k + 2 < args.count && args[k + 1].text == ":" {
                if a.text == "attribute", args[k + 2].kind == .string { name = unquote(args[k + 2].text) }
                if a.text == "value", args[k + 2].kind == .string { value = unquote(args[k + 2].text) }
            }
            if let name { attributes[name] = (t[idx].line, value) }
        }
        if descRange != nil {
            let wanted: [(String, String)] = [
                ("synopsis", L("Le résumé en une phrase affiché en tête du résultat.")),
                ("description", L("L'explication détaillée de ce que le plugin a trouvé.")),
                ("solution", L("Ce que la personne qui lit le rapport doit faire pour corriger.")),
                ("risk_factor", L("La sévérité affichée : None, Low, Medium, High ou Critical."))
            ]
            for (name, why) in wanted where attributes[name] == nil {
                add(.warning, 1, L("Attribut « %@ » manquant", name),
                    why + " " + L("Ajoutez script_set_attribute(attribute:\"%@\", value:\"…\");", name))
            }
            if let rf = attributes["risk_factor"], let v = rf.value, !riskFactors.contains(v) {
                add(.error, rf.line, L("risk_factor « %@ » invalide", v),
                    L("Les valeurs acceptées sont None, Low, Medium, High et Critical, avec la majuscule."))
            }
            if !attributes.isEmpty, calls["script_end_attributes"] == nil {
                add(.warning, attributes.values.map(\.line).max() ?? 1, L("script_end_attributes() manquant"),
                    L("Après le dernier script_set_attribute, appelez script_end_attributes(); pour clore la liste des attributs."))
            }
        }

        // 4. Body
        let bodyStart = descRange?.upperBound ?? 0
        let body = Array(t[min(bodyStart, t.count)...])
        let bodyCalls = Set(body.indices.filter {
            (body[$0].kind == .identifier || body[$0].kind == .keyword) && $0 + 1 < body.count && body[$0 + 1].text == "("
        }.map { body[$0].text })

        let reporting: Set<String> = ["security_report_v4", "security_hole", "security_warning", "security_note",
                                      "security_report", "set_kb_item", "replace_kb_item", "register_service",
                                      "security_report_with_attachments", "report_xml_tag"]
        if descRange != nil, bodyCalls.isDisjoint(with: reporting) {
            add(.warning, body.first?.line ?? 1, L("Le plugin ne rapporte jamais rien"),
                L("Aucun appel à security_report_v4() ni à set_kb_item() après la description : le plugin tournera mais n'apparaîtra jamais dans un résultat de scan."))
        }
        for old in ["security_hole", "security_warning", "security_note"] {
            if let line = firstLine(old) {
                add(.info, line, L("%@() est une ancienne fonction", old),
                    L("Elle fonctionne encore, mais security_report_v4(port:…, severity:SECURITY_…, extra:…) est la forme actuelle et permet de choisir la sévérité explicitement."))
            }
        }
        if let line = firstLine("display") {
            add(.info, line, L("display() laissé dans le code"),
                L("display() écrit dans la console : utile pendant la mise au point avec nasl, invisible dans un scan. Pensez à le retirer avant de déployer."))
        }
        if descRange != nil, calls["include"] == nil,
           bodyCalls.contains("security_report_v4") || bodyCalls.contains("audit") {
            add(.warning, body.first?.line ?? 1, L("Aucun include"),
                L("security_report_v4() et audit() sont définis dans les bibliothèques de Nessus. Ajoutez par exemple include(\"audit.inc\"); et include(\"global_settings.inc\"); après la description."))
        }

        // 5. Assignment inside a condition
        for i in t.indices where (t[i].text == "if" || t[i].text == "while") && i + 1 < t.count && t[i + 1].text == "(" {
            guard let close = closing(of: i + 1) else { continue }
            var depth = 0
            for k in (i + 1)...close {
                if t[k].text == "(" { depth += 1 }
                if t[k].text == ")" { depth -= 1 }
                if depth == 1, t[k].kind == .op, t[k].text == "=" {
                    add(.warning, t[k].line, L("« = » dans une condition"),
                        L("Un seul « = » affecte une valeur au lieu de comparer. Pour comparer, écrivez « == »."))
                    break
                }
            }
        }

        // Errors first, then by line.
        result.issues.sort { (-$0.severity.rawValue, $0.line) < (-$1.severity.rawValue, $1.line) }
        return result
    }
}
