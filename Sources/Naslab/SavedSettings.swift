import Foundation

/// The answers a plugin was made from (a template's questions, or a CVE lookup), kept as a comment at the top of
/// the file so that the plugin can be reopened in the "New plugin" sheet and edited.
struct SavedSettings: Codable, Equatable {
    // Template plugins.
    var template: String?
    var name: String?
    var family: String?
    var risk: String?
    var synopsis: String?
    var description: String?
    var solution: String?
    var author: String?
    var values: [String: String]?
    // CVE plugins.
    var cveProduct: String?
    var cveApp: String?
    var cveVersion: String?
    var cves: [String]?

    static let marker = "# NASLab settings (kept so that the plugin can be edited; do not change this line or the next):"
    private static let prefix = "# = "

    init(_ spec: PluginSpec) {
        template = spec.template.rawValue
        name = spec.name
        family = spec.family
        risk = spec.risk
        synopsis = spec.synopsis
        description = spec.description
        solution = spec.solution
        author = spec.author
        values = spec.values.filter { !$0.value.isEmpty }
    }

    init(_ spec: CVEPluginSpec) {
        name = spec.name
        family = spec.family
        author = spec.author
        cveProduct = spec.product.part == "a" ? "\(spec.product.vendor):\(spec.product.product)" : spec.product.id
        cveApp = spec.appName
        cveVersion = spec.version
        cves = spec.cves.map(\.id)
    }

    var isCVE: Bool { cveProduct != nil }

    /// The template plugin these settings describe; nil for a CVE plugin or an unknown template.
    func pluginSpec(scriptID: Int) -> PluginSpec? {
        guard let t = template.flatMap(PluginTemplate.init(rawValue:)) else { return nil }
        var s = PluginSpec()
        s.template = t
        s.scriptID = scriptID
        s.name = name ?? ""
        if let family { s.family = family }
        if let risk, Linter.riskFactors.contains(risk) { s.risk = risk }
        s.synopsis = synopsis ?? ""
        s.description = description ?? ""
        s.solution = solution ?? ""
        if let author, !author.isEmpty { s.author = author }
        s.values = values ?? [:]
        return s
    }

    /// `source` with these settings written as a comment before it.
    func embed(in source: String) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard let data = try? encoder.encode(self), var json = String(data: data, encoding: .utf8) else { return source }
        // JSON escapes line feeds, but not the Unicode line separators, which would cut the comment.
        json = json.replacingOccurrences(of: "\u{2028}", with: "\\u2028").replacingOccurrences(of: "\u{2029}", with: "\\u2029")
        return [Self.marker, Self.prefix + json, "#", ""].joined(separator: "\n") + source
    }

    /// The settings kept in a plugin, if any.
    static func extract(from source: String) -> SavedSettings? {
        let lines = source.components(separatedBy: "\n")
        guard let i = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines) == marker }),
              i + 1 < lines.count, lines[i + 1].hasPrefix(prefix),
              let data = String(lines[i + 1].dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8)
        else { return nil }
        return try? JSONDecoder().decode(SavedSettings.self, from: data)
    }

    /// The source of a plugin made from a template, with its settings.
    static func source(for spec: PluginSpec) -> String {
        SavedSettings(spec).embed(in: spec.template.render(spec))
    }

    /// The source of a CVE plugin, with its settings.
    static func source(for spec: CVEPluginSpec) -> String {
        SavedSettings(spec).embed(in: CVEPlugin.render(spec))
    }

    /// For a plugin made before the settings were kept: the template whose generated code is closest to it.
    /// The step comments count too: they tell apart templates whose code differs in one line (a file read with
    /// `cat` or a command).
    static func guessTemplate(of source: String) -> PluginTemplate? {
        func lines(_ text: String) -> Set<String> {
            Set(text.components(separatedBy: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.count > 3 && !$0.hasPrefix("script_") && !$0.hasPrefix("# =") && !$0.hasPrefix("# >")
                    && !$0.hasPrefix("# NASLab") })
        }
        let have = lines(source)
        var best: (PluginTemplate, Double)?
        for t in PluginTemplate.allCases {
            var spec = PluginSpec()
            spec.template = t
            let want = lines(t.render(spec))
            guard !want.isEmpty else { continue }
            let score = Double(want.intersection(have).count) / Double(want.count)
            if score > (best?.1 ?? 0) { best = (t, score) }
        }
        guard let best, best.1 >= 0.5 else { return nil }
        return best.0
    }
}
