import Foundation

/// Keeps the description given to the AI generator inside the plugin it wrote, as a comment at the top of the file,
/// so that the plugin can later be regenerated from the same request.
enum AIRequestNote {
    static let marker = "# NASLab AI request (kept so that the plugin can be regenerated):"
    private static let prefix = "# > "

    /// `source` with the description written as a comment before it.
    static func embed(_ description: String, in source: String) -> String {
        let text = description.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return source }
        let lines = text.components(separatedBy: .newlines).map { $0.isEmpty ? "# >" : prefix + $0 }
        return ([marker] + lines + ["#", ""]).joined(separator: "\n") + source
    }

    /// The description kept in a plugin written by the AI generator, if any.
    static func extract(from source: String) -> String? {
        let lines = source.components(separatedBy: .newlines)
        guard let start = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == marker }) else { return nil }
        var out: [String] = []
        for line in lines[(start + 1)...] {
            if line.hasPrefix(prefix) { out.append(String(line.dropFirst(prefix.count))) }
            else if line == "# >" { out.append("") }
            else { break }
        }
        let text = out.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }
}

/// What a regeneration starts from: the settings read back from an existing plugin.
struct RegenerationSeed {
    var description = ""
    /// True when the description is the one first given to the AI generator, false when it was rebuilt from the
    /// plugin's own report texts.
    var isOriginal = false
    var risk: String?
    var family: String?

    init(source: String) {
        if let note = AIRequestNote.extract(from: source) {
            description = note
            isOriginal = true
        } else {
            description = [Self.attribute("synopsis", in: source), Self.attribute("description", in: source)]
                .compactMap { $0 }.joined(separator: "\n\n")
        }
        risk = Self.attribute("risk_factor", in: source).flatMap { r in Linter.riskFactors.first { $0 == r } }
        family = Self.call("script_family", in: source)
    }

    /// The value of `script_set_attribute(attribute:"name", value:"…")`.
    static func attribute(_ name: String, in source: String) -> String? {
        let pattern = #"script_set_attribute\s*\(\s*attribute\s*:\s*["']"# + name
            + #"["']\s*,\s*value\s*:\s*(?:"([^"]*)"|'((?:[^'\\]|\\.)*)')"#
        return firstCapture(pattern, in: source)
    }

    /// The string argument of a call such as `script_family(english:"Misc.")`.
    static func call(_ function: String, in source: String) -> String? {
        let pattern = function + #"\s*\(\s*(?:english\s*:\s*)?(?:"([^"]*)"|'((?:[^'\\]|\\.)*)')"#
        return firstCapture(pattern, in: source)
    }

    private static func firstCapture(_ pattern: String, in source: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern),
              let m = re.firstMatch(in: source, range: NSRange(source.startIndex..., in: source)) else { return nil }
        for i in 1..<m.numberOfRanges {
            if let r = Range(m.range(at: i), in: source) {
                let value = String(source[r]).trimmingCharacters(in: .whitespacesAndNewlines)
                return value.isEmpty ? nil : value
            }
        }
        return nil
    }
}
