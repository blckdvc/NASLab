import Foundation

// MARK: Products

/// A product as the CPE dictionary of the NVD names it: part (a application, o system, h hardware), vendor, product.
struct CPEProduct: Hashable, Identifiable {
    var part = "a"
    var vendor: String
    var product: String
    var id: String { "\(part):\(vendor):\(product)" }

    init(part: String = "a", vendor: String, product: String) {
        self.part = part
        self.vendor = vendor
        self.product = product
    }

    /// Reads "vendor:product", "a:vendor:product", "cpe:/a:vendor:product" or "cpe:2.3:a:vendor:product:…".
    init?(_ text: String) {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("cpe:2.3:") { s.removeFirst(8) } else if s.hasPrefix("cpe:/") { s.removeFirst(5) }
        var parts = CPEProduct.split(s)
        if parts.count >= 3, ["a", "o", "h"].contains(parts[0]) {
            part = parts.removeFirst()
        } else if parts.count != 2 {
            return nil
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-+~!\\"))
        guard parts.count >= 2, !parts[0].isEmpty, !parts[1].isEmpty, parts[0] != "*", parts[1] != "*",
              parts[0].unicodeScalars.allSatisfy(allowed.contains), parts[1].unicodeScalars.allSatisfy(allowed.contains)
        else { return nil }
        vendor = parts[0]
        product = parts[1]
    }

    /// Splits a CPE 2.3 string on the colons that are not escaped with a backslash.
    static func split(_ s: String) -> [String] {
        var out: [String] = []
        var cur = ""
        var escaped = false
        for c in s {
            if escaped { cur.append(c); escaped = false; continue }
            if c == "\\" { cur.append(c); escaped = true; continue }
            if c == ":" { out.append(cur); cur = "" } else { cur.append(c) }
        }
        out.append(cur)
        return out
    }

    /// The form Nessus uses in its plugins.
    var uri: String { "cpe:/\(part):\(vendor):\(product)" }
    /// The CPE 2.3 form the NVD expects, with a version or any version.
    func formatted(version: String? = nil) -> String {
        let v = (version ?? "").trimmingCharacters(in: .whitespaces)
        let escaped = v.isEmpty ? "*" : v.map { c -> String in
            c.isLetter || c.isNumber || c == "." || c == "_" || c == "-" ? String(c) : "\\" + String(c)
        }.joined()
        return "cpe:2.3:\(part):\(vendor):\(product):\(escaped):*:*:*:*:*:*:*"
    }
    /// Where the detection plugins record the versions they find, one item per port and install.
    var kbKey: String {
        let slug = "\(part)_\(vendor)_\(product)".map { $0.isLetter || $0.isNumber ? String($0) : "_" }.joined()
        return "NASLab/Software/" + slug
    }
}

/// A product of the CPE dictionary, offered while typing.
struct CPESuggestion: Identifiable {
    let product: CPEProduct
    let title: String
    var id: String { product.id }
}

/// A detection plugin of the folder and the product whose versions it records.
struct SoftwareDetection: Identifiable {
    let file: String
    let app: String
    let product: CPEProduct
    var id: String { file }
}

// MARK: Versions

enum Version {
    /// Compares two version strings piece by piece: numbers as numbers, letters as text ("1.1.1k" > "1.1.1f").
    static func compare(_ a: String, _ b: String) -> Int {
        let pa = pieces(a), pb = pieces(b)
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : "0"
            let y = i < pb.count ? pb[i] : "0"
            if let xi = Int(x), let yi = Int(y) {
                if xi != yi { return xi < yi ? -1 : 1 }
            } else if Int(x) != nil {
                return 1       // 1.0.1 > 1.0.beta
            } else if Int(y) != nil {
                return -1
            } else if x != y {
                return x < y ? -1 : 1
            }
        }
        return 0
    }

    private static func pieces(_ s: String) -> [String] {
        var out: [String] = []
        var cur = ""
        var digits: Bool?
        for c in s.lowercased() {
            guard c.isLetter || c.isNumber else {
                if !cur.isEmpty { out.append(cur) }
                cur = ""; digits = nil
                continue
            }
            let d = c.isNumber
            if let digits, digits != d, !cur.isEmpty { out.append(cur); cur = "" }
            digits = d
            cur.append(c)
        }
        if !cur.isEmpty { out.append(cur) }
        return out
    }
}

/// The versions of a product that a CVE affects, as one line of the NVD configurations.
struct VersionRange: Hashable {
    var start: String?
    var startIncluding = true
    var end: String?
    var endIncluding = false

    func contains(_ version: String) -> Bool {
        if let start {
            let c = Version.compare(version, start)
            if c < 0 || (c == 0 && !startIncluding) { return false }
        }
        if let end {
            let c = Version.compare(version, end)
            if c > 0 || (c == 0 && !endIncluding) { return false }
        }
        return true
    }

    var text: String {
        switch (start, end) {
        case (nil, nil): return L("toutes les versions")
        case let (s?, e?) where s == e && startIncluding && endIncluding: return s
        case let (s?, nil): return (startIncluding ? "≥ " : "> ") + s
        case let (nil, e?): return (endIncluding ? "≤ " : "< ") + e
        case let (s?, e?): return (startIncluding ? "≥ " : "> ") + s + (endIncluding ? ", ≤ " : ", < ") + e
        }
    }
}

// MARK: CVEs

struct CVEItem: Identifiable, Hashable {
    let id: String
    var summary = ""
    var published = ""
    /// CRITICAL, HIGH, MEDIUM, LOW or NONE, from the most recent CVSS version available.
    var severity = ""
    var score: Double?
    var vector: String?
    /// The CVSS v3 vector, which Nessus can show.
    var vector3: String?
    /// Listed in the CISA catalog of vulnerabilities exploited in the wild.
    var exploited = false
    var ranges: [VersionRange] = []

    var riskFactor: String {
        switch severity {
        case "CRITICAL": return "Critical"
        case "HIGH": return "High"
        case "MEDIUM": return "Medium"
        case "LOW": return "Low"
        default: return "None"
        }
    }

    var url: String { "https://nvd.nist.gov/vuln/detail/" + id }

    /// Exploited CVEs first, then by score, then the newest.
    static func moreSevere(_ a: CVEItem, _ b: CVEItem) -> Bool {
        (a.exploited ? 1 : 0, a.score ?? 0, a.id) > (b.exploited ? 1 : 0, b.score ?? 0, b.id)
    }

    func affects(_ version: String) -> Bool {
        ranges.contains { $0.contains(version) }
    }
}

enum NVDError: LocalizedError {
    case badProduct
    case http(Int)
    case network(String)
    case format

    var errorDescription: String? {
        switch self {
        case .badProduct: return L("Indiquez le produit sous la forme éditeur:produit, par exemple apache:http_server.")
        case .http(403), .http(429): return L("La NVD limite le nombre de demandes. Réessayez dans 30 secondes, ou ajoutez une clé d'API NVD dans les réglages.")
        case .http(404): return L("La NVD ne connaît pas ce produit. Vérifiez l'identifiant CPE avec « Suggestions ».")
        case .http(let code): return L("La NVD a répondu par une erreur %d. Réessayez dans un instant.", code)
        case .network(let message): return L("Connexion à la NVD impossible : %@", message)
        case .format: return L("La réponse de la NVD est illisible.")
        }
    }
}

/// The NVD key, kept in the macOS keychain: optional, it raises the limit of the NVD from 5 to 50 requests per 30 seconds.
enum NVDKeyStore {
    static let account = "nvd-api-key"
    static func load() -> String? { Keychain.load(account) }
    static func save(_ key: String) { Keychain.save(account, key) }
    static func delete() { Keychain.delete(account) }
    static var hasKey: Bool { load() != nil }
}

/// Reads the National Vulnerability Database (services.nvd.nist.gov, API 2.0). Only product names and versions are sent.
enum NVD {
    static let base = "https://services.nvd.nist.gov/rest/json/"
    /// More than this many CVEs for one product means the version should be given.
    static let maxResults = 4000

    private static func get(_ path: String, _ query: [URLQueryItem]) async throws -> [String: Any] {
        var comps = URLComponents(string: base + path)!
        comps.queryItems = query
        var req = URLRequest(url: comps.url!)
        req.timeoutInterval = 60
        let key = NVDKeyStore.load()
        if let key { req.setValue(key, forHTTPHeaderField: "apiKey") }
        // Without a key the NVD accepts 5 requests per 30 seconds: wait and retry when it refuses.
        for attempt in 0..<3 {
            let data: Data
            let response: URLResponse
            do {
                (data, response) = try await URLSession.shared.data(for: req)
            } catch {
                throw NVDError.network(error.localizedDescription)
            }
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            if [403, 429, 503].contains(status), attempt < 2 {
                try await Task.sleep(nanoseconds: (key == nil ? 8 : 2) * 1_000_000_000)
                continue
            }
            guard status == 200 else { throw NVDError.http(status) }
            guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw NVDError.format }
            return json
        }
        throw NVDError.http(429)
    }

    /// Products of the CPE dictionary whose name contains the words typed.
    static func suggest(_ words: String) async throws -> [CPESuggestion] {
        if Demo.enabled { return DemoCVE.suggestions }
        let json = try await get("cpes/2.0", [URLQueryItem(name: "keywordSearch", value: words),
                                             URLQueryItem(name: "resultsPerPage", value: "200")])
        var seen = Set<String>()
        var out: [CPESuggestion] = []
        for item in json["products"] as? [[String: Any]] ?? [] {
            guard let cpe = item["cpe"] as? [String: Any], let name = cpe["cpeName"] as? String,
                  let p = CPEProduct(name), seen.insert(p.id).inserted else { continue }
            let titles = cpe["titles"] as? [[String: Any]] ?? []
            let title = (titles.first { $0["lang"] as? String == "en" } ?? titles.first)?["title"] as? String ?? ""
            out.append(CPESuggestion(product: p, title: title))
        }
        return out
    }

    /// The CVEs of a product; with a version, only those whose affected versions include it.
    static func cves(for product: CPEProduct, version: String?) async throws -> (items: [CVEItem], truncated: Bool) {
        if Demo.enabled { return (DemoCVE.items.filter { version == nil || $0.affects(version!) }, false) }
        let v = version?.trimmingCharacters(in: .whitespaces)
        let ver = (v?.isEmpty ?? true) ? nil : v
        var items: [CVEItem] = []
        var start = 0
        var total = 0
        repeat {
            let json = try await get("cves/2.0", [
                URLQueryItem(name: "virtualMatchString", value: product.formatted(version: ver)),
                URLQueryItem(name: "noRejected", value: nil),
                URLQueryItem(name: "resultsPerPage", value: "2000"),
                URLQueryItem(name: "startIndex", value: String(start))
            ])
            total = json["totalResults"] as? Int ?? 0
            let list = json["vulnerabilities"] as? [[String: Any]] ?? []
            for entry in list {
                guard let cve = entry["cve"] as? [String: Any], let item = parse(cve, product: product) else { continue }
                // The NVD matches broadly: keep only the CVEs whose ranges hold the version.
                if let ver, !item.affects(ver) { continue }
                items.append(item)
            }
            start += max(list.count, 1)
            if list.isEmpty { break }
        } while start < min(total, maxResults)
        items.sort(by: CVEItem.moreSevere)
        return (items, total > maxResults)
    }

    static func parse(_ cve: [String: Any], product: CPEProduct) -> CVEItem? {
        guard let id = cve["id"] as? String else { return nil }
        var item = CVEItem(id: id)
        let descriptions = cve["descriptions"] as? [[String: Any]] ?? []
        let summary = (descriptions.first { $0["lang"] as? String == "en" }?["value"] as? String) ?? ""
        item.summary = summary.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        item.published = String((cve["published"] as? String ?? "").prefix(10))
        item.exploited = cve["cisaExploitAdd"] != nil

        // Scores: the primary source first, the most recent CVSS version first.
        let metrics = cve["metrics"] as? [String: Any] ?? [:]
        func best(_ key: String) -> [String: Any]? {
            let list = metrics[key] as? [[String: Any]] ?? []
            return list.first { $0["type"] as? String == "Primary" } ?? list.first
        }
        for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
            guard let m = best(key), let data = m["cvssData"] as? [String: Any] else { continue }
            if item.score == nil {
                item.score = data["baseScore"] as? Double
                item.vector = data["vectorString"] as? String
                item.severity = ((data["baseSeverity"] as? String) ?? (m["baseSeverity"] as? String) ?? "").uppercased()
            }
            if item.vector3 == nil, key == "cvssMetricV31" || key == "cvssMetricV30" {
                item.vector3 = data["vectorString"] as? String
            }
        }

        // Affected versions: the vulnerable lines of the configurations that name the product.
        var ranges: [VersionRange] = []
        func walk(_ node: [String: Any]) {
            for m in node["cpeMatch"] as? [[String: Any]] ?? [] {
                guard m["vulnerable"] as? Bool == true, let criteria = m["criteria"] as? String else { continue }
                let f = CPEProduct.split(criteria.lowercased())
                guard f.count > 5, f[3] == product.vendor, f[4] == product.product else { continue }
                var r = VersionRange()
                let exact = f[5]
                if exact != "*" && exact != "-" && !exact.isEmpty {
                    let plain = exact.replacingOccurrences(of: "\\", with: "")
                    r.start = plain; r.end = plain; r.endIncluding = true
                } else {
                    if let s = m["versionStartIncluding"] as? String { r.start = s; r.startIncluding = true }
                    if let s = m["versionStartExcluding"] as? String { r.start = s; r.startIncluding = false }
                    if let e = m["versionEndIncluding"] as? String { r.end = e; r.endIncluding = true }
                    if let e = m["versionEndExcluding"] as? String { r.end = e; r.endIncluding = false }
                }
                if !ranges.contains(r) { ranges.append(r) }
            }
            for child in node["children"] as? [[String: Any]] ?? [] { walk(child) }
        }
        for config in cve["configurations"] as? [[String: Any]] ?? [] {
            for node in config["nodes"] as? [[String: Any]] ?? [] { walk(node) }
        }
        guard !ranges.isEmpty else { return nil }
        item.ranges = ranges
        return item
    }
}

// MARK: Plugin

/// What the CVE lookup turns into a plugin.
struct CVEPluginSpec {
    var name = ""
    var appName = ""
    var product: CPEProduct
    var version: String?
    var cves: [CVEItem]
    var scriptID = 900_001
    var family = "Misc."
    var author = NSUserName()
    /// The plugin that records the versions of the product, if the folder has one.
    var detection: String?
}

enum CVEPlugin {
    /// A NASL single-quoted string.
    private static func nq(_ text: String) -> String {
        let flat = text.replacingOccurrences(of: "\n", with: " ").replacingOccurrences(of: "\r", with: "")
        return "'" + flat.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'") + "'"
    }

    /// Text for a NASL double-quoted string, which cannot hold a double quote.
    private static func dq(_ text: String) -> String {
        text.replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\r", with: "")
    }

    static let riskOrder = ["None", "Low", "Medium", "High", "Critical"]

    static func risk(_ cves: [CVEItem]) -> String {
        cves.map(\.riskFactor).max { riskOrder.firstIndex(of: $0)! < riskOrder.firstIndex(of: $1)! } ?? "Medium"
    }

    static func defaultName(_ app: String, version: String?, count: Int) -> String {
        let v = (version ?? "").trimmingCharacters(in: .whitespaces)
        let what = count == 1 ? "Vulnerability" : "Multiple Vulnerabilities"
        return v.isEmpty ? "\(app) \(what) (NVD)" : "\(app) \(v) \(what) (NVD)"
    }

    static func render(_ s: CVEPluginSpec) -> String {
        let app = s.appName.isEmpty ? s.product.product : s.appName
        let name = dq(s.name.isEmpty ? defaultName(app, version: s.version, count: s.cves.count) : s.name)
        let cves = s.cves.sorted(by: CVEItem.moreSevere)
        let riskFactor = risk(cves)
        let sev: String
        switch riskFactor {
        case "Critical", "High": sev = "SECURITY_HOLE"
        case "Medium": sev = "SECURITY_WARNING"
        default: sev = "SECURITY_NOTE"
        }
        let today = Date()
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.dateFormat = "yyyy/MM/dd"
        let year = Calendar.current.component(.year, from: today)

        // Description: one line per CVE, the most severe first.
        let shown = cves.prefix(40).map { c -> String in
            var line = c.summary.replacingOccurrences(of: "\n", with: " ")
            if line.count > 220 { line = String(line.prefix(217)) + "..." }
            let score = c.score.map { String(format: " (CVSS %.1f)", $0) } ?? ""
            return "  - \(c.id)\(score)\(c.exploited ? " [known exploited]" : ""): \(line)"
        }
        var list = shown.joined(separator: "\n")
        if cves.count > shown.count { list += "\n  - and \(cves.count - shown.count) more, listed in the plugin output." }
        let description = dq("""
        According to the version recorded by its detection plugin, \(app) on the remote host is affected by \
        known vulnerabilities published in the National Vulnerability Database (NVD). The plugin output lists \
        only the CVEs whose affected versions include the installed one.

        \(list)

        Data from the NVD retrieved on \(fmt.string(from: today)). Linux distributions often backport fixes \
        without changing the upstream version: check the advisories of the distribution before acting.
        """)

        var attributes: [String] = []
        attributes.append("script_set_attribute(attribute:\"see_also\", value:\"\(cves.prefix(10).map(\.url).joined(separator: "\n"))\");")
        if let worst = cves.first(where: { $0.vector3 != nil }), let v3 = worst.vector3 {
            attributes.append("script_set_cvss3_base_vector(\"\(v3.replacingOccurrences(of: "CVSS:3.1/", with: "CVSS:3.0/"))\");")
            attributes.append("script_set_attribute(attribute:\"cvss_score_source\", value:\"\(worst.id)\");")
        }
        if cves.contains(where: \.exploited) {
            attributes.append("script_set_attribute(attribute:\"exploit_available\", value:\"true\");")
            attributes.append("script_set_attribute(attribute:\"exploited_by_malware\", value:\"true\");")
        }
        if let first = cves.map(\.published).filter({ !$0.isEmpty }).min() {
            attributes.append("script_set_attribute(attribute:\"vuln_publication_date\", value:\"\(first.replacingOccurrences(of: "-", with: "/"))\");")
        }
        attributes.append("script_set_attribute(attribute:\"plugin_publication_date\", value:\"\(fmt.string(from: today))\");")
        attributes.append("script_set_attribute(attribute:\"cpe\", value:\"\(s.product.uri)\");")

        // The ranges, one line per CVE and range: CVE|from|included|to|included, "*" for no limit.
        var lines: [String] = []
        for c in cves {
            for r in c.ranges {
                lines.append(nq("\(c.id)|\(r.start ?? "*")|\(r.startIncluding ? 1 : 0)|\(r.end ?? "*")|\(r.endIncluding ? 1 : 0)"))
            }
        }

        let ids = cves.map { "\"\($0.id)\"" }
        let cveCall = stride(from: 0, to: ids.count, by: 6).map {
            ids[$0..<min($0 + 6, ids.count)].joined(separator: ", ")
        }.joined(separator: ",\n                ")
        let dependency = s.detection.map { "  script_dependencies(\"\(dq($0))\");\n" }
            ?? "  # No detection plugin of this product was found in the folder: create one with a\n  # \"Software detection\" template, then name it here with script_dependencies().\n"

        return """
        #
        # \(name)
        # Custom plugin generated with NASLab (CVE lookup) from the NVD on \(fmt.string(from: today)).
        # NASLab-CVE: cpe=\(s.product.formatted(version: nil)) version=\(s.version ?? "*")
        #

        include("compat.inc");

        if (description)
        {
          script_id(\(s.scriptID));
          script_version("1.0");
          script_cve_id(\(cveCall));

          script_name(english:"\(name)");
          script_summary(english:"Checks the version of \(dq(app)) recorded by its detection plugin.");

          script_set_attribute(attribute:"synopsis", value:"The remote host runs a version of \(dq(app)) affected by known vulnerabilities.");
          script_set_attribute(attribute:"description", value:"\(description)");
          script_set_attribute(attribute:"solution", value:"Upgrade \(dq(app)) to a version that fixes these vulnerabilities, as advised by its vendor.");
          script_set_attribute(attribute:"risk_factor", value:"\(riskFactor)");
          script_set_attribute(attribute:"plugin_type", value:"combined");
          \(attributes.joined(separator: "\n  "))
          script_end_attributes();

          script_category(ACT_GATHER_INFO);
          script_family(english:"\(dq(s.family.isEmpty ? "Misc." : s.family))");
          script_copyright(english:"\(year) \(dq(s.author.isEmpty ? "Custom" : s.author))");

        \(dependency)
          exit(0);
        }

        include("audit.inc");
        include("global_settings.inc");
        include("misc_func.inc");

        app = \(nq(app));

        # 1. Read the installs recorded by the detection plugin: one item per port
        #    and install, named \(s.product.kbKey)/<port>/<n>, whose value is the version.
        installs = get_kb_list(\(nq(s.product.kbKey + "/*")));
        if (isnull(installs))
          audit(AUDIT_NOT_INST, app);

        # 2. The versions affected by each CVE, as published by the NVD.
        #    Each line: CVE | lowest affected | included (1/0) | upper bound | included (1/0).
        #    "*" means no limit on that side.
        ranges = make_list(
          \(lines.joined(separator: ",\n  "))
        );

        # TRUE when the version lies between the two bounds of a range.
        function naslab_in_range(version, lo, lo_incl, hi, hi_incl)
        {
          local_var c;
          if (lo != '*')
          {
            c = ver_compare(ver:version, fix:lo, strict:FALSE);
            if (isnull(c) || c < 0 || (c == 0 && !lo_incl)) return FALSE;
          }
          if (hi != '*')
          {
            c = ver_compare(ver:version, fix:hi, strict:FALSE);
            if (isnull(c) || c > 0 || (c == 0 && !hi_incl)) return FALSE;
          }
          return TRUE;
        }

        # 3. Compare each install with the ranges and report the CVEs that apply to it.
        vulnerable = FALSE;
        foreach key (keys(installs))
        {
          version = installs[key];
          port = int(ereg_replace(pattern:"^.*/([0-9]+)/[0-9]+$", replace:"\\1", string:key));
          seen = make_array();
          found = '';
          foreach range (ranges)
          {
            f = split(range, sep:'|', keep:FALSE);
            if (seen[f[0]]) continue;
            if (naslab_in_range(version:version, lo:f[1], lo_incl:int(f[2]), hi:f[3], hi_incl:int(f[4])))
            {
              seen[f[0]] = TRUE;
              found += '    ' + f[0] + '\\n';
            }
          }
          if (!strlen(found)) continue;

          vulnerable = TRUE;
          report = '\\n  Product           : ' + app +
                   '\\n  Installed version : ' + version +
                   '\\n  Applicable CVEs   :\\n' + found;
          security_report_v4(port:port, severity:\(sev), extra:report);
        }

        if (!vulnerable)
          audit(AUDIT_HOST_NOT, "affected");

        """
    }

    /// The products recorded by the detection plugins of the folder: file name, product name and CPE.
    static func detections(in plugins: [(name: String, source: String)]) -> [SoftwareDetection] {
        plugins.compactMap { p in
            guard p.source.contains("NASLab/Software/"),
                  !p.source.contains("NASLab-CVE:"),
                  let cpe = capture(#"(?m)^cpe = '([^']+)';"#, p.source),
                  let product = CPEProduct(cpe) else { return nil }
            let app = capture(#"(?m)^app = '([^']*)';"#, p.source) ?? product.product
            return SoftwareDetection(file: p.name, app: app, product: product)
        }
    }

    private static func capture(_ pattern: String, _ text: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern),
              let m = re.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              let r = Range(m.range(at: 1), in: text) else { return nil }
        return String(text[r])
    }
}

// MARK: Demo

enum DemoCVE {
    static let product = CPEProduct(vendor: "wrenfield", product: "wrenfield_server")
    static let suggestions: [CPESuggestion] = [
        CPESuggestion(product: product, title: "Wrenfield Server"),
        CPESuggestion(product: CPEProduct(vendor: "wrenfield", product: "wrenfield_admin_console"), title: "Wrenfield Admin Console")
    ]
    static let items: [CVEItem] = [
        CVEItem(id: "CVE-2026-31337", summary: "A path traversal in the static file handler of Wrenfield Server lets a remote attacker read files outside the web root.",
                published: "2026-03-12", severity: "CRITICAL", score: 9.8,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", vector3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exploited: true, ranges: [VersionRange(start: "2.0", startIncluding: true, end: "2.4.1", endIncluding: false)]),
        CVEItem(id: "CVE-2026-28810", summary: "Wrenfield Server does not limit the size of chunked request headers, which lets a remote attacker exhaust its memory.",
                published: "2026-02-03", severity: "HIGH", score: 7.5,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", vector3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                ranges: [VersionRange(start: nil, end: "2.3.9", endIncluding: true)]),
        CVEItem(id: "CVE-2025-40122", summary: "The admin login page of Wrenfield Server reflects the redirect parameter without encoding it (cross-site scripting).",
                published: "2025-11-20", severity: "MEDIUM", score: 6.1,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", vector3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                ranges: [VersionRange(start: "2.2.0", startIncluding: true, end: "2.2.0", endIncluding: true),
                         VersionRange(start: "2.3.0", startIncluding: true, end: "2.3.4", endIncluding: false)])
    ]
}
