import Foundation

/// What the assistant collects before generating a plugin.
struct PluginSpec {
    var template: PluginTemplate = .httpCheck
    var name = ""
    var scriptID = 900_001
    var family = "Misc."
    var risk = "Medium"
    var synopsis = ""
    var description = ""
    var solution = ""
    var author = NSUserName()
    /// Answers to the questions of the template, by field key.
    var values: [String: String] = [:]

    var fileName: String {
        let base = name.lowercased().map { $0.isLetter || $0.isNumber ? $0 : "_" }
        var slug = String(base)
        while slug.contains("__") { slug = slug.replacingOccurrences(of: "__", with: "_") }
        slug = slug.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        return (slug.isEmpty ? "plugin_\(scriptID)" : slug) + ".nasl"
    }

    /// The answer to a question, or its default when left empty.
    func value(_ key: String) -> String {
        let v = (values[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !v.isEmpty { return v }
        return template.fields.first { $0.key == key }?.fallback ?? ""
    }
}

/// One question asked by a template.
struct TemplateField: Identifiable {
    let key: String
    let label: String
    var hint: String = ""
    /// Used when the answer is left empty; also shown as the placeholder.
    var fallback: String = ""
    /// When set, the question is a choice between these (value, label) pairs.
    var options: [(String, String)] = []
    var short = false
    var id: String { key }
}

enum TemplateGroup: String, CaseIterable, Identifiable {
    case web, network, unix, windows, knowledge, inventory
    var id: String { rawValue }

    var title: String {
        switch self {
        case .web: return L("Serveurs web")
        case .network: return L("Services réseau")
        case .unix: return L("Linux et Unix (avec identifiants)")
        case .windows: return L("Windows (avec identifiants)")
        case .knowledge: return L("Résultats d'autres plugins")
        case .inventory: return L("Détection de logiciels (pour les CVE)")
        }
    }
}

enum PluginTemplate: String, CaseIterable, Identifiable {
    case httpCheck, httpVersion, httpExposed, httpHeader
    case tcpBanner, tcpPorts
    case sshCommand, sshFile, sshPackage
    case windowsRegistry, windowsSoftware
    case kbReport
    case detectWeb, detectBanner, detectPackage, detectCommand, detectWindows

    var id: String { rawValue }

    var group: TemplateGroup {
        switch self {
        case .httpCheck, .httpVersion, .httpExposed, .httpHeader: return .web
        case .tcpBanner, .tcpPorts: return .network
        case .sshCommand, .sshFile, .sshPackage: return .unix
        case .windowsRegistry, .windowsSoftware: return .windows
        case .kbReport: return .knowledge
        case .detectWeb, .detectBanner, .detectPackage, .detectCommand, .detectWindows: return .inventory
        }
    }

    var title: String {
        switch self {
        case .httpCheck: return L("Texte dans une page web")
        case .httpVersion: return L("Version obsolète d'un logiciel web")
        case .httpExposed: return L("Fichier sensible accessible")
        case .httpHeader: return L("En-tête de sécurité manquant")
        case .tcpBanner: return L("Bannière d'un service TCP")
        case .tcpPorts: return L("Port interdit ouvert")
        case .sshCommand: return L("Résultat d'une commande")
        case .sshFile: return L("Réglage dans un fichier")
        case .sshPackage: return L("Logiciel interdit installé")
        case .windowsRegistry: return L("Valeur du registre")
        case .windowsSoftware: return L("Logiciel interdit installé (Windows)")
        case .kbReport: return L("Élément de la base de connaissances")
        case .detectWeb: return L("Version annoncée par un serveur web")
        case .detectBanner: return L("Version dans la bannière d'un service")
        case .detectPackage: return L("Version d'un paquet Linux")
        case .detectCommand: return L("Version affichée par une commande")
        case .detectWindows: return L("Version d'un programme Windows")
        }
    }

    var summary: String {
        switch self {
        case .httpCheck: return L("Signale la machine si une page contient un texte donné.")
        case .httpVersion: return L("Lit le numéro de version annoncé par le serveur et le compare à la version corrigée.")
        case .httpExposed: return L("Signale les fichiers ou dossiers qui répondent alors qu'ils ne devraient pas être publiés.")
        case .httpHeader: return L("Signale un serveur web qui n'envoie pas un en-tête attendu.")
        case .tcpBanner: return L("Lit ce qu'un service annonce à la connexion et le compare à un motif.")
        case .tcpPorts: return L("Signale chaque port de la liste qui accepte une connexion.")
        case .sshCommand: return L("Lance une commande sur la machine et signale selon ce qu'elle affiche.")
        case .sshFile: return L("Lit un fichier de configuration et y cherche un réglage.")
        case .sshPackage: return L("Signale la machine si un paquet donné est installé.")
        case .windowsRegistry: return L("Lit une valeur du registre et la compare à ce qui est attendu.")
        case .windowsSoftware: return L("Signale la machine si un logiciel donné figure parmi les programmes installés.")
        case .kbReport: return L("Réutilise ce que d'autres plugins ont déjà découvert, sans rien envoyer de plus à la cible.")
        case .detectWeb, .detectBanner, .detectPackage, .detectCommand, .detectWindows:
            return detectionSummary + " " + L("La version trouvée est enregistrée pour les plugins créés avec « Vulnérabilités connues (CVE) ».")
        }
    }

    private var detectionSummary: String {
        switch self {
        case .detectWeb: return L("Lit le numéro de version renvoyé par un serveur web.")
        case .detectBanner: return L("Lit le numéro de version dans ce qu'un service annonce à la connexion.")
        case .detectPackage: return L("Demande la version d'un paquet au gestionnaire de paquets (rpm ou dpkg).")
        case .detectCommand: return L("Lance une commande sur la machine et y lit le numéro de version.")
        case .detectWindows: return L("Cherche un programme parmi ceux installés et lit sa version.")
        default: return ""
        }
    }

    /// True for the templates that record a software version instead of reporting a problem.
    var isDetection: Bool { group == .inventory }

    /// The product recorded by a detection template, from its answers.
    func product(_ s: PluginSpec) -> CPEProduct {
        CPEProduct(s.value("cpe")) ?? CPEProduct(part: "a", vendor: "example", product: "example")
    }

    var symbol: String {
        switch self {
        case .httpCheck: return "globe"
        case .httpVersion: return "clock.arrow.circlepath"
        case .httpExposed: return "doc.badge.ellipsis"
        case .httpHeader: return "list.bullet.indent"
        case .tcpBanner: return "point.3.connected.trianglepath.dotted"
        case .tcpPorts: return "door.left.hand.open"
        case .sshCommand: return "terminal"
        case .sshFile: return "doc.text.magnifyingglass"
        case .sshPackage: return "shippingbox"
        case .windowsRegistry: return "list.bullet.rectangle"
        case .windowsSoftware: return "macwindow.badge.plus"
        case .kbReport: return "tray.full"
        case .detectWeb: return "globe.badge.chevron.backward"
        case .detectBanner: return "text.badge.checkmark"
        case .detectPackage: return "shippingbox.circle"
        case .detectCommand: return "apple.terminal"
        case .detectWindows: return "pc"
        }
    }

    /// The questions that turn the template into a finished plugin.
    var fields: [TemplateField] {
        let found = [("match", L("le motif est trouvé")), ("nomatch", L("le motif est absent"))]
        switch self {
        case .httpCheck:
            return [
                TemplateField(key: "path", label: L("Page à demander"), fallback: "/"),
                TemplateField(key: "text", label: L("Texte à chercher"), hint: L("tel qu'il apparaît dans la page"), fallback: "Example Vulnerable Banner"),
                TemplateField(key: "port", label: L("Port"), fallback: "80", short: true),
                WebAuth.field
            ]
        case .httpVersion:
            return [
                TemplateField(key: "product", label: L("Nom du logiciel"), fallback: "Example Server"),
                TemplateField(key: "path", label: L("Page à demander"), fallback: "/"),
                TemplateField(key: "regex", label: L("Motif qui capture la version"), hint: L("expression régulière, la version entre parenthèses"), fallback: "Server: Example/([0-9.]+)"),
                TemplateField(key: "fix", label: L("Version corrigée"), hint: L("toute version inférieure est signalée"), fallback: "2.0.0", short: true),
                TemplateField(key: "port", label: L("Port"), fallback: "80", short: true),
                WebAuth.field
            ]
        case .httpExposed:
            return [
                TemplateField(key: "paths", label: L("Chemins à tester"), hint: L("séparés par des virgules"), fallback: "/.git/config, /.env, /backup.zip"),
                TemplateField(key: "port", label: L("Port"), fallback: "80", short: true),
                WebAuth.field
            ]
        case .httpHeader:
            return [
                TemplateField(key: "header", label: L("En-tête attendu"), fallback: "Strict-Transport-Security"),
                TemplateField(key: "path", label: L("Page à demander"), fallback: "/"),
                TemplateField(key: "port", label: L("Port"), fallback: "443", short: true),
                WebAuth.field
            ]
        case .tcpBanner:
            return [
                TemplateField(key: "port", label: L("Port"), fallback: "21", short: true),
                TemplateField(key: "regex", label: L("Motif à chercher dans la bannière"), hint: L("expression régulière"), fallback: "ExampleServer/1\\.[0-3]")
            ]
        case .tcpPorts:
            return [
                TemplateField(key: "ports", label: L("Ports interdits"), hint: L("séparés par des virgules"), fallback: "21, 23, 3389")
            ]
        case .sshCommand:
            return [
                TemplateField(key: "command", label: L("Commande à lancer"), fallback: "sysctl net.ipv4.ip_forward"),
                TemplateField(key: "regex", label: L("Motif à chercher dans la sortie"), hint: L("expression régulière"), fallback: "= *1"),
                TemplateField(key: "when", label: L("Signaler quand"), options: found)
            ]
        case .sshFile:
            return [
                TemplateField(key: "file", label: L("Fichier à lire"), fallback: "/etc/ssh/sshd_config"),
                TemplateField(key: "regex", label: L("Réglage à chercher"), hint: L("expression régulière, une ligne du fichier"), fallback: "^ *PermitRootLogin +yes"),
                TemplateField(key: "when", label: L("Signaler quand"), options: found)
            ]
        case .sshPackage:
            return [
                TemplateField(key: "package", label: L("Nom du paquet"), hint: L("nom rpm ou deb"), fallback: "telnet-server")
            ]
        case .windowsRegistry:
            return [
                TemplateField(key: "key", label: L("Valeur à lire sous HKLM"), hint: L("chemin complet, nom de la valeur compris"),
                              fallback: "SOFTWARE\\Example\\Product\\InsecureSetting"),
                TemplateField(key: "when", label: L("Signaler quand la valeur"), options: [
                    ("equals", L("est égale à")), ("differs", L("est différente de")), ("missing", L("n'existe pas"))
                ]),
                TemplateField(key: "value", label: L("Valeur de comparaison"), fallback: "1", short: true)
            ]
        case .windowsSoftware:
            return [
                TemplateField(key: "software", label: L("Nom du logiciel"), hint: L("ou une partie du nom, comme dans « Programmes et fonctionnalités »"), fallback: "Example Remote Tool")
            ]
        case .kbReport:
            return [
                TemplateField(key: "item", label: L("Élément à lire"), fallback: "Host/OS"),
                TemplateField(key: "text", label: L("Texte à y chercher"), hint: L("laisser vide pour signaler dès que l'élément existe"))
            ]
        case .detectWeb:
            return detectionFields("Example Server", "example:example_server") + [
                TemplateField(key: "path", label: L("Page à demander"), fallback: "/"),
                TemplateField(key: "regex", label: L("Motif qui capture la version"), hint: L("expression régulière, la version entre parenthèses"), fallback: "Server: Example/([0-9.]+)"),
                TemplateField(key: "port", label: L("Port"), fallback: "80", short: true),
                WebAuth.field
            ]
        case .detectBanner:
            return detectionFields("Example FTP Server", "example:example_ftp_server") + [
                TemplateField(key: "port", label: L("Port"), fallback: "21", short: true),
                TemplateField(key: "regex", label: L("Motif qui capture la version"), hint: L("expression régulière, la version entre parenthèses"), fallback: "ExampleFTPd ([0-9.]+)")
            ]
        case .detectPackage:
            return detectionFields("OpenSSL", "openssl:openssl") + [
                TemplateField(key: "package", label: L("Nom du paquet"), hint: L("nom rpm ou deb"), fallback: "openssl")
            ]
        case .detectCommand:
            return detectionFields("OpenSSL", "openssl:openssl") + [
                TemplateField(key: "command", label: L("Commande à lancer"), fallback: "openssl version"),
                TemplateField(key: "regex", label: L("Motif qui capture la version"), hint: L("expression régulière, la version entre parenthèses"), fallback: "OpenSSL ([0-9][0-9a-z.]*)")
            ]
        case .detectWindows:
            return detectionFields("7-Zip", "7-zip:7-zip") + [
                TemplateField(key: "software", label: L("Nom du programme"), hint: L("ou une partie du nom, comme dans « Programmes et fonctionnalités »"), fallback: "7-Zip")
            ]
        }
    }

    private func detectionFields(_ product: String, _ cpe: String) -> [TemplateField] {
        [
            TemplateField(key: "product", label: L("Nom du logiciel"), fallback: product),
            TemplateField(key: "cpe", label: L("Identifiant CPE"), hint: L("éditeur:produit, comme dans la NVD"), fallback: cpe)
        ]
    }

    // MARK: Report texts written for the user when left empty

    /// Synopsis, description and solution deduced from the answers.
    func defaultTexts(_ s: PluginSpec) -> (synopsis: String, description: String, solution: String) {
        let v = s.value
        switch self {
        case .httpCheck:
            return ("The remote web server returns a page containing a monitored text.",
                    "The page \(v("path")) of the remote web server contains the text '\(v("text"))'.",
                    "Review the page and remove or protect the content.")
        case .httpVersion:
            return ("The remote web server runs an outdated version of \(v("product")).",
                    "The version of \(v("product")) reported by the remote web server is earlier than \(v("fix")).",
                    "Upgrade \(v("product")) to version \(v("fix")) or later.")
        case .httpExposed:
            return ("The remote web server exposes files that should not be public.",
                    "One or more sensitive files or folders can be downloaded from the remote web server without authentication.",
                    "Remove the files from the web root or restrict access to them.")
        case .httpHeader:
            return ("The remote web server does not send the \(v("header")) header.",
                    "The response of the remote web server lacks the \(v("header")) HTTP header, which weakens the protection of its users.",
                    "Configure the web server to send the \(v("header")) header.")
        case .tcpBanner:
            return ("The remote service announces a monitored banner.",
                    "The banner returned by the service listening on port \(v("port")) matches the monitored pattern.",
                    "Upgrade or reconfigure the service.")
        case .tcpPorts:
            return ("A port forbidden by the local policy is open on the remote host.",
                    "The remote host accepts connections on a port that the local policy forbids (\(v("ports"))).",
                    "Stop the service or filter the port.")
        case .sshCommand:
            return ("The output of a command shows a configuration that needs attention.",
                    "The command '\(v("command"))' was run on the remote host and its output \(v("when") == "nomatch" ? "does not match" : "matches") the monitored pattern.",
                    "Review the configuration of the remote host.")
        case .sshFile:
            return ("The file \(v("file")) holds a configuration that needs attention.",
                    "The file \(v("file")) of the remote host \(v("when") == "nomatch" ? "lacks" : "contains") the monitored setting.",
                    "Edit \(v("file")) and restart the service that reads it.")
        case .sshPackage:
            return ("The package \(v("package")) is installed on the remote host.",
                    "The package \(v("package")), which the local policy forbids, is installed on the remote host.",
                    "Remove the package \(v("package")).")
        case .windowsRegistry:
            return ("A registry value of the remote host does not comply with the local policy.",
                    "The registry value HKLM\\\(v("key")) of the remote host does not have the expected state.",
                    "Set the registry value as required by the local policy.")
        case .windowsSoftware:
            return ("\(v("software")) is installed on the remote host.",
                    "\(v("software")), which the local policy forbids, is listed among the programs installed on the remote host.",
                    "Uninstall \(v("software")).")
        case .kbReport:
            return ("The scan collected an information that needs attention.",
                    "The knowledge base item \(v("item")) collected during the scan matches the monitored condition.",
                    "Review the remote host.")
        case .detectWeb, .detectBanner, .detectPackage, .detectCommand, .detectWindows:
            return ("\(v("product")) is installed on the remote host.",
                    "\(v("product")) was detected on the remote host and its version was recorded, so that the vulnerability checks of this product can compare it with the versions affected by known CVEs.",
                    "n/a")
        }
    }

    // MARK: Code generation

    private func severity(_ risk: String) -> String {
        switch risk {
        case "Critical", "High": return "SECURITY_HOLE"
        case "Medium": return "SECURITY_WARNING"
        default: return "SECURITY_NOTE"
        }
    }

    /// A NASL single-quoted string: backslashes and quotes escaped, so any answer is safe to embed.
    private func nq(_ text: String) -> String {
        let flat = text.replacingOccurrences(of: "\n", with: " ").replacingOccurrences(of: "\r", with: "")
        return "'" + flat.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "'", with: "\\'") + "'"
    }

    private func port(_ text: String, _ fallback: Int) -> Int {
        guard let p = Int(text.trimmingCharacters(in: .whitespaces)), (1...65535).contains(p) else { return fallback }
        return p
    }

    private func list(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == ";" })
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    func render(_ s: PluginSpec) -> String {
        func q(_ text: String, _ fallback: String) -> String {
            let v = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return (v.isEmpty ? fallback : v).replacingOccurrences(of: "\"", with: "'").replacingOccurrences(of: "\n", with: " ")
        }
        let v = s.value
        let auto = defaultTexts(s)
        let name = q(s.name, "My custom check")
        let sev = severity(s.risk)
        let year = Calendar.current.component(.year, from: Date())
        let includes = """
        include("audit.inc");
        include("global_settings.inc");
        include("misc_func.inc");
        """

        var dependencies = ""
        var requirements = ""
        var local = false
        var body = ""
        var attributes = ""
        // Web templates may sign in to the site before asking for the page.
        let auth = fields.contains { $0.key == "auth" } ? (WebAuth(rawValue: v("auth")) ?? .off) : .off

        // Detection templates: what they record and how they report it.
        let product = self.product(s)
        if isDetection {
            attributes = "  script_set_attribute(attribute:\"cpe\", value:\"\(product.uri)\");\n"
        }
        let detectionHead = """
        app = \(nq(v("product")));
        cpe = \(nq(product.uri));
        """
        /// The last step of a detection: the version goes into the knowledge base, then into the report.
        func record(_ step: Int, port: String, extra: String = "") -> String {
            """
            # \(step). Record the version in the knowledge base, where the vulnerability checks
            #    made with NASLab's CVE lookup read it, then report what was found.
            set_kb_item(name:\(nq(product.kbKey)) + '/' + \(port) + '/0', value:version);
            report = '\\n  Product : ' + app +
                     '\\n  Version : ' + version +
                     '\\n  CPE     : ' + cpe + ':' + version + '\\n'\(extra.isEmpty ? "" : " +\n         " + extra);
            security_report_v4(port:\(port), severity:\(sev), extra:report);

            """
        }

        switch self {
        case .httpCheck:
            let p = port(v("port"), 80)
            dependencies = auth.dependencies("http_version.nasl")
            requirements = "  script_require_ports(\"Services/www\", \(p));\n"
            body = """
            \(includes)
            include("http.inc");

            # The web port found by Nessus, or \(p) if none was recorded.
            port = get_http_port(default:\(p));
            \(auth.setup)
            # 1. Ask for the page.
            page = \(nq(v("path")));
            res = http_send_recv3(method:"GET", item:page, port:port\(auth.argument), exit_on_fail:TRUE);

            # 2. Look for the text in the body of the response (res[2]).
            text = \(nq(v("text")));
            if (isnull(res[2]) || text >!< res[2])
              audit(AUDIT_HOST_NOT, "affected");

            # 3. Report the finding.
            report = '\\nThe following URL contains the monitored text :\\n\\n  ' +
                     build_url(port:port, qs:page) + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .httpVersion:
            let p = port(v("port"), 80)
            dependencies = auth.dependencies("http_version.nasl")
            requirements = "  script_require_ports(\"Services/www\", \(p));\n"
            body = """
            \(includes)
            include("http.inc");

            app = \(nq(v("product")));
            port = get_http_port(default:\(p));
            \(auth.setup)
            # 1. Ask for the page.
            page = \(nq(v("path")));
            res = http_send_recv3(method:"GET", item:page, port:port\(auth.argument), exit_on_fail:TRUE);

            # 2. Find the version in the headers (res[1]) or the body (res[2]).
            #    The parentheses of the pattern capture the version number.
            text = res[1] + '\\n' + res[2];
            match = pregmatch(pattern:\(nq(v("regex"))), string:text, icase:TRUE);
            if (isnull(match))
              audit(AUDIT_NOT_DETECT, app, port);
            version = match[1];

            # 3. Compare it with the first version that is not affected.
            fix = \(nq(v("fix")));
            if (ver_compare(ver:version, fix:fix, strict:FALSE) >= 0)
              audit(AUDIT_LISTEN_NOT_VULN, app, port, version);

            # 4. Report the finding.
            report = '\\n  URL               : ' + build_url(port:port, qs:page) +
                     '\\n  Installed version : ' + version +
                     '\\n  Fixed version     : ' + fix + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .httpExposed:
            let p = port(v("port"), 80)
            let paths = list(v("paths")).map { $0.hasPrefix("/") ? $0 : "/" + $0 }
            dependencies = auth.dependencies("http_version.nasl")
            requirements = "  script_require_ports(\"Services/www\", \(p));\n"
            body = """
            \(includes)
            include("http.inc");

            port = get_http_port(default:\(p));
            \(auth.setup)
            # 1. The paths that should not be reachable.
            paths = make_list(\(paths.map(nq).joined(separator: ", ")));

            # 2. Ask for each of them and keep those that answer "200 OK".
            found = '';
            foreach page (paths)
            {
              res = http_send_recv3(method:"GET", item:page, port:port\(auth.argument), exit_on_fail:FALSE);
              if (isnull(res)) continue;
              if (res[0] =~ "^HTTP/[0-9.]+ 200")
                found += '  ' + build_url(port:port, qs:page) + '\\n';
            }

            if (!strlen(found))
              audit(AUDIT_HOST_NOT, "affected");

            # 3. Report the finding.
            report = '\\nThe following URLs are reachable :\\n\\n' + found;
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .httpHeader:
            let p = port(v("port"), 443)
            let header = v("header").filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
            dependencies = auth.dependencies("http_version.nasl")
            requirements = "  script_require_ports(\"Services/www\", \(p));\n"
            body = """
            \(includes)
            include("http.inc");

            port = get_http_port(default:\(p));
            \(auth.setup)
            # 1. Ask for the page.
            page = \(nq(v("path")));
            res = http_send_recv3(method:"GET", item:page, port:port\(auth.argument), exit_on_fail:TRUE);

            # 2. Look for the header among the response headers (res[1]).
            header = \(nq(header));
            if (preg(pattern:'^' + header + ' *:', string:res[1], icase:TRUE, multiline:TRUE))
              audit(AUDIT_HOST_NOT, "affected");

            # 3. Report the finding.
            report = '\\nThe response to the following URL has no ' + header + ' header :\\n\\n  ' +
                     build_url(port:port, qs:page) + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .tcpBanner:
            let p = port(v("port"), 21)
            requirements = "  script_require_ports(\(p));\n"
            body = """
            \(includes)

            port = \(p);

            # 1. Stop early if the port is closed.
            if (!get_port_state(port))
              audit(AUDIT_PORT_CLOSED, port);

            # 2. Connect and read what the service announces.
            soc = open_sock_tcp(port);
            if (!soc)
              audit(AUDIT_SOCK_FAIL, port);

            banner = recv_line(socket:soc, length:1024);
            close(soc);

            if (isnull(banner))
              audit(AUDIT_NO_BANNER, port);

            # 3. Compare the banner with the pattern.
            if (!preg(pattern:\(nq(v("regex"))), string:banner, icase:TRUE))
              audit(AUDIT_LISTEN_NOT_VULN, "service", port);

            # 4. Report the finding.
            report = '\\nThe remote service returned the following banner :\\n\\n  ' + chomp(banner) + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .tcpPorts:
            let ports = list(v("ports")).compactMap { Int($0) }.filter { (1...65535).contains($0) }
            body = """
            \(includes)

            # 1. The ports that the local policy forbids.
            ports = make_list(\((ports.isEmpty ? [23] : ports).map(String.init).joined(separator: ", ")));

            # 2. Try each of them and report those that accept a connection.
            found = FALSE;
            foreach port (ports)
            {
              if (!get_port_state(port)) continue;
              soc = open_sock_tcp(port);
              if (!soc) continue;
              close(soc);

              found = TRUE;
              report = '\\nPort ' + port + ' accepts connections although the local policy forbids it.\\n';
              security_report_v4(port:port, severity:\(sev), extra:report);
            }

            if (!found)
              audit(AUDIT_HOST_NOT, "affected");

            """
        case .sshCommand, .sshFile:
            let command: String
            if self == .sshFile {
                let file = v("file").replacingOccurrences(of: "'", with: "")
                command = "cat '\(file)' 2>/dev/null"
            } else {
                command = v("command")
            }
            let absent = v("when") == "nomatch"
            dependencies = "  script_dependencies(\"ssh_get_info.nasl\");\n"
            requirements = "  script_require_keys(\"Host/local_checks_enabled\");\n"
            local = true
            body = """
            \(includes)
            include("ssh_func.inc");

            # 1. This check needs working credentials on the target.
            if (!get_kb_item("Host/local_checks_enabled"))
              audit(AUDIT_LOCAL_CHECKS_NOT_ENABLED);

            # 2. Open the SSH session with the credentials of the scan.
            sock_g = ssh_open_connection();
            if (!sock_g)
              audit(AUDIT_FN_FAIL, "ssh_open_connection");

            # 3. \(self == .sshFile ? "Read the file." : "Run the command.")
            cmd = \(nq(command));
            out = ssh_cmd(cmd:cmd);
            ssh_close_connection();
            if (isnull(out)) out = '';

            # 4. Report when the pattern is \(absent ? "absent from" : "found in") the output.
            found = preg(pattern:\(nq(v("regex"))), string:out, icase:TRUE, multiline:TRUE);
            if (\(absent ? "found" : "!found"))
              audit(AUDIT_HOST_NOT, "affected");

            # 5. Report the finding. Port 0 means "the host itself".
            report = '\\nThe command "' + cmd + '" returned :\\n\\n' + out + '\\n';
            security_report_v4(port:0, severity:\(sev), extra:report);

            """
        case .sshPackage:
            let pkg = v("package").filter { $0.isLetter || $0.isNumber || "+._-".contains($0) }
            dependencies = "  script_dependencies(\"ssh_get_info.nasl\");\n"
            requirements = "  script_require_keys(\"Host/local_checks_enabled\");\n"
            local = true
            body = """
            \(includes)
            include("ssh_func.inc");

            # 1. This check needs working credentials on the target.
            if (!get_kb_item("Host/local_checks_enabled"))
              audit(AUDIT_LOCAL_CHECKS_NOT_ENABLED);

            pkg = \(nq(pkg));

            # 2. Ask the package manager, rpm first and dpkg otherwise.
            sock_g = ssh_open_connection();
            if (!sock_g)
              audit(AUDIT_FN_FAIL, "ssh_open_connection");

            cmd = 'rpm -q ' + pkg + ' 2>/dev/null || dpkg -s ' + pkg + ' 2>/dev/null';
            out = ssh_cmd(cmd:cmd);
            ssh_close_connection();
            if (isnull(out)) out = '';

            # 3. rpm prints "name-version", dpkg prints "Status: install ok installed".
            installed = FALSE;
            if ("is not installed" >!< out && preg(pattern:'^' + pkg + '-[0-9]', string:out, multiline:TRUE)) installed = TRUE;
            if ("install ok installed" >< out) installed = TRUE;

            if (!installed)
              audit(AUDIT_PACKAGE_NOT_INSTALLED, pkg);

            # 4. Report the finding. Port 0 means "the host itself".
            report = '\\nThe package ' + pkg + ' is installed :\\n\\n' + out + '\\n';
            security_report_v4(port:0, severity:\(sev), extra:report);

            """
        case .windowsRegistry:
            let when = v("when")
            let condition: String
            switch when {
            case "missing": condition = "!isnull(value)"
            case "differs": condition = "!isnull(value) && string(value) == expected"
            default: condition = "isnull(value) || string(value) != expected"
            }
            dependencies = "  script_dependencies(\"smb_hotfixes.nasl\");\n"
            requirements = "  script_require_keys(\"SMB/Registry/Enumerated\");\n  script_require_ports(139, 445);\n"
            local = true
            body = """
            \(includes)
            include("smb_func.inc");
            include("smb_hotfixes.inc");
            include("smb_reg_query.inc");

            # 1. This check needs registry access with the credentials of the scan.
            get_kb_item_or_exit("SMB/Registry/Enumerated");

            # 2. Read the value under HKEY_LOCAL_MACHINE.
            key = \(nq(v("key")));
            expected = \(nq(v("value")));

            registry_init();
            hklm = registry_hive_connect(hive:HKEY_LOCAL_MACHINE, exit_on_fail:TRUE);
            value = get_registry_value(handle:hklm, item:key);
            RegCloseKey(handle:hklm);
            close_registry();

            # 3. Stop here when the value complies.
            if (\(condition))
              audit(AUDIT_HOST_NOT, "affected");

            # 4. Report the finding on the SMB port.
            port = kb_smb_transport();
            if (isnull(value)) shown = 'not set';
            else shown = string(value);
            report = '\\n  Registry value : HKLM\\\\' + key +
                     '\\n  Current state  : ' + shown + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .windowsSoftware:
            dependencies = "  script_dependencies(\"smb_hotfixes.nasl\");\n"
            requirements = "  script_require_keys(\"SMB/Registry/Enumerated\");\n  script_require_ports(139, 445);\n"
            local = true
            body = """
            \(includes)
            include("smb_func.inc");

            # 1. This check needs registry access with the credentials of the scan.
            get_kb_item_or_exit("SMB/Registry/Enumerated");

            software = \(nq(v("software")));

            # 2. Nessus already listed the installed programs in the knowledge base.
            list = get_kb_list("SMB/Registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/*/DisplayName");
            if (isnull(list))
              audit(AUDIT_KB_MISSING, "SMB/Registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall");

            # 3. Keep the programs whose name contains the monitored one.
            found = '';
            foreach item (keys(list))
            {
              if (tolower(software) >< tolower(list[item]))
                found += '  ' + list[item] + '\\n';
            }

            if (!strlen(found))
              audit(AUDIT_NOT_INST, software);

            # 4. Report the finding on the SMB port.
            port = kb_smb_transport();
            report = '\\nThe following programs are installed :\\n\\n' + found;
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .detectWeb:
            let p = port(v("port"), 80)
            dependencies = auth.dependencies("http_version.nasl")
            requirements = "  script_require_ports(\"Services/www\", \(p));\n"
            body = """
            \(includes)
            include("http.inc");

            \(detectionHead)
            port = get_http_port(default:\(p));
            \(auth.setup)
            # 1. Ask for the page.
            page = \(nq(v("path")));
            res = http_send_recv3(method:"GET", item:page, port:port\(auth.argument), exit_on_fail:TRUE);

            # 2. Find the version in the headers (res[1]) or the body (res[2]).
            #    The parentheses of the pattern capture the version number.
            text = res[1] + '\\n' + res[2];
            match = pregmatch(pattern:\(nq(v("regex"))), string:text, icase:TRUE);
            if (isnull(match) || isnull(match[1]))
              audit(AUDIT_NOT_DETECT, app, port);
            version = match[1];

            \(record(3, port: "port", extra: "'  URL     : ' + build_url(port:port, qs:page) + '\\n'"))
            """
        case .detectBanner:
            let p = port(v("port"), 21)
            requirements = "  script_require_ports(\(p));\n"
            body = """
            \(includes)

            \(detectionHead)
            port = \(p);

            # 1. Stop early if the port is closed.
            if (!get_port_state(port))
              audit(AUDIT_PORT_CLOSED, port);

            # 2. Connect and read what the service announces.
            soc = open_sock_tcp(port);
            if (!soc)
              audit(AUDIT_SOCK_FAIL, port);

            banner = recv_line(socket:soc, length:1024);
            close(soc);

            if (isnull(banner))
              audit(AUDIT_NO_BANNER, port);

            # 3. Find the version: the parentheses of the pattern capture it.
            match = pregmatch(pattern:\(nq(v("regex"))), string:banner, icase:TRUE);
            if (isnull(match) || isnull(match[1]))
              audit(AUDIT_NOT_DETECT, app, port);
            version = match[1];

            \(record(4, port: "port", extra: "'  Banner  : ' + chomp(banner) + '\\n'"))
            """
        case .detectPackage:
            let pkg = v("package").filter { $0.isLetter || $0.isNumber || "+._-".contains($0) }
            dependencies = "  script_dependencies(\"ssh_get_info.nasl\");\n"
            requirements = "  script_require_keys(\"Host/local_checks_enabled\");\n"
            local = true
            body = """
            \(includes)
            include("ssh_func.inc");

            \(detectionHead)
            pkg = \(nq(pkg));

            # 1. This check needs working credentials on the target.
            if (!get_kb_item("Host/local_checks_enabled"))
              audit(AUDIT_LOCAL_CHECKS_NOT_ENABLED);

            # 2. Ask the package manager for the version, rpm first and dpkg otherwise.
            #    Double quotes keep the \\n as is: rpm and dpkg-query turn it into a new line.
            sock_g = ssh_open_connection();
            if (!sock_g)
              audit(AUDIT_FN_FAIL, "ssh_open_connection");

            cmd = "if rpm -q " + pkg + " >/dev/null 2>&1; then rpm -q --qf '%{VERSION}-%{RELEASE}\\n' " + pkg +
                  "; else dpkg-query -W -f='${Status}|${Version}\\n' " + pkg + " 2>/dev/null; fi";
            out = ssh_cmd(cmd:cmd);
            ssh_close_connection();
            if (isnull(out)) out = '';

            # 3. rpm prints "version-release", dpkg prints "install ok installed|version".
            installed = NULL;
            foreach line (split(out, keep:FALSE))
            {
              if ("|" >< line)
              {
                if ("install ok installed|" >< line)
                  installed = ereg_replace(pattern:"^.*\\|", replace:"", string:line);
              }
              else if (line =~ "^[0-9]")
                installed = line;
              if (!isnull(installed) && strlen(installed)) break;
            }
            if (isnull(installed) || !strlen(installed))
              audit(AUDIT_PACKAGE_NOT_INSTALLED, pkg);

            # 4. Keep the upstream version, which the CVEs refer to: no epoch ("1:"),
            #    no distribution release ("-1ubuntu2", "-27.el9"), no "+dfsg" suffix.
            #    Distributions often backport fixes without changing it: check the advisories.
            version = ereg_replace(pattern:"^[0-9]+:", replace:"", string:installed);
            version = ereg_replace(pattern:"-[^-]*$", replace:"", string:version);
            version = ereg_replace(pattern:"[+~].*$", replace:"", string:version);

            \(record(5, port: "0", extra: "'  Package : ' + pkg + ' ' + installed + '\\n'"))
            """
        case .detectCommand:
            dependencies = "  script_dependencies(\"ssh_get_info.nasl\");\n"
            requirements = "  script_require_keys(\"Host/local_checks_enabled\");\n"
            local = true
            body = """
            \(includes)
            include("ssh_func.inc");

            \(detectionHead)

            # 1. This check needs working credentials on the target.
            if (!get_kb_item("Host/local_checks_enabled"))
              audit(AUDIT_LOCAL_CHECKS_NOT_ENABLED);

            # 2. Open the SSH session with the credentials of the scan and run the command.
            sock_g = ssh_open_connection();
            if (!sock_g)
              audit(AUDIT_FN_FAIL, "ssh_open_connection");

            cmd = \(nq(v("command")));
            out = ssh_cmd(cmd:cmd);
            ssh_close_connection();
            if (isnull(out)) out = '';

            # 3. Find the version: the parentheses of the pattern capture it.
            match = pregmatch(pattern:\(nq(v("regex"))), string:out, icase:TRUE);
            if (isnull(match) || isnull(match[1]))
              audit(AUDIT_NOT_INST, app);
            version = match[1];

            \(record(4, port: "0", extra: "'  Command : ' + cmd + '\\n'"))
            """
        case .detectWindows:
            dependencies = "  script_dependencies(\"smb_hotfixes.nasl\");\n"
            requirements = "  script_require_keys(\"SMB/Registry/Enumerated\");\n  script_require_ports(139, 445);\n"
            local = true
            body = """
            \(includes)
            include("smb_func.inc");

            \(detectionHead)
            software = \(nq(v("software")));
            kb = \(nq(product.kbKey));

            # 1. This check needs registry access with the credentials of the scan.
            get_kb_item_or_exit("SMB/Registry/Enumerated");

            # 2. Nessus already listed the installed programs in the knowledge base.
            list = get_kb_list("SMB/Registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall/*/DisplayName");
            if (isnull(list))
              audit(AUDIT_KB_MISSING, "SMB/Registry/HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Uninstall");

            # 3. For each program whose name contains the monitored one, read its version
            #    and record it in the knowledge base, where the vulnerability checks made
            #    with NASLab's CVE lookup read it.
            port = kb_smb_transport();
            n = 0;
            report = '';
            foreach item (keys(list))
            {
              if (tolower(software) >!< tolower(list[item])) continue;
              version = get_kb_item(str_replace(string:item, find:"/DisplayName", replace:"/DisplayVersion"));
              if (isnull(version) || !strlen(version)) version = 'unknown';
              else set_kb_item(name:kb + '/' + port + '/' + n, value:version);
              n++;
              report += '\\n  Product : ' + list[item] +
                        '\\n  Version : ' + version +
                        '\\n  CPE     : ' + cpe + ':' + version + '\\n';
            }

            if (!n)
              audit(AUDIT_NOT_INST, software);

            # 4. Report what was found on the SMB port.
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .kbReport:
            let text = (s.values["text"] ?? "").trimmingCharacters(in: .whitespaces)
            let test = text.isEmpty ? "" : """

            # 2. Look for the monitored text.
            if (\(nq(text)) >!< string(value))
              audit(AUDIT_HOST_NOT, "affected");

            """
            body = """
            \(includes)

            # 1. Read what earlier plugins stored in the knowledge base (KB).
            item = \(nq(v("item")));
            value = get_kb_item(item);
            if (isnull(value))
              audit(AUDIT_KB_MISSING, item);
            \(test)
            # \(text.isEmpty ? "2" : "3"). Report the finding. Port 0 means "the host itself".
            report = '\\n  ' + item + ' : ' + value + '\\n';
            security_report_v4(port:0, severity:\(sev), extra:report);

            """
        }

        return """
        #
        # \(name)
        # Custom plugin generated with NASLab (\(rawValue)).
        #

        include("compat.inc");

        if (description)
        {
          script_id(\(s.scriptID));
          script_version("1.0");

          script_name(english:"\(name)");
          script_summary(english:"\(q(s.synopsis, auto.synopsis))");

          script_set_attribute(attribute:"synopsis", value:"\(q(s.synopsis, auto.synopsis))");
          script_set_attribute(attribute:"description", value:"\(q(s.description, auto.description))");
          script_set_attribute(attribute:"solution", value:"\(q(s.solution, auto.solution))");
          script_set_attribute(attribute:"risk_factor", value:"\(s.risk)");
          script_set_attribute(attribute:"plugin_type", value:"\(local ? "local" : "remote")");
        \(attributes)  script_end_attributes();

          script_category(ACT_GATHER_INFO);
          script_family(english:"\(q(s.family, "Misc."))");
          script_copyright(english:"\(year) \(q(s.author, "Custom"))");

        \(dependencies)\(requirements)\(auth.preferences)
          exit(0);
        }

        \(body)
        """
    }
}

/// How a web template signs in to the site before asking for the page.
/// The plugin never holds a password itself: it reads the account from the scan policy.
enum WebAuth: String {
    case off = "none"
    /// HTTP Basic with the HTTP credentials of the scan policy, which logins.nasl stores in the KB.
    case basic
    /// The session cookie that http_login.nasl gets with the login form set in the scan policy.
    case form
    /// A login and password declared by the plugin itself, filled in the plugin's preferences of the scan policy.
    case preference

    static let field = TemplateField(
        key: "auth", label: L("Connexion au site"),
        hint: L("le compte se saisit dans la politique de scan, jamais dans le plugin"),
        options: [
            ("none", L("Aucune")),
            ("basic", L("Identifiants HTTP du scan (Basic)")),
            ("form", L("Session web du scan (formulaire)")),
            ("preference", L("Identifiants propres au plugin"))
        ])

    /// Names of the preferences declared by the plugin for `.preference`.
    static let loginPreference = "Login :"
    static let passwordPreference = "Password :"

    /// The script_dependencies line, with the plugin that does the sign-in.
    func dependencies(_ base: String) -> String {
        var list = [base]
        switch self {
        case .basic: list.append("logins.nasl")
        case .form: list.append("http_login.nasl")
        case .off, .preference: break
        }
        return "  script_dependencies(" + list.map { "\"\($0)\"" }.joined(separator: ", ") + ");\n"
    }

    /// Lines of the description block that declare the plugin's own preferences.
    var preferences: String {
        guard self == .preference else { return "" }
        return """
          script_add_preference(name:"\(Self.loginPreference)", type:"entry", value:"");
          script_add_preference(name:"\(Self.passwordPreference)", type:"password", value:"");

        """
    }

    /// Code run once the port is known; it leaves the headers to send in `auth`.
    var setup: String {
        switch self {
        case .off:
            return ""
        case .basic:
            return """

            # Sign in with the HTTP credentials of the scan policy (Credentials >
            # Plaintext Authentication > HTTP), which logins.nasl stores in the KB.
            user = get_kb_item("http/login");
            pass = get_kb_item("http/password");
            if (isnull(user) || isnull(pass))
              exit(0, "No HTTP credentials are set in the scan policy.");
            auth = make_array("Authorization", "Basic " + base64(str:user + ":" + pass));

            """
        case .form:
            return """

            # Reuse the session that http_login.nasl opened with the login form of the
            # scan policy (Credentials > Plaintext Authentication > HTTP).
            cookie = get_kb_item("/tmp/http/auth/" + port);
            if (isnull(cookie))
              exit(0, "The web login of the scan policy is not set or failed on port " + port + ".");
            cookie = ereg_replace(pattern:"^Cookie: *", replace:"", string:chomp(cookie));
            auth = make_array("Cookie", cookie);

            """
        case .preference:
            return """

            # Sign in with the account typed in the preferences of this plugin, in the
            # scan policy (Plugins tab, or Assessment > preferences of this plugin).
            user = script_get_preference("\(Self.loginPreference)");
            pass = script_get_preference("\(Self.passwordPreference)");
            if (!strlen(user))
              exit(0, "Set the login in the preferences of this plugin in the scan policy.");
            auth = make_array("Authorization", "Basic " + base64(str:user + ":" + pass));

            """
        }
    }

    /// The argument added to http_send_recv3 so that every request carries the sign-in.
    var argument: String { self == .off ? "" : ", add_headers:auth" }
}
