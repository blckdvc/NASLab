import Foundation

struct PluginSpec {
    var template: PluginTemplate = .httpCheck
    var name = ""
    var scriptID = 900_001
    var family = "Misc."
    var risk = "Medium"
    var synopsis = ""
    var description = ""
    var solution = ""
    var port = 80
    var author = NSUserName()

    var fileName: String {
        let base = name.lowercased().map { $0.isLetter || $0.isNumber ? $0 : "_" }
        var slug = String(base)
        while slug.contains("__") { slug = slug.replacingOccurrences(of: "__", with: "_") }
        slug = slug.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        return (slug.isEmpty ? "plugin_\(scriptID)" : slug) + ".nasl"
    }
}

enum PluginTemplate: String, CaseIterable, Identifiable {
    case httpCheck, tcpBanner, sshCommand, windowsRegistry, kbReport

    var id: String { rawValue }

    var title: String {
        switch self {
        case .httpCheck: return L("Vérification web (HTTP)")
        case .tcpBanner: return L("Bannière d'un service TCP")
        case .sshCommand: return L("Commande locale par SSH")
        case .windowsRegistry: return L("Clé de registre Windows")
        case .kbReport: return L("Rapport à partir de la base de connaissances")
        }
    }

    var summary: String {
        switch self {
        case .httpCheck: return L("Demande une page à un serveur web et cherche un texte dans la réponse. Sans identifiants.")
        case .tcpBanner: return L("Se connecte à un port, lit ce que le service annonce et le compare à un motif. Sans identifiants.")
        case .sshCommand: return L("Lance une commande sur une machine Linux ou Unix avec les identifiants du scan et analyse sa sortie.")
        case .windowsRegistry: return L("Lit une valeur du registre d'une machine Windows avec les identifiants du scan.")
        case .kbReport: return L("Réutilise ce que d'autres plugins ont déjà découvert, sans rien envoyer de plus à la cible.")
        }
    }

    var symbol: String {
        switch self {
        case .httpCheck: return "globe"
        case .tcpBanner: return "point.3.connected.trianglepath.dotted"
        case .sshCommand: return "terminal"
        case .windowsRegistry: return "list.bullet.rectangle"
        case .kbReport: return "tray.full"
        }
    }

    var usesPort: Bool { self == .httpCheck || self == .tcpBanner }

    var severityConstant: (String) -> String {
        { risk in
            switch risk {
            case "Critical", "High": return "SECURITY_HOLE"
            case "Medium": return "SECURITY_WARNING"
            default: return "SECURITY_NOTE"
            }
        }
    }

    func render(_ s: PluginSpec) -> String {
        func q(_ text: String, _ fallback: String) -> String {
            let v = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return (v.isEmpty ? fallback : v).replacingOccurrences(of: "\"", with: "'")
        }
        let name = q(s.name, "My custom check")
        let sev = severityConstant(s.risk)
        let year = Calendar.current.component(.year, from: Date())

        var dependencies = ""
        var requirements = ""
        var body = ""

        switch self {
        case .httpCheck:
            dependencies = "  script_dependencies(\"http_version.nasl\");\n"
            requirements = "  script_require_ports(\"Services/www\", \(s.port));\n"
            body = """
            include("audit.inc");
            include("global_settings.inc");
            include("misc_func.inc");
            include("http.inc");

            # The web port found by Nessus, or \(s.port) if none was recorded.
            port = get_http_port(default:\(s.port));

            # 1. Ask for the page to inspect.
            page = "/";
            res = http_send_recv3(method:"GET", item:page, port:port, exit_on_fail:TRUE);

            # res[0] = status line, res[1] = headers, res[2] = body
            body = res[2];

            # 2. Decide whether the target is affected. Replace this pattern with yours.
            pattern = "Example Vulnerable Banner";
            if (pattern >!< body)
              audit(AUDIT_HOST_NOT, "affected");

            # 3. Report the finding.
            report = '\\nThe following URL returned the expected pattern :\\n\\n  ' +
                     build_url(port:port, qs:page) + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .tcpBanner:
            requirements = "  script_require_ports(\(s.port));\n"
            body = """
            include("audit.inc");
            include("global_settings.inc");
            include("misc_func.inc");

            port = \(s.port);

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

            # 3. Compare the banner with a pattern. Replace it with yours.
            if (banner !~ "ExampleServer/1\\.[0-3]")
              audit(AUDIT_LISTEN_NOT_VULN, "The service", port);

            # 4. Report the finding.
            report = '\\nThe remote service returned the following banner :\\n\\n  ' + chomp(banner) + '\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .sshCommand:
            dependencies = "  script_dependencies(\"ssh_get_info.nasl\");\n"
            requirements = "  script_require_keys(\"Host/local_checks_enabled\");\n"
            body = """
            include("audit.inc");
            include("global_settings.inc");
            include("misc_func.inc");
            include("ssh_func.inc");

            # 1. This check needs working credentials on the target.
            if (!get_kb_item("Host/local_checks_enabled"))
              audit(AUDIT_LOCAL_CHECKS_NOT_ENABLED);

            # 2. Open the SSH session with the credentials of the scan.
            sock_g = ssh_open_connection();
            if (!sock_g)
              audit(AUDIT_FN_FAIL, "ssh_open_connection");

            # 3. Run the command. Replace it with yours.
            cmd = "cat /etc/example.conf";
            out = ssh_cmd(cmd:cmd);
            ssh_close_connection();

            if (isnull(out) || !strlen(out))
              audit(AUDIT_HOST_NOT, "affected");

            # 4. Decide whether the output shows a problem. Replace this pattern with yours.
            if (out !~ "insecure_option\\s*=\\s*yes")
              audit(AUDIT_HOST_NOT, "affected");

            # 5. Report the finding. Port 0 means "the host itself".
            report = '\\nThe command "' + cmd + '" returned :\\n\\n' + out + '\\n';
            security_report_v4(port:0, severity:\(sev), extra:report);

            """
        case .windowsRegistry:
            dependencies = "  script_dependencies(\"smb_hotfixes.nasl\");\n"
            requirements = "  script_require_keys(\"SMB/Registry/Enumerated\");\n  script_require_ports(139, 445);\n"
            body = """
            include("audit.inc");
            include("global_settings.inc");
            include("misc_func.inc");
            include("smb_func.inc");
            include("smb_hotfixes.inc");
            include("smb_reg_query.inc");

            # 1. This check needs registry access with the credentials of the scan.
            get_kb_item_or_exit("SMB/Registry/Enumerated");

            # 2. Read the value. Replace the key with yours.
            key = "SOFTWARE\\Example\\Product\\InsecureSetting";

            registry_init();
            hklm = registry_hive_connect(hive:HKEY_LOCAL_MACHINE, exit_on_fail:TRUE);
            value = get_registry_value(handle:hklm, item:key);
            RegCloseKey(handle:hklm);
            close_registry();

            # 3. Decide whether the value shows a problem.
            if (isnull(value))
              audit(AUDIT_HOST_NOT, "affected");

            if (value != 1)
              audit(AUDIT_HOST_NOT, "affected");

            # 4. Report the finding on the SMB port.
            port = kb_smb_transport();
            report = '\\nThe registry value HKLM\\\\' + key + ' is set to ' + value + '.\\n';
            security_report_v4(port:port, severity:\(sev), extra:report);

            """
        case .kbReport:
            dependencies = "  script_dependencies(\"os_fingerprint.nasl\");\n"
            body = """
            include("audit.inc");
            include("global_settings.inc");
            include("misc_func.inc");

            # 1. Read what earlier plugins stored in the knowledge base (KB).
            #    Replace "Host/OS" with the KB item you need.
            os = get_kb_item("Host/OS");
            if (isnull(os))
              audit(AUDIT_KB_MISSING, "Host/OS");

            # 2. Decide whether it matters. Replace this pattern with yours.
            if ("Example OS" >!< os)
              audit(AUDIT_HOST_NOT, "affected");

            # 3. Report the finding. Port 0 means "the host itself".
            report = '\\nThe remote operating system is :\\n\\n  ' + os + '\\n';
            security_report_v4(port:0, severity:\(sev), extra:report);

            """
        }

        return """
        #
        # \(name)
        # Custom plugin created with Naslab.
        #

        include("compat.inc");

        if (description)
        {
          script_id(\(s.scriptID));
          script_version("1.0");

          script_name(english:"\(name)");
          script_summary(english:"\(q(s.synopsis, "Checks for a custom condition."))");

          script_set_attribute(attribute:"synopsis", value:"\(q(s.synopsis, "The remote host matches a custom condition."))");
          script_set_attribute(attribute:"description", value:"\(q(s.description, "Describe here what the plugin found and why it matters."))");
          script_set_attribute(attribute:"solution", value:"\(q(s.solution, "Describe here how to fix the problem."))");
          script_set_attribute(attribute:"risk_factor", value:"\(s.risk)");
          script_set_attribute(attribute:"plugin_type", value:"\(self == .sshCommand || self == .windowsRegistry ? "local" : "remote")");
          script_end_attributes();

          script_category(ACT_GATHER_INFO);
          script_family(english:"\(q(s.family, "Misc."))");
          script_copyright(english:"\(year) \(q(s.author, "Custom"))");

        \(dependencies)\(requirements)
          exit(0);
        }

        \(body)
        """
    }
}
