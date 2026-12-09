import Foundation

struct HelpEntry: Identifiable {
    let name: String
    let signature: String
    let summary: String
    let example: String
    var id: String { name }
}

enum Help {
    static let entries: [HelpEntry] = [
        HelpEntry(name: "script_id", signature: "script_id(number)",
                  summary: L("L'identifiant unique du plugin. Pour un plugin personnalisé, choisissez un nombre entre 900001 et 999999."),
                  example: "script_id(900001);"),
        HelpEntry(name: "script_name", signature: "script_name(english:string)",
                  summary: L("Le nom du plugin tel qu'il apparaît dans les résultats de scan."),
                  example: "script_name(english:\"Wrenfield Server Default Page\");"),
        HelpEntry(name: "script_category", signature: "script_category(ACT_…)",
                  summary: L("Dit à Nessus à quel moment lancer le plugin et s'il est sans danger. ACT_GATHER_INFO convient à presque tous les tests."),
                  example: "script_category(ACT_GATHER_INFO);"),
        HelpEntry(name: "script_family", signature: "script_family(english:string)",
                  summary: L("La famille dans laquelle le plugin est rangé dans l'interface de Nessus."),
                  example: "script_family(english:\"Misc.\");"),
        HelpEntry(name: "script_set_attribute", signature: "script_set_attribute(attribute:string, value:string)",
                  summary: L("Ajoute une information au plugin : synopsis, description, solution, risk_factor… C'est ce texte que lit la personne qui reçoit le rapport."),
                  example: "script_set_attribute(attribute:\"solution\", value:\"Upgrade to version 2.4.\");"),
        HelpEntry(name: "script_end_attributes", signature: "script_end_attributes()",
                  summary: L("Clôt la liste des attributs. À appeler une fois, après le dernier script_set_attribute."),
                  example: "script_end_attributes();"),
        HelpEntry(name: "script_dependencies", signature: "script_dependencies(file, …)",
                  summary: L("Les plugins qui doivent tourner avant celui-ci, parce qu'il a besoin de ce qu'ils ont découvert."),
                  example: "script_dependencies(\"http_version.nasl\");"),
        HelpEntry(name: "script_require_ports", signature: "script_require_ports(port or KB name, …)",
                  summary: L("Le plugin n'est lancé que si l'un de ces ports est ouvert. Évite de perdre du temps sur les machines non concernées."),
                  example: "script_require_ports(\"Services/www\", 80);"),
        HelpEntry(name: "script_require_keys", signature: "script_require_keys(KB name, …)",
                  summary: L("Le plugin n'est lancé que si ces éléments existent dans la base de connaissances du scan."),
                  example: "script_require_keys(\"Host/local_checks_enabled\");"),
        HelpEntry(name: "script_add_preference", signature: "script_add_preference(name:, type:, value:)",
                  summary: L("Déclare un réglage du plugin, que l'on remplit dans la politique de scan. Le type « password » masque la saisie : c'est là que va un compte propre au plugin, jamais dans le code."),
                  example: "script_add_preference(name:\"Password :\", type:\"password\", value:\"\");"),
        HelpEntry(name: "script_get_preference", signature: "script_get_preference(name)",
                  summary: L("Lit la valeur saisie dans la politique de scan pour un réglage déclaré par script_add_preference."),
                  example: "pass = script_get_preference(\"Password :\");"),
        HelpEntry(name: "include", signature: "include(file)",
                  summary: L("Charge une bibliothèque de fonctions fournie avec Nessus (fichiers .inc)."),
                  example: "include(\"audit.inc\");"),
        HelpEntry(name: "get_kb_item", signature: "get_kb_item(name)",
                  summary: L("Lit une valeur dans la base de connaissances (KB), la mémoire partagée où les plugins rangent ce qu'ils découvrent. Renvoie NULL si elle n'existe pas."),
                  example: "os = get_kb_item(\"Host/OS\");"),
        HelpEntry(name: "get_kb_item_or_exit", signature: "get_kb_item_or_exit(name)",
                  summary: L("Comme get_kb_item, mais arrête proprement le plugin si la valeur n'existe pas."),
                  example: "get_kb_item_or_exit(\"SMB/Registry/Enumerated\");"),
        HelpEntry(name: "set_kb_item", signature: "set_kb_item(name:string, value:any)",
                  summary: L("Range une valeur dans la base de connaissances pour que d'autres plugins puissent la lire."),
                  example: "set_kb_item(name:\"Custom/Wrenfield/Installed\", value:TRUE);"),
        HelpEntry(name: "get_http_port", signature: "get_http_port(default:number)",
                  summary: L("Renvoie le port web détecté sur la cible, ou le port par défaut indiqué. Arrête le plugin s'il n'y a pas de serveur web."),
                  example: "port = get_http_port(default:80);"),
        HelpEntry(name: "http_send_recv3", signature: "http_send_recv3(method:, item:, port:, exit_on_fail:)",
                  summary: L("Envoie une requête HTTP et renvoie la réponse sous forme de tableau : [0] la ligne de statut, [1] les en-têtes, [2] le contenu."),
                  example: "res = http_send_recv3(method:\"GET\", item:\"/\", port:port, exit_on_fail:TRUE);"),
        HelpEntry(name: "get_port_state", signature: "get_port_state(port)",
                  summary: L("Vrai si le port TCP est ouvert d'après le scan de ports."),
                  example: "if (!get_port_state(port)) audit(AUDIT_PORT_CLOSED, port);"),
        HelpEntry(name: "open_sock_tcp", signature: "open_sock_tcp(port)",
                  summary: L("Ouvre une connexion TCP vers la cible. Renvoie 0 en cas d'échec : testez toujours le résultat."),
                  example: "soc = open_sock_tcp(port);"),
        HelpEntry(name: "send", signature: "send(socket:, data:)",
                  summary: L("Envoie des données sur une connexion ouverte."),
                  example: "send(socket:soc, data:'HELP\\r\\n');"),
        HelpEntry(name: "recv_line", signature: "recv_line(socket:, length:)",
                  summary: L("Lit une ligne sur une connexion ouverte, jusqu'à la longueur indiquée."),
                  example: "banner = recv_line(socket:soc, length:1024);"),
        HelpEntry(name: "recv", signature: "recv(socket:, length:)",
                  summary: L("Lit des données sur une connexion ouverte, jusqu'à la longueur indiquée."),
                  example: "data = recv(socket:soc, length:4096);"),
        HelpEntry(name: "close", signature: "close(socket)",
                  summary: L("Ferme une connexion. À faire dès que vous n'en avez plus besoin."),
                  example: "close(soc);"),
        HelpEntry(name: "ssh_cmd", signature: "ssh_cmd(cmd:string)",
                  summary: L("Lance une commande sur la cible par SSH, avec les identifiants du scan, et renvoie sa sortie."),
                  example: "out = ssh_cmd(cmd:\"uname -a\");"),
        HelpEntry(name: "ssh_open_connection", signature: "ssh_open_connection()",
                  summary: L("Ouvre la session SSH avec les identifiants du scan. À faire avant ssh_cmd, et à refermer avec ssh_close_connection()."),
                  example: "sock_g = ssh_open_connection();"),
        HelpEntry(name: "get_registry_value", signature: "get_registry_value(handle:, item:)",
                  summary: L("Lit une valeur du registre Windows. Renvoie NULL si la clé n'existe pas."),
                  example: "value = get_registry_value(handle:hklm, item:key);"),
        HelpEntry(name: "security_report_v4", signature: "security_report_v4(port:, severity:, extra:)",
                  summary: L("Signale le résultat dans le scan. severity vaut SECURITY_NOTE, SECURITY_WARNING ou SECURITY_HOLE ; extra est le texte libre ajouté au rapport."),
                  example: "security_report_v4(port:port, severity:SECURITY_WARNING, extra:report);"),
        HelpEntry(name: "audit", signature: "audit(AUDIT_…, args…)",
                  summary: L("Arrête le plugin avec un message standard expliquant pourquoi la cible n'est pas concernée. Visible dans le journal d'audit du scan."),
                  example: "audit(AUDIT_HOST_NOT, \"affected\");"),
        HelpEntry(name: "exit", signature: "exit(code, message)",
                  summary: L("Arrête le plugin. exit(0) signifie « rien à signaler »."),
                  example: "exit(0, \"The host is not affected.\");"),
        HelpEntry(name: "isnull", signature: "isnull(value)",
                  summary: L("Vrai si la valeur est NULL, c'est-à-dire absente. À utiliser après get_kb_item ou une lecture réseau."),
                  example: "if (isnull(banner)) exit(0);"),
        HelpEntry(name: "display", signature: "display(args…)",
                  summary: L("Écrit dans la console. Pratique pendant la mise au point avec nasl, invisible dans un scan."),
                  example: "display(\"banner = \", banner, \"\\n\");"),
        HelpEntry(name: "pregmatch", signature: "pregmatch(pattern:, string:)",
                  summary: L("Applique une expression régulière et renvoie les groupes capturés, ou NULL si rien ne correspond."),
                  example: "m = pregmatch(pattern:\"Server: Wrenfield/([0-9.]+)\", string:res[1]);"),
        HelpEntry(name: "chomp", signature: "chomp(string)",
                  summary: L("Retire les retours à la ligne en fin de chaîne."),
                  example: "banner = chomp(banner);"),
        HelpEntry(name: "strlen", signature: "strlen(string)",
                  summary: L("La longueur d'une chaîne."),
                  example: "if (!strlen(out)) exit(0);")
    ]

    static let byName: [String: HelpEntry] = Dictionary(uniqueKeysWithValues: entries.map { ($0.name, $0) })

    /// Operators that surprise people coming from other languages.
    static let operators: [(String, String)] = [
        ("a >< b", L("vrai si la chaîne a est contenue dans b")),
        ("a >!< b", L("vrai si la chaîne a n'est pas contenue dans b")),
        ("a =~ \"regex\"", L("vrai si a correspond à l'expression régulière")),
        ("a !~ \"regex\"", L("vrai si a ne correspond pas à l'expression régulière")),
        ("\"abc\\n\"", L("chaîne brute : \\n n'y est pas interprété")),
        ("'abc\\n'", L("chaîne interprétée : \\n devient un retour à la ligne"))
    ]

    static var anatomy: [(String, String)] {
        [
            (L("1. La description"), L("Le bloc « if (description) { … exit(0); } » déclare l'identifiant, le nom, la famille et les textes du rapport. Nessus le lit sans exécuter le test.")),
            (L("2. Les includes"), L("Les lignes include(\"….inc\") chargent les fonctions de Nessus dont le test a besoin.")),
            (L("3. Le test"), L("Le code interroge la cible ou la base de connaissances, puis décide si elle est concernée. Sinon il s'arrête avec audit() ou exit(0).")),
            (L("4. Le rapport"), L("security_report_v4() inscrit le résultat dans le scan, avec le port, la sévérité et un texte libre."))
        ]
    }
}
