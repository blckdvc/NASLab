import Foundation

/// Invented data shown with the launch argument `-demoData YES`.
/// In this mode nothing real is read, written, executed or deployed.
enum DemoData {
    static let target = "lab-web-01.demo.example"
    static let defaultSelection = "wrenfield_server_default_page.nasl"
    static let scanners = ["admin@scan-north.demo.example", "admin@scan-south.demo.example", "admin@scan-lab.demo.example"]

    static var files: [String: String] {
        func make(_ t: PluginTemplate, _ name: String, _ id: Int, _ risk: String, _ port: Int,
                  _ synopsis: String, _ description: String, _ solution: String) -> (String, String) {
            var s = PluginSpec()
            s.template = t; s.name = name; s.scriptID = id; s.risk = risk; s.values["port"] = String(port)
            s.synopsis = synopsis; s.description = description; s.solution = solution
            s.author = "demo"; s.family = "Misc."
            return (s.fileName, t.render(s))
        }
        var list = [
            make(.httpCheck, "Wrenfield Server Default Page", 900_001, "Medium", 8080,
                 "The remote Wrenfield web server still serves its default page.",
                 "The Wrenfield installation page is reachable and discloses the product version.",
                 "Remove the default page or restrict access to it."),
            make(.tcpBanner, "Larkspur Queue Outdated Banner", 900_002, "High", 6111,
                 "The remote Larkspur Queue service is outdated.",
                 "The banner of the Larkspur Queue service shows a version that is no longer supported.",
                 "Upgrade Larkspur Queue to version 1.4 or later."),
            make(.sshCommand, "Bluefinch Agent Insecure Option", 900_003, "Medium", 0,
                 "The Bluefinch agent is configured with an insecure option.",
                 "The configuration file of the Bluefinch agent enables an option that weakens it.",
                 "Set insecure_option to no and restart the agent."),
            make(.windowsRegistry, "Larkspur Desktop Legacy Setting", 900_004, "Low", 0,
                 "A legacy setting is enabled for Larkspur Desktop.",
                 "The registry of the remote host enables a legacy setting of Larkspur Desktop.",
                 "Set the value to 0.")
        ]
        list.append(("bluefinch_draft.nasl", draft))
        list.append(("larkspur_linux_baseline.audit", audit))
        return Dictionary(uniqueKeysWithValues: list)
    }

    /// An invented compliance baseline, with one mistake for the checks to report.
    static let audit = """
    #
    # Larkspur Linux baseline
    #
    # Custom audit file for the servers that run Larkspur Queue.
    # Use it in a Nessus scan policy: Compliance > upload a custom Unix audit file.
    #

    <check_type:"Unix">

    <custom_item>
      type        : FILE_CONTENT_CHECK
      description : "Ensure SSH root login is disabled"
      info        : "Root logins over SSH hide who did what on the server."
      solution    : "Set PermitRootLogin to no in /etc/ssh/sshd_config and reload sshd."
      reference   : "LARKSPUR|SEC-01"
      file        : "/etc/ssh/sshd_config"
      regex       : "^[\\s]*PermitRootLogin[\\s]"
      expect      : "^[\\s]*PermitRootLogin[\\s]+no[\\s]*$"
    </custom_item>

    <custom_item>
      type        : FILE_CHECK
      description : "Ensure permissions on /etc/larkspur/queue.conf are configured"
      info        : "The file holds the credentials of the queue."
      solution    : "Run chown larkspur:larkspur and chmod 600 on the file."
      file        : "/etc/larkspur/queue.conf"
      owner       : "larkspur"
      group       : "larkspur"
      mode        : "600"
    </custom_item>

    <custom_item>
      type        : PROCESS_CHECK
      description : "Ensure the auditd process is running"
      info        : "auditd records the actions of administrators."
      solution    : "Start auditd and enable it at boot."
      name        : "auditd"
      status      : ON
    </custom_item>

    <if>
      <condition type:"AND">
        <custom_item>
          type        : FILE_CHECK
          description : "Larkspur console is installed"
          file        : "/etc/larkspur/console.conf"
        </custom_item>
      </condition>
      <then>
        <custom_item>
          type        : FILE_CONTENT_CHECK
          description : "Ensure the Larkspur console only listens on the local address"
          info        : "The console gives full control of the queue and must not be reachable from the network."
          solution    : "Set bind_address to 127.0.0.1 in /etc/larkspur/console.conf."
          file        : "/etc/larkspur/console.conf"
          regex       : "^[\\s]*bind_address[\\s]*="
          expect      : "^[\\s]*bind_address[\\s]*=[\\s]*127\\.0\\.0\\.1[\\s]*$"
        </custom_item>
      </then>
      <else>
        <report type:"PASSED">
          description : "Larkspur console is not installed"
        </report>
      </else>
    </if>

    <custom_item>
      type        : CMD_EXEC
      description : "Ensure IP forwarding is disabled"
      info        : "A queue server must not route traffic between networks."
      solution    : "Set net.ipv4.ip_forward to 0 in /etc/sysctl.conf and run sysctl -p."
      expect      : "^net\\.ipv4\\.ip_forward[\\s]*=[\\s]*0[\\s]*$"
    </custom_item>

    </check_type>

    """

    /// A deliberately unfinished plugin, to show what the checks report.
    static let draft = """
    #
    # Bluefinch Console Exposed (draft)
    #

    if (description)
    {
      script_id(90002);
      script_name(english:"Bluefinch Console Exposed");

      script_set_attribute(attribute:"synopsis", value:"The Bluefinch console is exposed.");
      script_set_attribute(attribute:"risk_factor", value:"medium");

      script_category(ACT_GATHER);
      script_family(english:"Misc.");

      exit(0);
    }

    port = 9443;
    soc = open_sock_tcp(port);
    if (soc = 0)
      exit(0);

    banner = recv_line(socket:soc, length:1024);
    display("banner = ", banner, "\\n");
    security_warning(port);

    """

    static let runCommand = "$ /Library/Nessus/run/bin/nasl -X -t lab-web-01.demo.example /Users/demo/Plugins/wrenfield_server_default_page.nasl\n"

    static let runOutput = """

    The following URL contains the monitored text :

      http://lab-web-01.demo.example:8080/


    """

    static let failOutput = """
    wrenfield_server_default_page.nasl(41): syntax error, unexpected '}' near "report"
    Parse error at or near line 41

    """

    static let deployOutput = """
    $ /bin/cp /Users/demo/Plugins/wrenfield_server_default_page.nasl /Library/Nessus/run/lib/nessus/plugins/wrenfield_server_default_page.nasl
    /bin/launchctl unload -w /Library/LaunchDaemons/com.tenablesecurity.nessusd.plist
    /Library/Nessus/run/sbin/nessusd -R
    /bin/launchctl load -w /Library/LaunchDaemons/com.tenablesecurity.nessusd.plist
    Processing the Nessus plugins...
    [##################################################] 100%
    All plugins loaded (1sec)
    -rw-r--r--  1 root  wheel  1611 Mar  3 10:12 /Library/Nessus/run/lib/nessus/plugins/wrenfield_server_default_page.nasl


    """

    @MainActor static func applyStage(to state: AppState) {
        switch Demo.stage {
        case "running":
            state.runTitle = L("Test")
            state.output = "▸ " + L("Exécution du plugin contre %@", target) + "\n" + runCommand
            state.runState = .running
        case "done":
            state.runTitle = L("Test")
            state.output = "▸ " + L("Exécution du plugin contre %@", target) + "\n" + runCommand + runOutput
                + "✓ " + L("Le plugin s'est exécuté jusqu'au bout. S'il n'affiche rien ci-dessus, il a jugé que la cible n'était pas concernée.") + "\n"
            state.runState = .succeeded
        case "failed":
            state.runTitle = L("Test")
            state.output = "▸ " + L("Exécution du plugin contre %@", target) + "\n" + runCommand + failOutput
                + "\n" + L("Échec (code %d).", 1) + " " + L("nasl signale une erreur de syntaxe : regardez le numéro de ligne indiqué ci-dessus.") + "\n"
            state.runState = .failed
        case "deployed":
            state.runTitle = L("Déploiement")
            state.output = "▸ " + L("Installation dans Nessus (mot de passe administrateur demandé par macOS)") + "\n" + deployOutput
                + "✓ " + L("Le plugin est installé. Il apparaîtra dans Nessus sous sa famille dès que le service aura redémarré.") + "\n"
            state.runState = .succeeded
        case "fleet":
            state.runTitle = L("Déploiement")
            let targets = state.deployTargets()
            state.output = fleetOutput(targets)
            state.finishDeploy(demoResults(targets), asked: targets.count)
        default:
            break
        }
    }

    @MainActor static func simulateRun(on state: AppState) {
        state.output = "▸ " + L("Exécution du plugin contre %@", target) + "\n" + runCommand
        state.runState = .running
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_200_000_000)
            state.output += runOutput + "✓ " + L("Le plugin s'est exécuté jusqu'au bout. S'il n'affiche rien ci-dessus, il a jugé que la cible n'était pas concernée.") + "\n"
            state.runState = .succeeded
        }
    }

    /// Invented outcome: every scanner succeeds except the last of a group, shown unreachable.
    @MainActor static func demoResults(_ targets: [DeployTarget]) -> [(DeployTarget, String?)] {
        targets.enumerated().map { i, t in
            (t, targets.count > 1 && i == targets.count - 1 ? L("La machine est injoignable. Vérifiez le nom d'hôte et le réseau.") : nil)
        }
    }

    @MainActor static func fleetOutput(_ targets: [DeployTarget]) -> String {
        var out = ""
        for (t, failure) in demoResults(targets) {
            out += "━━ " + t.name + " ━━\n▸ " + L("Installation dans Nessus") + "\n"
            out += failure == nil
                ? "Processing the Nessus plugins...\nAll plugins loaded (1sec)\n\n"
                : "ssh: connect to host scan-lab.demo.example port 22: Connection timed out\n\n"
        }
        return out
    }

    @MainActor static func simulateDeploy(on state: AppState, targets: [DeployTarget]) {
        state.runState = .running
        if targets.count > 1 {
            state.output = ""
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 1_200_000_000)
                state.output = fleetOutput(targets)
                state.finishDeploy(demoResults(targets), asked: targets.count)
            }
            return
        }
        state.output = "▸ " + L("Installation dans Nessus (mot de passe administrateur demandé par macOS)") + "\n"
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_200_000_000)
            state.output += deployOutput + "✓ " + L("Le plugin est installé. Il apparaîtra dans Nessus sous sa famille dès que le service aura redémarré.") + "\n"
            state.runState = .succeeded
        }
    }

    static let aiDescription = "On Linux servers, check that the Larkspur admin console only listens on the local address: in /etc/larkspur/console.conf, the bind_address line must be 127.0.0.1. Report the server if it has another value or if the line is missing."

    /// What the AI generator would answer, without any network call.
    static func simulateAI(_ request: AIRequest) async throws -> String {
        try await Task.sleep(nanoseconds: 1_400_000_000)
        var spec = PluginSpec()
        spec.template = .sshFile
        spec.name = "Larkspur Console Listening on All Addresses"
        spec.scriptID = request.scriptID
        spec.risk = request.risk
        spec.family = request.family
        spec.author = "demo"
        spec.values = ["file": "/etc/larkspur/console.conf", "regex": "^bind_address\\s*=\\s*127\\.0\\.0\\.1\\s*$", "when": "nomatch"]
        return spec.template.render(spec)
    }
}
