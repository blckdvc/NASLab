import Foundation

/// Where Nessus lives: on this Mac, or on another machine reached over SSH.
struct NessusSettings {
    enum Mode: String { case local, ssh }

    static let defaults: [String: Any] = [
        "runMode": "local",
        "naslPath": "/Library/Nessus/run/bin/nasl",
        "pluginsDir": "/Library/Nessus/run/lib/nessus/plugins",
        "nessusdPath": "/Library/Nessus/run/sbin/nessusd",
        "sshHost": "",
        "remoteNasl": "/opt/nessus/bin/nasl",
        "remotePluginsDir": "/opt/nessus/lib/nessus/plugins",
        "remoteNessusd": "/opt/nessus/sbin/nessusd",
        "useSudo": true,
        "trustedMode": true,
        "rebuildOnDeploy": true,
        "scannerHosts": ""
    ]

    var mode: Mode
    /// Other Nessus scanners, reached over SSH, that receive plugins on deployment.
    var scanners: [String] = []
    var naslPath, pluginsDir, nessusdPath: String
    var sshHost, remoteNasl, remotePluginsDir, remoteNessusd: String
    var useSudo, trustedMode, rebuildOnDeploy: Bool

    /// Demo mode never reads the real settings: it uses an empty store holding only the defaults.
    static let store: UserDefaults = {
        guard Demo.enabled, let d = UserDefaults(suiteName: "naslab.demo") else { return .standard }
        d.removePersistentDomain(forName: "naslab.demo")
        d.register(defaults: defaults)
        d.set(DemoData.scanners.joined(separator: "\n"), forKey: "scannerHosts")
        return d
    }()

    static func load() -> NessusSettings {
        let d = store
        d.register(defaults: defaults)
        func s(_ k: String) -> String { (d.string(forKey: k) ?? "").trimmingCharacters(in: .whitespaces) }
        return NessusSettings(
            mode: Mode(rawValue: s("runMode")) ?? .local, scanners: parseHosts(s("scannerHosts")),
            naslPath: s("naslPath"), pluginsDir: s("pluginsDir"), nessusdPath: s("nessusdPath"),
            sshHost: s("sshHost"), remoteNasl: s("remoteNasl"),
            remotePluginsDir: s("remotePluginsDir"), remoteNessusd: s("remoteNessusd"),
            useSudo: d.bool(forKey: "useSudo"), trustedMode: d.bool(forKey: "trustedMode"),
            rebuildOnDeploy: d.bool(forKey: "rebuildOnDeploy"))
    }

    /// One host per line (or comma-separated); invalid and duplicate entries are dropped.
    static func parseHosts(_ text: String) -> [String] {
        var seen = Set<String>()
        return text.split(whereSeparator: { $0 == "\n" || $0 == "," })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-") && !$0.contains(" ") && seen.insert($0).inserted }
    }

    /// Nil when everything needed is in place, otherwise a sentence explaining what is missing.
    func problem() -> String? {
        switch mode {
        case .local:
            if !FileManager.default.isExecutableFile(atPath: naslPath) {
                return L("Nessus est introuvable sur ce Mac : aucun programme nasl à l'emplacement « %@ ». Installez Nessus, corrigez le chemin dans les réglages, ou choisissez un Nessus distant joignable par SSH.", naslPath)
            }
        case .ssh:
            if sshHost.isEmpty {
                return L("Aucun hôte SSH n'est indiqué. Ouvrez les réglages et saisissez la machine où Nessus est installé, par exemple « admin@scanner.example ».")
            }
            if sshHost.hasPrefix("-") || sshHost.contains(" ") {
                return L("L'hôte SSH « %@ » n'est pas valide.", sshHost)
            }
        }
        return nil
    }
}

struct CommandStep: Identifiable {
    let id = UUID()
    let title: String
    let executable: String
    let arguments: [String]
    /// What is shown to the user before running.
    let display: String
}

enum Plans {
    static func isValidTarget(_ target: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:_")
        return !target.isEmpty && !target.hasPrefix("-") && target.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    private static let sshOptions = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]

    static func run(file: URL, target: String, settings s: NessusSettings) -> [CommandStep] {
        var flags = ["-t", target]
        if s.trustedMode { flags.insert("-X", at: 0) }
        switch s.mode {
        case .local:
            let args = flags + [file.path]
            return [CommandStep(title: L("Exécution du plugin contre %@", target), executable: s.naslPath, arguments: args,
                                display: ([s.naslPath] + args).map(shellQuoteIfNeeded).joined(separator: " "))]
        case .ssh:
            let remote = "/tmp/naslab-" + file.lastPathComponent
            let cmd = ([s.remoteNasl] + flags + [remote]).map(shellQuote).joined(separator: " ")
            let prefix = s.useSudo ? "sudo -n " : ""
            return [
                CommandStep(title: L("Copie du plugin vers %@", s.sshHost), executable: "/usr/bin/scp",
                            arguments: sshOptions + ["--", file.path, s.sshHost + ":" + remote],
                            display: "scp \(shellQuoteIfNeeded(file.path)) \(s.sshHost):\(remote)"),
                CommandStep(title: L("Exécution du plugin contre %@", target), executable: "/usr/bin/ssh",
                            arguments: sshOptions + ["--", s.sshHost, prefix + cmd],
                            display: "ssh \(s.sshHost) \(prefix)\(cmd)")
            ]
        }
    }

    /// With `host`, deploys to that scanner over SSH whatever the main mode is.
    static func deploy(file: URL, settings s: NessusSettings, host: String? = nil) -> [CommandStep] {
        if let host {
            var remote = s
            remote.mode = .ssh
            remote.sshHost = host
            return deploy(file: file, settings: remote)
        }
        let name = file.lastPathComponent
        switch s.mode {
        case .local:
            let dest = (s.pluginsDir as NSString).appendingPathComponent(name)
            var lines = ["/bin/cp \(shellQuote(file.path)) \(shellQuote(dest))"]
            if s.rebuildOnDeploy {
                let plist = "/Library/LaunchDaemons/com.tenablesecurity.nessusd.plist"
                lines.append("/bin/launchctl unload -w \(plist)")
                lines.append("\(shellQuote(s.nessusdPath)) -R")
                lines.append("/bin/launchctl load -w \(plist)")
            }
            lines.append("/bin/ls -l \(shellQuote(dest))")
            let script = lines.joined(separator: " && ")
            let apple = "do shell script \"" + script.replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"") + "\" with administrator privileges"
            return [CommandStep(title: L("Installation dans Nessus (mot de passe administrateur demandé par macOS)"),
                                executable: "/usr/bin/osascript", arguments: ["-e", apple],
                                display: lines.joined(separator: "\n"))]
        case .ssh:
            let remote = "/tmp/naslab-" + name
            let dest = s.remotePluginsDir + "/" + name
            let p = s.useSudo ? "sudo -n " : ""
            var lines = ["\(p)cp \(shellQuote(remote)) \(shellQuote(dest))"]
            if s.rebuildOnDeploy {
                lines.append("\(p)systemctl stop nessusd")
                lines.append("\(p)\(shellQuote(s.remoteNessusd)) -R")
                lines.append("\(p)systemctl start nessusd")
            }
            lines.append("ls -l \(shellQuote(dest))")
            return [
                CommandStep(title: L("Copie du plugin vers %@", s.sshHost), executable: "/usr/bin/scp",
                            arguments: sshOptions + ["--", file.path, s.sshHost + ":" + remote],
                            display: "scp \(shellQuoteIfNeeded(file.path)) \(s.sshHost):\(remote)"),
                CommandStep(title: L("Installation dans Nessus"), executable: "/usr/bin/ssh",
                            arguments: sshOptions + ["--", s.sshHost, lines.joined(separator: " && ")],
                            display: lines.joined(separator: "\n"))
            ]
        }
    }

    static func shellQuoteIfNeeded(_ s: String) -> String {
        s.contains(" ") || s.contains("'") ? shellQuote(s) : s
    }
}

/// Runs one external command and streams its output.
final class CommandRunner: @unchecked Sendable {
    private var process: Process?
    private let lock = NSLock()

    func cancel() {
        lock.lock(); defer { lock.unlock() }
        process?.terminate()
    }

    func run(_ step: CommandStep, onOutput: @escaping @Sendable (String) -> Void) async -> Int32 {
        await withCheckedContinuation { cont in
            let p = Process()
            p.executableURL = URL(fileURLWithPath: step.executable)
            p.arguments = step.arguments
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            p.standardInput = FileHandle.nullDevice
            pipe.fileHandleForReading.readabilityHandler = { h in
                let data = h.availableData
                if !data.isEmpty, let s = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) {
                    onOutput(s)
                }
            }
            p.terminationHandler = { proc in
                pipe.fileHandleForReading.readabilityHandler = nil
                if let rest = try? pipe.fileHandleForReading.readToEnd(), !rest.isEmpty,
                   let s = String(data: rest, encoding: .utf8) {
                    onOutput(s)
                }
                cont.resume(returning: proc.terminationStatus)
            }
            do {
                try p.run()
                lock.lock(); process = p; lock.unlock()
            } catch {
                pipe.fileHandleForReading.readabilityHandler = nil
                onOutput(error.localizedDescription + "\n")
                cont.resume(returning: 127)
            }
        }
    }
}

/// What a plugin needs from a scan policy that `nasl -t` alone cannot give it.
enum CredentialNeed {
    /// The kinds of account the plugin reads, recognised by the plugins and KB items it relies on.
    static func kinds(in source: String) -> [String] {
        let checks: [(String, [String])] = [
            (L("compte SSH"), ["ssh_get_info.nasl", "Host/local_checks_enabled", "ssh_open_connection"]),
            (L("compte Windows"), ["smb_hotfixes.nasl", "smb_login.nasl", "SMB/Registry/Enumerated", "registry_hive_connect"]),
            (L("compte web"), ["logins.nasl", "http_login.nasl", "\"http/login\"", "/tmp/http/auth/"]),
            (L("réglages du plugin"), ["script_get_preference"])
        ]
        return checks.filter { check in check.1.contains { source.contains($0) } }.map { $0.0 }
    }

    /// The warning shown before and after a test, or nil when the plugin needs no account.
    static func warning(for source: String) -> String? {
        let found = kinds(in: source)
        guard !found.isEmpty else { return nil }
        return L("Ce plugin a besoin d'identifiants que seule une politique de scan fournit (%@). Le test lance nasl seul, sans eux : le plugin s'arrêtera probablement à l'étape de connexion, et un résultat vide ne prouve pas que la cible n'est pas concernée. Pour un résultat fiable, lancez-le dans un scan Nessus avec les identifiants renseignés.",
                 found.joined(separator: ", "))
    }
}
