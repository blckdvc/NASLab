import SwiftUI
import Sparkle

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// macOS reopens the windows left open at the last quit: the About window should not be one of them.
    func applicationDidFinishLaunching(_ notification: Notification) {
        guard UserDefaults.standard.string(forKey: "demoSheet") != "about" else { return }
        DispatchQueue.main.async {
            for w in NSApp.windows where w.identifier?.rawValue.contains("about") == true { w.close() }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { AppState.shared.flushSave() }
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        MainActor.assumeIsolated { AppState.shared.rescan() }
    }
}

/// Sparkle, started only for a real bundle outside demo mode.
final class Updater {
    static let shared = Updater()
    private let controller: SPUStandardUpdaterController?

    init() {
        let inBundle = Bundle.main.bundleURL.pathExtension == "app"
            && Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil
        controller = inBundle && !Demo.enabled
            ? SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
            : nil
    }

    var available: Bool { controller != nil }
    func check() { controller?.checkForUpdates(nil) }
}

@main
struct NaslabApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var state = AppState.shared
    @StateObject private var zoom = Zoom.shared

    /// `NASLab --check-templates [folder]` generates every template (with default and with hostile answers),
    /// runs the checks on the result and exits: 0 when all are clean. With a folder, the plugins are written there.
    init() {
        let args = CommandLine.arguments
        // `NASLab --console-selftest https://localhost:8443` exercises the console client against a local test server,
        // with dummy keys and without touching the settings or the keychain.
        if let i = args.firstIndex(of: "--console-selftest"), i + 1 < args.count, let url = URL(string: args[i + 1]), let host = url.host {
            Console.testTarget = (url, "test-access", "test-secret")
            var spec = PluginSpec()
            spec.name = "Self test"
            let plugins = [(name: "self_test.nasl", source: spec.template.render(spec))]
            let done = DispatchSemaphore(value: 0)
            Task.detached {
                func run(_ label: String, _ work: () async throws -> String) async {
                    do { print("ok   \(label): \(try await work())") } catch { print("FAIL \(label): \(error.localizedDescription)") }
                }
                SelfSignedTrust.test = (host, false, nil)
                await run("strict, plugins") { try await Console.sendPlugins(try Console.pluginPackage(plugins)); return "sent" }
                SelfSignedTrust.test = (host, true, nil)
                await run("self-signed accepted, plugins") { try await Console.sendPlugins(try Console.pluginPackage(plugins)); return "sent" }
                await run("self-signed accepted, audit") {
                    try await Console.sendAuditToSecurityCenter(name: "Self test", fileName: "self_test.audit", source: DemoData.audit)
                }
                await run("cloud audit") { try await Console.sendAuditToCloud(fileName: "self_test.audit", source: DemoData.audit) }
                SelfSignedTrust.test = (host, true, "00:11")
                await run("other certificate remembered") { try await Console.sendPlugins(try Console.pluginPackage(plugins)); return "sent" }
                done.signal()
            }
            done.wait()
            exit(0)
        }
        // `NASLab --make-package out.tar.gz a.nasl b.nasl` builds the Security Center custom plugin package.
        if let i = args.firstIndex(of: "--make-package"), i + 2 < args.count {
            let files = args[(i + 2)...].compactMap { path -> (name: String, source: String)? in
                let url = URL(fileURLWithPath: path)
                return AppState.read(url).map { (url.lastPathComponent, $0) }
            }
            do {
                try Console.pluginPackage(files).write(to: URL(fileURLWithPath: args[i + 1]))
                print("\(files.count) plugins")
                exit(0)
            } catch {
                print(error.localizedDescription)
                exit(1)
            }
        }
        // `NASLab --check-audit file.audit` runs the checks on an audit file and prints what they find.
        if let i = args.firstIndex(of: "--check-audit"), i + 1 < args.count {
            guard let source = AppState.read(URL(fileURLWithPath: args[i + 1])) else { print("Cannot read the file."); exit(2) }
            let start = Date()
            let parse = Audit.parse(source, spans: true)
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            for issue in parse.issues where issue.severity != .info { print("line \(issue.line): \(issue.title)") }
            let errors = parse.issues.filter { $0.severity == .error }.count
            print("\(parse.platform ?? "?") · \(parse.entries.count) checks · \(errors) errors · \(ms) ms")
            exit(errors == 0 ? 0 : 1)
        }
        guard let i = args.firstIndex(of: "--check-templates") else { return }
        let out = i + 1 < args.count ? URL(fileURLWithPath: args[i + 1]) : nil
        var failures = 0
        for t in PluginTemplate.allCases {
            for hostile in [false, true] {
                var spec = PluginSpec()
                spec.template = t
                spec.name = hostile ? "It's a \"test\" \\ name" : t.rawValue
                spec.author = "check"
                if hostile {
                    for f in t.fields where f.options.isEmpty { spec.values[f.key] = "a'b\"c\\d (e) $x; `id`" }
                    for f in t.fields where !f.options.isEmpty { spec.values[f.key] = f.options.last!.0 }
                }
                if hostile { spec.synopsis = "line one\nline two \u{2028} \"q\" # = {}" }
                // As written by the app: with the settings kept at the top, so that the plugin can be edited.
                let source = SavedSettings.source(for: spec)
                let issues = Linter.lint(source).issues.filter { $0.severity != .info }
                print("\(issues.isEmpty ? "ok  " : "FAIL") \(t.rawValue)\(hostile ? " (hostile answers)" : "")")
                for issue in issues { print("     line \(issue.line): \(issue.title)"); failures += 1 }
                // Edit: the settings read back from the file must give the same plugin.
                let back = SavedSettings.extract(from: source)?.pluginSpec(scriptID: spec.scriptID)
                if back.map(SavedSettings.source(for:)) != source {
                    print("     FAIL the settings kept in the file do not give the same plugin back"); failures += 1
                }
                // Plugins made before the settings were kept: the template is guessed from the code.
                let guess = SavedSettings.guessTemplate(of: t.render(spec))
                if guess != t { print("     note: template guessed as \(guess?.rawValue ?? "none")") }
                if let out, !hostile {
                    try? source.write(to: out.appendingPathComponent(t.rawValue + ".nasl"), atomically: true, encoding: .utf8)
                }
            }
        }
        for t in AuditTemplate.allCases {
            for hostile in [false, true] {
                var spec = AuditSpec()
                spec.template = t
                spec.title = hostile ? "It's a \"test\" \\ name" : t.rawValue
                if hostile {
                    spec.description = "a'b\"c\\d\nsecond line"
                    for f in t.fields where f.options.isEmpty { spec.values[f.key] = "a'b\"c\\d (e) $x; `id`" }
                    for f in t.fields where !f.options.isEmpty { spec.values[f.key] = f.options.last!.0 }
                }
                var source = Audit.newFile(platform: t.platform, title: spec.title, item: t.render(spec))
                source = Audit.insert(t.render(AuditSpec(template: t, description: "Second check")), into: source).0
                let parse = Audit.parse(source, spans: false)
                let issues = parse.issues.filter { $0.severity != .info }
                let ok = issues.isEmpty && parse.entries.count == 2
                print("\(ok ? "ok  " : "FAIL") audit \(t.rawValue)\(hostile ? " (hostile answers)" : "")")
                for issue in issues { print("     line \(issue.line): \(issue.title)") }
                if !ok { failures += 1 }
                if let out, !hostile {
                    try? source.write(to: out.appendingPathComponent(t.rawValue + ".audit"), atomically: true, encoding: .utf8)
                }
            }
        }
        exit(failures == 0 ? 0 : 1)
    }

    var body: some Scene {
        Window("NASLab", id: "main") {
            ContentView()
                .environmentObject(state)
                .environmentObject(zoom)
        }
        .commands { AppCommands(state: state, zoom: zoom) }

        Window(L("À propos de NASLab"), id: "about") {
            AboutView().environmentObject(zoom)
        }
        .windowResizability(.contentSize)
        .windowStyle(.hiddenTitleBar)

        Settings {
            SettingsView()
                .environmentObject(zoom)
                .environmentObject(state)
        }

        MenuBarExtra {
            MenuBarMenu(state: state)
        } label: {
            Image(nsImage: menuBarIcon())
        }
    }
}

struct MenuBarMenu: View {
    @ObservedObject var state: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Ouvrir NASLab") { show() }
        Button("Nouveau plugin…") { show(); state.sheet = .newPlugin }
        Divider()
        Button("À propos de NASLab") { openWindow(id: "about"); NSApp.activate(ignoringOtherApps: true) }
        Button("Rechercher les mises à jour…") { Updater.shared.check() }
            .disabled(!Updater.shared.available)
        Divider()
        Button("Quitter NASLab") { NSApp.terminate(nil) }
    }

    private func show() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct AppCommands: Commands {
    @ObservedObject var state: AppState
    @ObservedObject var zoom: Zoom
    @Environment(\.openWindow) private var openWindow
    @AppStorage("toolbarLabels") private var toolbarLabels = false

    var body: some Commands {
        CommandGroup(replacing: .appInfo) {
            Button("À propos de NASLab") { openWindow(id: "about") }
            Button("Rechercher les mises à jour…") { Updater.shared.check() }
                .disabled(!Updater.shared.available)
        }
        CommandGroup(replacing: .newItem) {
            Button("Nouveau plugin…") { openWindow(id: "main"); state.sheet = .newPlugin }
                .keyboardShortcut("n")
            Button("Nouveau fichier d'audit…") { openWindow(id: "main"); state.sheet = .newAudit }
                .keyboardShortcut("n", modifiers: [.command, .shift])
            Button("Ajouter un contrôle…") { state.sheet = .addCheck }
                .keyboardShortcut("k")
                .disabled(!state.isAudit)
            Button("Importer un fichier…") { openWindow(id: "main"); state.importFiles() }
                .keyboardShortcut("o")
            Button("Parcourir les audits de Tenable…") {
                if let url = URL(string: "https://www.tenable.com/audits") { NSWorkspace.shared.open(url) }
            }
            Divider()
            Button("Ouvrir la fenêtre principale") { openWindow(id: "main") }
                .keyboardShortcut("0", modifiers: [.command, .shift])
        }
        CommandGroup(before: .toolbar) {
            Button("Agrandir") { zoom.zoomIn() }.keyboardShortcut("+")
            Button("Réduire") { zoom.zoomOut() }.keyboardShortcut("-")
            Button("Taille réelle") { zoom.reset() }.keyboardShortcut("0")
            Divider()
            Button("Afficher les vérifications") { state.inspectorTab = .checks }.keyboardShortcut("1")
            Button("Afficher l'aide") { state.inspectorTab = .help }.keyboardShortcut("2")
            Button("Afficher le sommaire") { state.inspectorTab = .outline }.keyboardShortcut("3")
                .disabled(!state.isAudit)
            Divider()
            Toggle("Afficher les libellés de la barre d'outils", isOn: $toolbarLabels)
                .keyboardShortcut("l", modifiers: [.command, .option])
            Divider()
        }
        CommandMenu("Plugin") {
            Button("Tester") { state.runSelected() }
                .keyboardShortcut("r")
                .disabled(state.selection == nil || state.runState == .running || state.isAudit)
            Button("Arrêter") { state.stop() }
                .keyboardShortcut(".")
                .disabled(state.runState != .running)
            Button("Déployer dans Nessus…") { state.sheet = .deploy }
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(state.selection == nil || state.runState == .running || state.isAudit)
            Button("Publier sur une console…") { state.sheet = .publish }
                .keyboardShortcut("p", modifiers: [.command, .shift])
                .disabled(state.selection == nil || state.runState == .running)
            Button("Modifier…") { if let name = state.selection { state.edit(name) } }
                .keyboardShortcut("e", modifiers: [.command, .shift])
                .disabled(state.selection == nil || state.runState == .running || state.isAudit)
            Button("Régénérer avec l'IA…") { if let name = state.selection { state.regenerate(name) } }
                .disabled(state.selection == nil || state.runState == .running || state.isAudit)
            Divider()
            Button("Afficher dans le Finder") { state.revealSelected() }
                .disabled(state.selection == nil)
            Button("Placer dans la corbeille…") { state.confirmDelete = true }
                .keyboardShortcut(.delete)
                .disabled(state.selection == nil)
        }
    }
}
