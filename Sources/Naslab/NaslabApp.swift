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

    /// `Naslab --check-templates [folder]` generates every template (with default and with hostile answers),
    /// runs the checks on the result and exits: 0 when all are clean. With a folder, the plugins are written there.
    init() {
        let args = CommandLine.arguments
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
                let source = t.render(spec)
                let issues = Linter.lint(source).issues.filter { $0.severity != .info }
                print("\(issues.isEmpty ? "ok  " : "FAIL") \(t.rawValue)\(hostile ? " (hostile answers)" : "")")
                for issue in issues { print("     line \(issue.line): \(issue.title)"); failures += 1 }
                if let out, !hostile {
                    try? source.write(to: out.appendingPathComponent(t.rawValue + ".nasl"), atomically: true, encoding: .utf8)
                }
            }
        }
        exit(failures == 0 ? 0 : 1)
    }

    var body: some Scene {
        Window("Naslab", id: "main") {
            ContentView()
                .environmentObject(state)
                .environmentObject(zoom)
        }
        .commands { AppCommands(state: state, zoom: zoom) }

        Window(L("À propos de Naslab"), id: "about") {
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
        Button("Ouvrir Naslab") { show() }
        Button("Nouveau plugin…") { show(); state.sheet = .newPlugin }
        Divider()
        Button("À propos de Naslab") { openWindow(id: "about"); NSApp.activate(ignoringOtherApps: true) }
        Button("Rechercher les mises à jour…") { Updater.shared.check() }
            .disabled(!Updater.shared.available)
        Divider()
        Button("Quitter Naslab") { NSApp.terminate(nil) }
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

    var body: some Commands {
        CommandGroup(replacing: .appInfo) {
            Button("À propos de Naslab") { openWindow(id: "about") }
            Button("Rechercher les mises à jour…") { Updater.shared.check() }
                .disabled(!Updater.shared.available)
        }
        CommandGroup(replacing: .newItem) {
            Button("Nouveau plugin…") { openWindow(id: "main"); state.sheet = .newPlugin }
                .keyboardShortcut("n")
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
            Divider()
        }
        CommandMenu("Plugin") {
            Button("Tester") { state.runSelected() }
                .keyboardShortcut("r")
                .disabled(state.selection == nil || state.runState == .running)
            Button("Arrêter") { state.stop() }
                .keyboardShortcut(".")
                .disabled(state.runState != .running)
            Button("Déployer dans Nessus…") { state.sheet = .deploy }
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(state.selection == nil || state.runState == .running)
            Divider()
            Button("Afficher dans le Finder") { state.revealSelected() }
                .disabled(state.selection == nil)
            Button("Placer dans la corbeille…") { state.confirmDelete = true }
                .keyboardShortcut(.delete)
                .disabled(state.selection == nil)
        }
    }
}
