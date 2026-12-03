import SwiftUI

struct PluginFile: Identifiable, Hashable {
    let name: String
    var size: Int
    var errors: Int
    var warnings: Int
    var scriptID: Int?
    var title: String?
    var id: String { name }
}

enum RunState { case idle, running, succeeded, failed }
enum InspectorTab: String { case checks, help }
enum SheetKind: String, Identifiable {
    case newPlugin, deploy
    var id: String { rawValue }
}

struct JumpRequest: Equatable {
    let line: Int
    let token = UUID()
}

@MainActor
final class AppState: ObservableObject {
    static let shared = AppState()

    @Published var workspace: URL
    @Published var plugins: [PluginFile] = []
    @Published var selection: String?
    @Published var text = ""
    @Published var issues: [LintIssue] = []
    @Published var output = ""
    @Published var runState: RunState = .idle
    @Published var runTitle = ""
    @Published var helpWord: String?
    @Published var inspectorTab: InspectorTab = .checks
    @Published var jump: JumpRequest?
    @Published var sheet: SheetKind?
    @Published var target: String = UserDefaults.standard.string(forKey: "target") ?? "" {
        didSet { if !Demo.enabled { UserDefaults.standard.set(target, forKey: "target") } }
    }
    @Published var confirmDelete = false

    private var demoFiles: [String: String] = [:]
    private var lastSaved = ""
    private var saveTask: Task<Void, Never>?
    private var scanTask: Task<Void, Never>?
    private var watcher: DispatchSourceFileSystemObject?
    private let runner = CommandRunner()
    private var runTask: Task<Void, Never>?

    var totalSize: Int { plugins.reduce(0) { $0 + $1.size } }
    var selectedPlugin: PluginFile? { plugins.first { $0.name == selection } }
    var selectedURL: URL? { selection.map { workspace.appendingPathComponent($0) } }
    var errorCount: Int { issues.filter { $0.severity == .error }.count }
    var warningCount: Int { issues.filter { $0.severity == .warning }.count }

    init() {
        let d = UserDefaults.standard
        if Demo.enabled {
            workspace = URL(fileURLWithPath: "/Users/demo/Plugins")
            demoFiles = DemoData.files
            target = DemoData.target
            rebuildDemoList()
            select(d.string(forKey: "sidebarSelection") ?? DemoData.defaultSelection)
            inspectorTab = InspectorTab(rawValue: d.string(forKey: "inspectorTab") ?? "") ?? .checks
            helpWord = d.string(forKey: "demoHelpWord")
            DemoData.applyStage(to: self)
            if let s = d.string(forKey: "demoSheet") { sheet = SheetKind(rawValue: s) }
        } else {
            if let path = d.string(forKey: "workspacePath") {
                workspace = URL(fileURLWithPath: path)
            } else {
                workspace = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Documents/Naslab")
            }
            openWorkspace()
        }
    }

    // MARK: Workspace

    func chooseWorkspace() {
        guard !Demo.enabled else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.directoryURL = workspace
        panel.prompt = L("Choisir")
        if panel.runModal() == .OK, let url = panel.url {
            flushSave()
            workspace = url
            UserDefaults.standard.set(url.path, forKey: "workspacePath")
            selection = nil
            text = ""
            issues = []
            openWorkspace()
        }
    }

    private func openWorkspace() {
        try? FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: true)
        watch()
        rescan()
    }

    /// Follows changes made to the folder by other apps, without polling.
    private func watch() {
        watcher?.cancel()
        let fd = open(workspace.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename, .delete], queue: .main)
        src.setEventHandler { [weak self] in
            Task { @MainActor in self?.rescan() }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        watcher = src
    }

    func rescan() {
        if Demo.enabled { rebuildDemoList(); return }
        scanTask?.cancel()
        let dir = workspace
        let selected = selection
        scanTask = Task {
            try? await Task.sleep(nanoseconds: 150_000_000)
            if Task.isCancelled { return }
            let (list, selectedText) = await Task.detached(priority: .utility) {
                AppState.scan(dir: dir, selected: selected)
            }.value
            if Task.isCancelled { return }
            self.plugins = list
            if let sel = self.selection, !list.contains(where: { $0.name == sel }) {
                self.selection = nil
                self.text = ""
                self.issues = []
            } else if let selectedText, self.text == self.lastSaved, selectedText != self.text {
                // Changed on disk by another app while untouched here.
                self.text = selectedText
                self.lastSaved = selectedText
                self.relint()
            }
            if self.selection == nil, let first = list.first { self.select(first.name) }
        }
    }

    nonisolated private static func scan(dir: URL, selected: String?) -> ([PluginFile], String?) {
        let fm = FileManager.default
        let names = ((try? fm.contentsOfDirectory(atPath: dir.path)) ?? [])
            .filter { $0.hasSuffix(".nasl") }
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
        var sources: [(String, String)] = []
        for n in names {
            if let s = try? String(contentsOf: dir.appendingPathComponent(n), encoding: .utf8) { sources.append((n, s)) }
        }
        return (summarize(sources), sources.first { $0.0 == selected }?.1)
    }

    nonisolated private static func summarize(_ sources: [(String, String)]) -> [PluginFile] {
        let first = sources.map { ($0.0, $0.1, Linter.lint($0.1)) }
        return first.map { name, src, res in
            var others: [Int: String] = [:]
            for (n, _, r) in first where n != name { if let id = r.scriptID { others[id] = n } }
            let final = res.scriptID.flatMap { others[$0] } == nil ? res : Linter.lint(src, otherIDs: others)
            return PluginFile(name: name, size: src.utf8.count, errors: final.errors, warnings: final.warnings,
                              scriptID: res.scriptID, title: res.scriptName)
        }
    }

    private func rebuildDemoList() {
        plugins = AppState.summarize(demoFiles.sorted { $0.key < $1.key }.map { ($0.key, $0.value) })
    }

    private func otherIDs() -> [Int: String] {
        var d: [Int: String] = [:]
        for p in plugins where p.name != selection { if let id = p.scriptID { d[id] = p.name } }
        return d
    }

    var nextFreeID: Int {
        let used = plugins.compactMap(\.scriptID).filter { Linter.customIDRange.contains($0) }
        return min((used.max() ?? 900_000) + 1, 999_999)
    }

    // MARK: Editing

    func select(_ name: String?) {
        guard name != selection else { return }
        flushSave()
        selection = name
        guard let name else { text = ""; issues = []; return }
        if Demo.enabled {
            text = demoFiles[name] ?? ""
        } else {
            text = (try? String(contentsOf: workspace.appendingPathComponent(name), encoding: .utf8)) ?? ""
        }
        lastSaved = text
        relint()
    }

    /// Called by the editor after each change.
    func textChanged() {
        relint()
        saveTask?.cancel()
        saveTask = Task {
            try? await Task.sleep(nanoseconds: 600_000_000)
            if !Task.isCancelled { self.flushSave() }
        }
    }

    func relint() {
        issues = Linter.lint(text, otherIDs: otherIDs()).issues
        if let i = plugins.firstIndex(where: { $0.name == selection }) {
            plugins[i].errors = errorCount
            plugins[i].warnings = warningCount
        }
    }

    func flushSave() {
        saveTask?.cancel()
        guard let name = selection, text != lastSaved else { return }
        if Demo.enabled {
            demoFiles[name] = text
        } else {
            try? text.write(to: workspace.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
        lastSaved = text
    }

    func createPlugin(_ spec: PluginSpec) {
        var name = spec.fileName
        var n = 2
        while plugins.contains(where: { $0.name == name }) {
            name = spec.fileName.replacingOccurrences(of: ".nasl", with: "_\(n).nasl")
            n += 1
        }
        let source = spec.template.render(spec)
        if Demo.enabled {
            demoFiles[name] = source
            rebuildDemoList()
        } else {
            try? source.write(to: workspace.appendingPathComponent(name), atomically: true, encoding: .utf8)
            plugins = AppState.summarize(plugins.map { p in
                (p.name, (try? String(contentsOf: workspace.appendingPathComponent(p.name), encoding: .utf8)) ?? "")
            } + [(name, source)]).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        select(name)
        inspectorTab = .checks
    }

    func trashSelected() {
        guard let name = selection else { return }
        if Demo.enabled {
            demoFiles[name] = nil
            selection = nil
            rebuildDemoList()
        } else {
            lastSaved = text
            try? FileManager.default.trashItem(at: workspace.appendingPathComponent(name), resultingItemURL: nil)
            selection = nil
            rescan()
        }
        text = ""
        issues = []
        if Demo.enabled, let first = plugins.first { select(first.name) }
    }

    func revealSelected() {
        guard !Demo.enabled, let url = selectedURL else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    func jumpTo(line: Int) { jump = JumpRequest(line: line) }

    // MARK: Run and deploy

    func stop() {
        runner.cancel()
        runTask?.cancel()
    }

    func runSelected() {
        guard runState != .running, let url = selectedURL else { return }
        flushSave()
        runTitle = L("Test")
        let t = target.trimmingCharacters(in: .whitespaces)
        guard Plans.isValidTarget(t) else {
            fail(L("Indiquez d'abord la cible du test : une adresse IP ou un nom de machine, dans le champ « Cible » en bas de la fenêtre.\nN'exécutez un plugin que contre une machine que vous êtes autorisé à tester."))
            return
        }
        if Demo.enabled { DemoData.simulateRun(on: self); return }
        let settings = NessusSettings.load()
        if let problem = settings.problem() { fail(problem); return }
        execute(Plans.run(file: url, target: t, settings: settings),
                success: L("Le plugin s'est exécuté jusqu'au bout. S'il n'affiche rien ci-dessus, il a jugé que la cible n'était pas concernée."))
    }

    func deployPlan() -> [CommandStep] {
        guard let url = selectedURL else { return [] }
        return Plans.deploy(file: url, settings: NessusSettings.load())
    }

    func deploySelected() {
        guard runState != .running, selectedURL != nil else { return }
        flushSave()
        runTitle = L("Déploiement")
        if Demo.enabled { DemoData.simulateDeploy(on: self); return }
        let settings = NessusSettings.load()
        if let problem = settings.problem() { fail(problem); return }
        execute(deployPlan(), success: L("Le plugin est installé. Il apparaîtra dans Nessus sous sa famille dès que le service aura redémarré."))
    }

    private func fail(_ message: String) {
        output = message + "\n"
        runState = .failed
    }

    private func execute(_ steps: [CommandStep], success: String) {
        output = ""
        runState = .running
        runTask = Task {
            for step in steps {
                self.output += "▸ " + step.title + "\n$ " + step.display + "\n"
                let code = await runner.run(step) { chunk in
                    Task { @MainActor in AppState.shared.output += chunk }
                }
                // Let the last chunks land before judging.
                try? await Task.sleep(nanoseconds: 50_000_000)
                if code != 0 {
                    self.output += "\n" + L("Échec (code %d).", Int(code)) + " " + AppState.hint(for: self.output) + "\n"
                    self.runState = .failed
                    return
                }
                self.output += "\n"
            }
            self.output += "✓ " + success + "\n"
            self.runState = .succeeded
        }
    }

    /// Turns the most common failures into a sentence that says what to do.
    static func hint(for output: String) -> String {
        let o = output.lowercased()
        if o.contains("permission denied (publickey") || o.contains("permission denied, please try again") {
            return L("La connexion SSH a été refusée : Naslab se connecte sans mot de passe, avec une clé SSH. Vérifiez que « ssh %@ » fonctionne dans le Terminal.", NessusSettings.load().sshHost)
        }
        if o.contains("a password is required") || o.contains("a terminal is required") {
            return L("sudo demande un mot de passe sur la machine distante. Connectez-vous avec un compte qui peut lancer sudo sans mot de passe, ou en root en décochant « Utiliser sudo ».")
        }
        if o.contains("could not resolve hostname") || o.contains("connection timed out") || o.contains("connection refused") {
            return L("La machine est injoignable. Vérifiez le nom d'hôte et le réseau.")
        }
        if o.contains("user canceled") || o.contains("(-128)") {
            return L("Vous avez annulé la demande de mot de passe : rien n'a été installé.")
        }
        if o.contains("syntax error") || o.contains("parse error") {
            return L("nasl signale une erreur de syntaxe : regardez le numéro de ligne indiqué ci-dessus.")
        }
        if o.contains("no such file") {
            return L("Un fichier ou un dossier est introuvable : vérifiez les chemins dans les réglages.")
        }
        return L("Lisez le message ci-dessus : c'est celui de la commande elle-même.")
    }
}
