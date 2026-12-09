import SwiftUI

struct PluginFile: Identifiable, Hashable {
    let name: String
    var size: Int
    var errors: Int
    var warnings: Int
    var scriptID: Int?
    var title: String?
    /// For an audit file: its platform and number of checks.
    var detail: String?
    var id: String { name }
    var kind: FileKind { FileKind.of(name) }
}

enum RunState { case idle, running, succeeded, failed }
enum InspectorTab: String { case checks, outline, help }
enum SheetKind: String, Identifiable {
    case newPlugin, deploy, newAudit, addCheck, publish, regenerate, edit
    var id: String { rawValue }
}

struct DeployTarget: Identifiable, Hashable {
    /// Nil for the main Nessus of the settings.
    let host: String?
    let name: String
    var id: String { host ?? "" }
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
    /// The checks of the audit file being edited.
    @Published var outline: [AuditEntry] = []
    private var lintTask: Task<Void, Never>?
    @Published var output = ""
    @Published var runState: RunState = .idle
    @Published var runTitle = ""
    @Published var helpWord: String?
    @Published var inspectorTab: InspectorTab = .checks
    @Published var jump: JumpRequest?
    @Published var sheet: SheetKind?
    /// The plugin that the "regenerate" sheet rewrites.
    @Published var regenerating: String?
    /// The plugin that the "edit" sheet reopens.
    @Published var editing: String?
    /// Work that waits for the sheet on screen to be fully closed.
    private var afterSheet: (() -> Void)?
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
    var selectedKind: FileKind { FileKind.of(selection ?? "") }
    var isAudit: Bool { selection != nil && selectedKind == .audit }
    /// Set when the selected plugin reads accounts that only a scan policy provides, so its test results are unreliable.
    var credentialWarning: String? { isAudit || selection == nil ? nil : CredentialNeed.warning(for: text) }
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
                workspace = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Documents/NASLab")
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
            .filter { $0.hasSuffix(".nasl") || $0.lowercased().hasSuffix(".audit") }
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
        var sources: [(String, String)] = []
        for n in names {
            if let s = read(dir.appendingPathComponent(n)) { sources.append((n, s)) }
        }
        return (summarize(sources), sources.first { $0.0 == selected }?.1)
    }

    /// Reads a file as UTF-8, or as Latin-1 for older audit files.
    nonisolated static func read(_ url: URL) -> String? {
        (try? String(contentsOf: url, encoding: .utf8)) ?? (try? String(contentsOf: url, encoding: .isoLatin1))
    }

    nonisolated static func auditDetail(_ parse: AuditParse) -> String {
        let n = parse.entries.count
        return (parse.platform ?? "Audit") + " · " + (n == 1 ? L("1 contrôle") : L("%d contrôles", n))
    }

    nonisolated private static func summarize(_ sources: [(String, String)]) -> [PluginFile] {
        let first = sources.map { ($0.0, $0.1, FileKind.of($0.0) == .audit ? LintResult() : Linter.lint($0.1)) }
        return first.map { name, src, res in
            if FileKind.of(name) == .audit {
                let parse = Audit.parse(src, spans: false)
                return PluginFile(name: name, size: src.utf8.count,
                                  errors: parse.issues.filter { $0.severity == .error }.count,
                                  warnings: parse.issues.filter { $0.severity == .warning }.count,
                                  scriptID: nil, title: nil, detail: auditDetail(parse))
            }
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
        guard let name else { text = ""; issues = []; outline = []; return }
        if inspectorTab == .outline, FileKind.of(name) != .audit { inspectorTab = .checks }
        if Demo.enabled {
            text = demoFiles[name] ?? ""
        } else {
            text = AppState.read(workspace.appendingPathComponent(name)) ?? ""
        }
        lastSaved = text
        relint()
    }

    /// Called by the editor after each change.
    func textChanged() {
        // A large audit file is checked once typing pauses.
        if text.utf16.count > 120_000 {
            lintTask?.cancel()
            lintTask = Task {
                try? await Task.sleep(nanoseconds: 400_000_000)
                if !Task.isCancelled { self.relint() }
            }
        } else {
            relint()
        }
        saveTask?.cancel()
        saveTask = Task {
            try? await Task.sleep(nanoseconds: 600_000_000)
            if !Task.isCancelled { self.flushSave() }
        }
    }

    func relint() {
        if isAudit {
            let parse = Audit.parse(text, spans: false)
            issues = parse.issues
            outline = parse.entries
            if let i = plugins.firstIndex(where: { $0.name == selection }) { plugins[i].detail = AppState.auditDetail(parse) }
        } else {
            issues = Linter.lint(text, otherIDs: otherIDs()).issues
            outline = []
        }
        if let i = plugins.firstIndex(where: { $0.name == selection }) {
            plugins[i].errors = errorCount
            plugins[i].warnings = warningCount
        }
    }

    /// The current text of a file of the working folder.
    func source(of name: String) -> String? {
        if name == selection { return text }
        if Demo.enabled { return demoFiles[name] }
        return AppState.read(workspace.appendingPathComponent(name))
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

    /// Closes the sheet on screen, then runs `action` once it is gone, so that the main window never changes
    /// while a sheet is still attached to it.
    func closeSheet(then action: @escaping () -> Void) {
        guard sheet != nil else { action(); return }
        afterSheet = action
        sheet = nil
    }

    /// Called by the main window when its sheet has closed, however it was closed.
    func sheetDidClose() {
        let action = afterSheet
        afterSheet = nil
        action?()
        // A sheet closed outside a user event can leave no key window, which greys out the menus.
        DispatchQueue.main.async {
            guard NSApp.keyWindow == nil,
                  let window = NSApp.mainWindow ?? NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain })
            else { return }
            window.makeKeyAndOrderFront(nil)
        }
    }

    func createPlugin(_ spec: PluginSpec) {
        // The answers are kept in the file, so that the plugin can be edited later.
        addPlugin(fileName: spec.fileName, source: SavedSettings.source(for: spec))
    }

    /// Adds a plugin written by the AI generator; the file is named after its script_name.
    func createPlugin(aiSource source: String, scriptID: Int) {
        var spec = PluginSpec()
        spec.scriptID = scriptID
        if let r = source.range(of: #"script_name\s*\(\s*(english\s*:\s*)?["']([^"']+)["']"#, options: .regularExpression) {
            let call = String(source[r])
            if let q = call.firstIndex(where: { $0 == "\"" || $0 == "'" }) {
                spec.name = String(call[call.index(after: q)...].dropLast())
            }
        }
        addPlugin(fileName: spec.fileName, source: source)
    }

    /// Opens the AI generator on an existing plugin, prefilled with the request it was first made from.
    func regenerate(_ name: String) {
        guard FileKind.of(name) == .nasl, runState != .running else { return }
        select(name)
        regenerating = name
        sheet = .regenerate
    }

    /// Opens the "New plugin" sheet on an existing plugin, prefilled with the answers it was made from.
    func edit(_ name: String) {
        guard FileKind.of(name) == .nasl, runState != .running else { return }
        select(name)
        editing = name
        sheet = .edit
    }

    /// Replaces a plugin with a newly generated version. The previous version goes to the Trash, so that it can
    /// be put back from the Finder. With `fileName`, the new version takes that name (made unique if needed).
    func replacePlugin(_ name: String, fileName: String? = nil, source: String) {
        if selection == name {
            flushSave()
            selection = nil
        }
        var newName = name
        if let fileName, fileName != name {
            newName = fileName
            var n = 2
            while plugins.contains(where: { $0.name == newName && $0.name != name }) {
                newName = fileName.replacingOccurrences(of: ".nasl", with: "_\(n).nasl")
                n += 1
            }
        }
        if Demo.enabled {
            demoFiles[name] = nil
            demoFiles[newName] = source
            rebuildDemoList()
        } else {
            try? FileManager.default.trashItem(at: workspace.appendingPathComponent(name), resultingItemURL: nil)
            try? source.write(to: workspace.appendingPathComponent(newName), atomically: true, encoding: .utf8)
            rescan()
        }
        select(newName)
        inspectorTab = .checks
    }

    /// Adds a plugin that checks the CVEs found in the NVD for a product.
    func createCVEPlugin(_ spec: CVEPluginSpec) {
        createPlugin(aiSource: SavedSettings.source(for: spec), scriptID: spec.scriptID)
    }

    /// Creates an audit file with a first check.
    func createAudit(_ spec: AuditSpec) {
        let title = spec.title.trimmingCharacters(in: .whitespaces)
        addPlugin(fileName: spec.fileName,
                  source: Audit.newFile(platform: spec.template.platform, title: title, item: spec.template.render(spec)))
    }

    /// Adds a check at the end of the audit file being edited.
    func addCheck(_ spec: AuditSpec) {
        guard isAudit else { return }
        let (new, line) = Audit.insert(spec.template.render(spec), into: text)
        text = new
        textChanged()
        relint()
        jumpTo(line: line)
    }

    /// The platform of the audit file being edited, to offer only the checks that fit.
    var auditPlatform: String? {
        guard isAudit else { return nil }
        return Audit.parse(text, spans: false).platform
    }

    /// Copies audit files or plugins chosen by the user into the working folder.
    func importFiles() {
        guard !Demo.enabled else { return }
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.allowedContentTypes = []
        panel.allowsOtherFileTypes = true
        panel.message = L("Choisissez des fichiers .audit ou .nasl à copier dans le dossier de travail.")
        panel.prompt = L("Importer")
        guard panel.runModal() == .OK else { return }
        var last: String?
        for url in panel.urls where ["audit", "nasl"].contains(url.pathExtension.lowercased()) {
            guard let source = AppState.read(url) else { continue }
            let ext = "." + url.pathExtension.lowercased()
            let base = url.deletingPathExtension().lastPathComponent
            var name = base + ext
            var n = 2
            while FileManager.default.fileExists(atPath: workspace.appendingPathComponent(name).path) {
                name = base + "_\(n)" + ext
                n += 1
            }
            try? source.write(to: workspace.appendingPathComponent(name), atomically: true, encoding: .utf8)
            last = name
        }
        guard let last else { return }
        flushSave()
        let dir = workspace
        plugins = AppState.scan(dir: dir, selected: nil).0
        select(last)
        inspectorTab = FileKind.of(last) == .audit ? .outline : .checks
    }

    private func addPlugin(fileName: String, source: String) {
        var name = fileName
        var n = 2
        let ext = FileKind.of(fileName) == .audit ? ".audit" : ".nasl"
        while plugins.contains(where: { $0.name == name }) {
            name = fileName.replacingOccurrences(of: ext, with: "_\(n)" + ext)
            n += 1
        }
        if Demo.enabled {
            demoFiles[name] = source
            rebuildDemoList()
        } else {
            try? source.write(to: workspace.appendingPathComponent(name), atomically: true, encoding: .utf8)
            plugins = AppState.summarize(plugins.map { p in
                (p.name, AppState.read(workspace.appendingPathComponent(p.name)) ?? "")
            } + [(name, source)]).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        select(name)
        inspectorTab = .checks
    }

    /// Script IDs already used in the folder, for the AI generator's own review.
    var usedIDs: [Int: String] {
        Dictionary(plugins.compactMap { p in p.scriptID.map { ($0, p.name) } }, uniquingKeysWith: { a, _ in a })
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
        outline = []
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
        guard runState != .running, !isAudit, let url = selectedURL else { return }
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
                success: L("Le plugin s'est exécuté jusqu'au bout. S'il n'affiche rien ci-dessus, il a jugé que la cible n'était pas concernée."),
                warning: credentialWarning)
    }

    /// Where a plugin can be deployed: the main Nessus, then each extra scanner.
    func deployTargets() -> [DeployTarget] {
        let s = NessusSettings.load()
        var list: [DeployTarget] = []
        if s.mode == .local {
            list.append(DeployTarget(host: nil, name: L("Ce Mac")))
        } else if !s.sshHost.isEmpty {
            list.append(DeployTarget(host: nil, name: s.sshHost))
        }
        for h in s.scanners where !(s.mode == .ssh && h == s.sshHost) {
            list.append(DeployTarget(host: h, name: h))
        }
        return list
    }

    func deployPlan(for target: DeployTarget) -> [CommandStep] {
        guard let url = selectedURL else { return [] }
        return Plans.deploy(file: url, settings: NessusSettings.load(), host: target.host)
    }

    /// Deploys to each target in turn; one failure does not stop the others.
    func deploy(to targets: [DeployTarget]) {
        guard runState != .running, let url = selectedURL, !targets.isEmpty else { return }
        flushSave()
        runTitle = L("Déploiement")
        if Demo.enabled { DemoData.simulateDeploy(on: self, targets: targets); return }
        let settings = NessusSettings.load()
        output = ""
        runState = .running
        runTask = Task {
            var results: [(DeployTarget, String?)] = []
            for target in targets {
                if Task.isCancelled { break }
                if targets.count > 1 { self.output += "━━ " + target.name + " ━━\n" }
                if target.host == nil, let problem = settings.problem() {
                    self.output += problem + "\n\n"
                    results.append((target, problem))
                    continue
                }
                let start = self.output.count
                var failure: String?
                for step in Plans.deploy(file: url, settings: settings, host: target.host) {
                    self.output += "▸ " + step.title + "\n$ " + step.display + "\n"
                    let code = await runner.run(step) { chunk in
                        Task { @MainActor in AppState.shared.output += chunk }
                    }
                    try? await Task.sleep(nanoseconds: 50_000_000)
                    if code != 0 {
                        let hint = AppState.hint(for: String(self.output.dropFirst(start)),
                                                 host: target.host ?? settings.sshHost)
                        self.output += "\n" + L("Échec (code %d).", Int(code)) + " " + hint + "\n"
                        failure = hint
                        break
                    }
                }
                self.output += "\n"
                results.append((target, failure))
            }
            self.finishDeploy(results, asked: targets.count)
        }
    }

    func finishDeploy(_ results: [(DeployTarget, String?)], asked: Int) {
        let ok = results.filter { $0.1 == nil }.count
        if asked > 1 {
            output += "━━ " + L("Résumé : %d scanner(s) sur %d à jour", ok, asked) + " ━━\n"
            for (target, failure) in results {
                output += (failure == nil ? "✓ " : "✗ ") + target.name + (failure.map { " — " + $0 } ?? "") + "\n"
            }
            if results.count < asked { output += L("Déploiement interrompu avant la fin.") + "\n" }
        } else if ok == 1 {
            output += "✓ " + L("Le plugin est installé. Il apparaîtra dans Nessus sous sa famille dès que le service aura redémarré.") + "\n"
        }
        runState = ok == asked ? .succeeded : .failed
    }

    private func fail(_ message: String) {
        output = message + "\n"
        runState = .failed
    }

    /// `warning`, when set, is shown before the steps and recalled after them.
    private func execute(_ steps: [CommandStep], success: String, warning: String? = nil) {
        output = warning.map { "⚠ " + $0 + "\n\n" } ?? ""
        let reminder = warning == nil ? "" : "⚠ " + L("Ce plugin a tourné sans les identifiants d'un scan : ce résultat n'est pas fiable.") + "\n"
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
                    self.output += reminder
                    self.runState = .failed
                    return
                }
                self.output += "\n"
            }
            self.output += "✓ " + success + "\n"
            self.output += reminder
            self.runState = .succeeded
        }
    }

    /// Turns the most common failures into a sentence that says what to do.
    static func hint(for output: String, host: String? = nil) -> String {
        let o = output.lowercased()
        if o.contains("permission denied (publickey") || o.contains("permission denied, please try again") {
            return L("La connexion SSH a été refusée : NASLab se connecte sans mot de passe, avec une clé SSH. Vérifiez que « ssh %@ » fonctionne dans le Terminal.", host ?? NessusSettings.load().sshHost)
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
