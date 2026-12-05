import SwiftUI

struct ContentView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        let z = zoom.factor
        HStack(spacing: 0) {
            Sidebar()
                .frame(width: 240 * z)
            Divider()
            VStack(spacing: 0) {
                if state.selection == nil {
                    EmptyState()
                } else {
                    GuideStrip()
                    Divider()
                    CodeEditor(text: $state.text, fontSize: 12.5 * z, issues: state.issues, jump: state.jump,
                               onChange: { state.textChanged() },
                               onWord: { word in
                                   // A demo launch that pins a help entry keeps it on screen.
                                   if Demo.enabled, UserDefaults.standard.string(forKey: "demoHelpWord") != nil { return }
                                   state.helpWord = word
                               })
                    Divider()
                    OutputPanel()
                        .frame(height: 190 * z)
                }
            }
            .frame(minWidth: 380 * z, maxWidth: .infinity)
            if state.selection != nil {
                Divider()
                Inspector()
                    .frame(width: 310 * z)
            }
        }
        .frame(minWidth: 1000 * z, minHeight: 600 * z)
        .background(WindowConfigurator())
        .toolbar {
            ToolbarItem(placement: .principal) { Spacer() }
            ToolbarItemGroup(placement: .primaryAction) {
                Button { state.sheet = .newPlugin } label: {
                    Label("Nouveau plugin", systemImage: "plus")
                }
                .help("Créer un plugin à partir d'un modèle")
                Button { state.revealSelected() } label: {
                    Label("Afficher dans le Finder", systemImage: "folder")
                }
                .disabled(state.selection == nil)
                .help("Afficher le fichier dans le Finder")
                Button { state.confirmDelete = true } label: {
                    Label("Corbeille", systemImage: "trash")
                }
                .disabled(state.selection == nil)
                .help("Placer le plugin dans la corbeille")

                if state.runState == .running {
                    Button { state.stop() } label: { Label("Arrêter", systemImage: "stop.fill") }
                        .help("Arrêter la commande en cours")
                } else {
                    Button { state.runSelected() } label: { Label("Tester", systemImage: "play.fill") }
                        .disabled(state.selection == nil)
                        .help("Exécuter le plugin contre la cible avec nasl")
                }
                Button { state.sheet = .deploy } label: {
                    Label("Déployer", systemImage: "shippingbox")
                }
                .disabled(state.selection == nil || state.runState == .running)
                .help("Installer le plugin dans Nessus")
            }
        }
        .sheet(item: $state.sheet) { kind in
            Group {
                switch kind {
                case .newPlugin: NewPluginSheet()
                case .deploy: DeploySheet()
                }
            }
            .environmentObject(state)
            .environmentObject(zoom)
        }
        .confirmationDialog(L("Placer « %@ » dans la corbeille ?", state.selection ?? ""),
                            isPresented: $state.confirmDelete) {
            Button("Placer dans la corbeille", role: .destructive) { state.trashSelected() }
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("Vous pourrez le récupérer depuis la corbeille du Finder.")
        }
        .onAppear {
            guard Demo.enabled else { return }
            switch UserDefaults.standard.string(forKey: "demoSheet") {
            case "about": openWindow(id: "about")
            case "settings": openSettings()
            default: break
            }
        }
    }
}

// MARK: Sidebar

struct Sidebar: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let z = zoom.factor
        VStack(spacing: 0) {
            Button { openWindow(id: "about") } label: {
                HStack(spacing: 8 * z) {
                    Image(nsImage: appIconImage())
                        .resizable()
                        .frame(width: 26 * z, height: 26 * z)
                    Text("NASLab").zfont(15, weight: .semibold)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("À propos de NASLab")
            .padding(.horizontal, 12 * z)
            .padding(.vertical, 10 * z)

            Divider()

            List(selection: Binding(get: { state.selection }, set: { state.select($0) })) {
                ForEach(state.plugins) { p in
                    HStack(spacing: 8 * z) {
                        StatusDot(errors: p.errors, warnings: p.warnings)
                        VStack(alignment: .leading, spacing: 2 * z) {
                            Text(p.title ?? p.name).zfont(12.5).lineLimit(1)
                            Text(p.scriptID.map { "\($0) · \(p.name)" } ?? p.name)
                                .zfont(10.5).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                    }
                    .padding(.vertical, 2 * z)
                    .tag(p.name)
                }
            }
            .listStyle(.sidebar)

            Divider()
            HStack(spacing: 6 * z) {
                Text(state.plugins.count == 1
                     ? L("1 plugin · %@", formatBytes(state.totalSize))
                     : L("%d plugins · %@", state.plugins.count, formatBytes(state.totalSize)))
                    .zfont(11).foregroundStyle(.secondary)
                Spacer()
                Button { state.chooseWorkspace() } label: {
                    Image(systemName: "folder.badge.gearshape").font(.system(size: 12 * z))
                }
                .buttonStyle(.borderless)
                .help(L("Dossier des plugins : %@", state.workspace.path))
            }
            .padding(.horizontal, 12 * z)
            .padding(.vertical, 7 * z)
        }
        .background(.regularMaterial)
    }
}

struct StatusDot: View {
    @EnvironmentObject var zoom: Zoom
    let errors: Int
    let warnings: Int

    var body: some View {
        Image(systemName: errors > 0 ? "xmark.circle.fill" : (warnings > 0 ? "exclamationmark.triangle.fill" : "checkmark.circle.fill"))
            .font(.system(size: 12 * zoom.factor))
            .foregroundStyle(errors > 0 ? .red : (warnings > 0 ? .orange : .green))
            .help(errors > 0 ? L("%d erreur(s)", errors) : (warnings > 0 ? L("%d avertissement(s)", warnings) : L("Aucun problème")))
    }
}

struct EmptyState: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom

    var body: some View {
        let z = zoom.factor
        VStack(spacing: 14 * z) {
            Image(systemName: "doc.badge.plus").font(.system(size: 44 * z)).foregroundStyle(.secondary)
            Text("Aucun plugin pour l'instant").zfont(18, weight: .semibold)
            Text("Créez votre premier plugin à partir d'un modèle : NASLab remplit la description, choisit un identifiant libre et vous laisse le test à adapter.")
                .zfont(13).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 420 * z)
            Button { state.sheet = .newPlugin } label: {
                Text("Nouveau plugin…").zfont(13)
            }
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            Text(L("Dossier des plugins : %@", state.workspace.path))
                .zfont(11).foregroundStyle(.tertiary).textSelection(.enabled)
        }
        .padding(40 * z)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: Guide strip

/// One sentence that says where the plugin stands and what to do next.
struct GuideStrip: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom

    private var message: (String, String, Color) {
        if state.errorCount > 0 {
            return ("xmark.circle.fill",
                    state.errorCount == 1 ? L("1 erreur à corriger avant de tester le plugin.")
                                          : L("%d erreurs à corriger avant de tester le plugin.", state.errorCount), .red)
        }
        switch state.runState {
        case .running: return ("hourglass", L("%@ en cours…", state.runTitle), .blue)
        case .failed: return ("exclamationmark.octagon.fill", L("La dernière commande a échoué : le détail est dans le panneau du bas."), .red)
        case .succeeded: return ("checkmark.seal.fill", L("%@ terminé. Étape suivante : déployer le plugin dans Nessus.", state.runTitle), .green)
        case .idle:
            if state.warningCount > 0 {
                return ("exclamationmark.triangle.fill",
                        L("Le plugin est valide, avec %d point(s) à améliorer. Vous pouvez le tester.", state.warningCount), .orange)
            }
            return ("checkmark.circle.fill", L("Aucun problème détecté. Étape suivante : tester le plugin contre une cible."), .green)
        }
    }

    var body: some View {
        let z = zoom.factor
        let (icon, text, color) = message
        HStack(spacing: 8 * z) {
            Image(systemName: icon).foregroundStyle(color).font(.system(size: 13 * z))
            Text(text).zfont(12).layoutPriority(1)
            Spacer()
            Text(state.selection ?? "").zfont(11, design: .monospaced).foregroundStyle(.secondary)
                .lineLimit(1).truncationMode(.middle)
        }
        .padding(.horizontal, 12 * z)
        .padding(.vertical, 7 * z)
        .background(color.opacity(0.08))
        .contentShape(Rectangle())
        .onTapGesture { if state.errorCount > 0 { state.inspectorTab = .checks } }
    }
}

// MARK: Output

struct OutputPanel: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        let z = zoom.factor
        VStack(spacing: 0) {
            HStack(spacing: 8 * z) {
                Text("Résultat").zfont(12, weight: .semibold)
                switch state.runState {
                case .running: ProgressView().controlSize(.small).scaleEffect(0.7 * z)
                case .succeeded: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).font(.system(size: 12 * z))
                case .failed: Image(systemName: "xmark.circle.fill").foregroundStyle(.red).font(.system(size: 12 * z))
                case .idle: EmptyView()
                }
                Spacer()
                Text("Cible").zfont(12).foregroundStyle(.secondary)
                TextField(L("adresse IP ou nom de machine"), text: $state.target)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12 * z, design: .monospaced))
                    .frame(width: 220 * z)
                    .onSubmit { state.runSelected() }
                    .help("La machine contre laquelle le plugin est testé. N'utilisez qu'une machine que vous êtes autorisé à tester.")
                Button { openSettings() } label: {
                    Image(systemName: "gearshape").font(.system(size: 12 * z))
                }
                .buttonStyle(.borderless)
                .help("Réglages de Nessus")
            }
            .padding(.horizontal, 12 * z)
            .padding(.vertical, 6 * z)
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    Text(state.output.isEmpty
                         ? L("Le résultat du test apparaîtra ici. Saisissez une cible puis cliquez sur Tester (⌘R).")
                         : state.output)
                        .font(.system(size: 11.5 * z, design: .monospaced))
                        .foregroundStyle(state.output.isEmpty ? .secondary : .primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10 * z)
                        .id("end")
                }
                .onChange(of: state.output) { proxy.scrollTo("end", anchor: .bottom) }
                .onAppear { proxy.scrollTo("end", anchor: .bottom) }
            }
            .background(Color(nsColor: .textBackgroundColor))
        }
    }
}

// MARK: Inspector

struct Inspector: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom

    var body: some View {
        let z = zoom.factor
        VStack(spacing: 0) {
            Picker("", selection: $state.inspectorTab) {
                Text(state.issues.isEmpty ? L("Vérifications") : L("Vérifications (%d)", state.issues.count)).tag(InspectorTab.checks)
                Text("Aide").tag(InspectorTab.help)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(10 * z)
            Divider()
            ScrollView {
                Group {
                    if state.inspectorTab == .checks { ChecksList() } else { HelpPane() }
                }
                .padding(12 * z)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

struct ChecksList: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom

    var body: some View {
        let z = zoom.factor
        if state.issues.isEmpty {
            VStack(spacing: 10 * z) {
                Image(systemName: "checkmark.circle.fill").font(.system(size: 34 * z)).foregroundStyle(.green)
                Text("Aucun problème").zfont(14, weight: .semibold)
                Text("La description est complète et la structure du plugin est correcte. Ces vérifications ne remplacent pas un test réel contre une cible.")
                    .zfont(12).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.top, 30 * z)
        } else {
            VStack(alignment: .leading, spacing: 10 * z) {
                ForEach(state.issues) { issue in
                    Button { state.jumpTo(line: issue.line) } label: {
                        HStack(alignment: .top, spacing: 8 * z) {
                            Image(systemName: issue.severity == .error ? "xmark.circle.fill"
                                  : (issue.severity == .warning ? "exclamationmark.triangle.fill" : "info.circle.fill"))
                                .foregroundStyle(issue.severity == .error ? .red : (issue.severity == .warning ? .orange : .blue))
                                .font(.system(size: 13 * z))
                            VStack(alignment: .leading, spacing: 3 * z) {
                                Text(issue.title).zfont(12.5, weight: .semibold).multilineTextAlignment(.leading)
                                Text(issue.detail).zfont(11.5).foregroundStyle(.secondary).multilineTextAlignment(.leading)
                                    .fixedSize(horizontal: false, vertical: true)
                                Text(L("Ligne %d", issue.line)).zfont(10.5).foregroundStyle(.tertiary)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(9 * z)
                        .background(RoundedRectangle(cornerRadius: 7 * z).fill(Color(nsColor: .controlBackgroundColor)))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Aller à la ligne")
                }
            }
        }
    }
}

struct HelpPane: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom

    var body: some View {
        let z = zoom.factor
        VStack(alignment: .leading, spacing: 14 * z) {
            if let word = state.helpWord, let e = Help.byName[word] {
                VStack(alignment: .leading, spacing: 6 * z) {
                    Text(e.name).zfont(15, weight: .bold, design: .monospaced)
                    Text(e.signature).zfont(11.5, design: .monospaced).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(e.summary).zfont(12.5).fixedSize(horizontal: false, vertical: true)
                    Text("Exemple").zfont(11, weight: .semibold).foregroundStyle(.secondary).padding(.top, 4 * z)
                    Text(e.example).zfont(11.5, design: .monospaced).textSelection(.enabled)
                        .padding(8 * z)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .controlBackgroundColor)))
                }
            } else {
                Label {
                    Text("Placez le curseur sur une fonction du code pour lire ce qu'elle fait.").zfont(12)
                } icon: {
                    Image(systemName: "cursorarrow.rays").font(.system(size: 13 * z))
                }
                .foregroundStyle(.secondary)
            }

            Divider()
            Text("Anatomie d'un plugin").zfont(13, weight: .semibold)
            ForEach(Help.anatomy, id: \.0) { title, text in
                VStack(alignment: .leading, spacing: 2 * z) {
                    Text(title).zfont(12, weight: .semibold)
                    Text(text).zfont(11.5).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()
            Text("Les opérateurs qui surprennent").zfont(13, weight: .semibold)
            ForEach(Help.operators, id: \.0) { op, text in
                VStack(alignment: .leading, spacing: 1 * z) {
                    Text(op).zfont(11.5, design: .monospaced)
                    Text(text).zfont(11.5).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

// MARK: Window

/// Hides the title (the name is already in the sidebar) and remembers the window frame.
struct WindowConfigurator: NSViewRepresentable {
    final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let window else { return }
            window.titleVisibility = .hidden
            if Demo.enabled {
                let w = UserDefaults.standard.double(forKey: "demoWidth")
                let h = UserDefaults.standard.double(forKey: "demoHeight")
                DispatchQueue.main.async {
                    window.setContentSize(NSSize(width: w > 0 ? w : 1280, height: h > 0 ? h : 800))
                    window.center()
                }
            } else {
                window.setFrameAutosaveName("NaslabMainWindow")
            }
        }
    }
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ nsView: NSView, context: Context) {}
}
