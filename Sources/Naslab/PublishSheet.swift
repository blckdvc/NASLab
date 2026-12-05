import SwiftUI
import AppKit

/// Sends plugins or an audit file to the Tenable console that manages the scanners.
struct PublishSheet: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openSettings) private var openSettings
    @AppStorage("publishConsole", store: NessusSettings.store) private var consoleRaw = ConsoleKind.securityCenter.rawValue
    @State private var chosen: Set<String> = []
    @State private var auditName = ""
    @State private var busy = false
    @State private var result: (ok: Bool, text: String)?
    @State private var snippet: String?
    @State private var didInit = false

    private var console: ConsoleKind { ConsoleKind(rawValue: consoleRaw) ?? .securityCenter }
    private var isAudit: Bool { state.isAudit }
    private var candidates: [PluginFile] { state.plugins.filter { $0.kind == .nasl } }
    private var picked: [PluginFile] { candidates.filter { chosen.contains($0.name) && $0.errors == 0 } }
    private var unsupported: Bool { !isAudit && console == .vulnerabilityManagement }

    var body: some View {
        let z = zoom.factor
        VStack(alignment: .leading, spacing: 12 * z) {
            HStack(spacing: 10 * z) {
                Image(systemName: "icloud.and.arrow.up.fill").font(.system(size: 24 * z)).foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2 * z) {
                    Text(isAudit ? L("Publier « %@ » sur une console", state.selection ?? "") : L("Publier des plugins sur une console"))
                        .zfont(15, weight: .semibold)
                    Text("Pour les scanners gérés par une console Tenable, qui reçoivent leurs plugins d'elle.")
                        .zfont(12).foregroundStyle(.secondary)
                }
            }

            Picker("", selection: $consoleRaw) {
                ForEach(ConsoleKind.allCases) { Text(verbatim: $0.title).tag($0.rawValue) }
            }
            .pickerStyle(.segmented).labelsHidden()
            .disabled(busy)

            if unsupported {
                notice("info.circle.fill", .blue,
                       L("La documentation de Tenable Vulnerability Management ne décrit pas d'import de plugins NASL personnalisés. Pour cette console, NASLab publie les fichiers d'audit ; pour des plugins, utilisez Security Center ou le déploiement direct sur le scanner."))
            } else if isAudit {
                auditBody
            } else {
                pluginsBody
            }

            if !unsupported && !console.isConfigured {
                notice("exclamationmark.triangle.fill", .orange, ConsoleError.notConfigured.errorDescription ?? "")
            }
            if let result {
                notice(result.ok ? "checkmark.circle.fill" : "xmark.circle.fill", result.ok ? .green : .red, result.text)
            }
            if let snippet {
                Text(snippet).font(.system(size: 11 * z, design: .monospaced)).textSelection(.enabled)
                    .padding(8 * z).frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .textBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 6 * z).stroke(Color(nsColor: .separatorColor)))
            }

            HStack {
                Button("Réglages…") { dismiss(); openSettings() }
                if !isAudit && console == .securityCenter {
                    Button("Exporter le paquet…") { export() }
                        .disabled(picked.isEmpty || busy)
                        .help("Enregistre le paquet .tar.gz à importer à la main dans Security Center")
                }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button(result?.ok == true ? L("Fermer") : L("Annuler")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Envoyer") { send() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || unsupported || !console.isConfigured || result?.ok == true
                              || (isAudit ? state.errorCount > 0 : picked.isEmpty))
            }
        }
        .padding(20 * z)
        .frame(width: 600 * z)
        .onAppear {
            guard !didInit else { return }
            didInit = true
            if let s = state.selection, !isAudit, state.errorCount == 0 { chosen = [s] }
            if Demo.enabled && !isAudit { chosen = Set(candidates.filter { $0.errors == 0 }.map(\.name)) }
            auditName = (state.selection ?? "").replacingOccurrences(of: ".audit", with: "").replacingOccurrences(of: "_", with: " ")
        }
    }

    @ViewBuilder private var pluginsBody: some View {
        let z = zoom.factor
        Text("Plugins à mettre dans le paquet").zfont(11.5, weight: .semibold).foregroundStyle(.secondary)
        ScrollView {
            VStack(alignment: .leading, spacing: 5 * z) {
                ForEach(candidates) { p in
                    Toggle(isOn: Binding(
                        get: { chosen.contains(p.name) && p.errors == 0 },
                        set: { on in if on { chosen.insert(p.name) } else { chosen.remove(p.name) } })) {
                        HStack(spacing: 6 * z) {
                            Text(p.title ?? p.name).zfont(12)
                            Text(verbatim: p.scriptID.map { "\($0)" } ?? "").zfont(10.5, design: .monospaced).foregroundStyle(.secondary)
                            if p.errors > 0 {
                                Text(L("%d erreur(s)", p.errors)).zfont(10.5).foregroundStyle(.red)
                            }
                        }
                    }
                    .disabled(p.errors > 0 || busy)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8 * z)
        }
        .frame(height: min(150, CGFloat(max(candidates.count, 2)) * 26) * z)
        .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .textBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 6 * z).stroke(Color(nsColor: .separatorColor)))
        steps([L("NASLab fabrique le paquet attendu par Security Center : custom_feed_info.inc et custom_nasl_archive.tar.gz."),
               L("Le paquet est déposé sur la console, qui l'installe puis le pousse elle-même vers ses scanners Nessus gérés."),
               L("Un plugin déjà présent sous le même nom de fichier est remplacé.")])
        Text("La famille de chaque plugin doit exister dans Security Center, et le compte doit être administrateur ou Security Manager.")
            .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var auditBody: some View {
        let z = zoom.factor
        if state.errorCount > 0 {
            notice("xmark.circle.fill", .red, L("Ce fichier d'audit contient %d erreur(s). Corrigez-les d'abord.", state.errorCount))
        }
        if console == .securityCenter {
            HStack(spacing: 8 * z) {
                Text("Nom dans Security Center").zfont(12)
                TextField("", text: $auditName).textFieldStyle(.roundedBorder).font(.system(size: 12 * z)).disabled(busy)
            }
            steps([L("Le fichier est déposé sur la console, puis ajouté à la liste des fichiers d'audit (Scans › Audit Files)."),
                   L("Il reste à le choisir dans une politique de scan, avec des identifiants pour les machines.")])
        } else {
            steps([L("Le fichier est déposé dans votre espace Tenable Vulnerability Management."),
                   L("NASLab affiche ensuite le nom à indiquer dans la configuration d'un scan : il ne modifie aucun scan existant.")])
        }
    }

    private func steps(_ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 4 * zoom.factor) {
            ForEach(Array(lines.enumerated()), id: \.offset) { i, line in
                HStack(alignment: .top, spacing: 6 * zoom.factor) {
                    Text(verbatim: "\(i + 1).").zfont(12, weight: .semibold).foregroundStyle(.secondary)
                    Text(line).zfont(12).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func notice(_ icon: String, _ color: Color, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 8 * zoom.factor) {
            Image(systemName: icon).foregroundStyle(color).font(.system(size: 13 * zoom.factor))
            Text(text).zfont(12).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
        .padding(9 * zoom.factor)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7 * zoom.factor).fill(color.opacity(0.1)))
    }

    private func sources() -> [(name: String, source: String)] {
        state.flushSave()
        return picked.compactMap { p in state.source(of: p.name).map { (p.name, $0) } }
    }

    private func export() {
        guard !Demo.enabled else {
            result = (true, L("Paquet enregistré : %@", Console.packageName))
            return
        }
        do {
            let data = try Console.pluginPackage(sources())
            let panel = NSSavePanel()
            panel.nameFieldStringValue = Console.packageName
            guard panel.runModal() == .OK, let url = panel.url else { return }
            try data.write(to: url)
            result = (true, L("Paquet enregistré : %@", url.lastPathComponent) + " "
                      + L("Importez-le dans Security Center : nom d'utilisateur › Plugins › Upload Custom Plugins."))
        } catch {
            result = (false, error.localizedDescription)
        }
    }

    private func send() {
        busy = true
        result = nil
        snippet = nil
        let kind = console
        let audit = isAudit
        let name = state.selection ?? ""
        let display = auditName.trimmingCharacters(in: .whitespaces).isEmpty ? name : auditName
        let platform = state.auditPlatform
        let files = audit ? [] : sources()
        let count = files.count
        state.flushSave()
        let source = state.source(of: name) ?? ""
        Task {
            do {
                if Demo.enabled {
                    try await Task.sleep(nanoseconds: 1_200_000_000)
                    if audit && kind == .vulnerabilityManagement { snippet = Console.cloudSnippet(file: name, platform: platform) }
                } else if !audit {
                    try await Console.sendPlugins(try Console.pluginPackage(files))
                } else if kind == .securityCenter {
                    _ = try await Console.sendAuditToSecurityCenter(name: display, fileName: name, source: source)
                } else {
                    let uploaded = try await Console.sendAuditToCloud(fileName: name, source: source)
                    snippet = Console.cloudSnippet(file: uploaded, platform: platform)
                }
                if !audit {
                    result = (true, L("%d plugin(s) envoyé(s). Security Center les installe et les pousse vers ses scanners ; suivez l'opération dans System › System Logs.", count))
                } else if kind == .securityCenter {
                    result = (true, L("Le fichier d'audit « %@ » est ajouté à Security Center. Choisissez-le dans une politique de scan.", display))
                } else {
                    result = (true, L("Le fichier est déposé. Pour l'utiliser, ajoutez ceci à la configuration du scan (API) :"))
                }
            } catch {
                result = (false, error.localizedDescription)
            }
            busy = false
        }
    }
}
