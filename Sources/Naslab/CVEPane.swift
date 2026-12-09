import SwiftUI

/// The state of the CVE lookup in the "New plugin" sheet.
@MainActor
final class CVELookupModel: ObservableObject {
    @Published var productText = ""
    @Published var appName = ""
    @Published var version = ""
    @Published var name = ""
    @Published var detection: String?
    @Published var busy = false
    @Published var error: String?
    @Published var results: [CVEItem] = []
    @Published var truncated = false
    @Published var searched = false
    @Published var selected: Set<String> = []
    @Published var suggestions: [CPESuggestion] = []
    @Published var suggesting = false
    /// The product and version of the last search, which the plugin is made for.
    @Published var searchedProduct: CPEProduct?
    @Published var searchedVersion: String?
    /// When a CVE plugin is edited: the CVEs it checked, the only ones kept after the next search.
    var keep: Set<String>?
    private var task: Task<Void, Never>?

    var product: CPEProduct? { CPEProduct(productText) }
    var chosen: [CVEItem] { results.filter { selected.contains($0.id) } }

    func search() {
        guard let product else { error = NVDError.badProduct.localizedDescription; return }
        let v = version.trimmingCharacters(in: .whitespaces)
        task?.cancel()
        busy = true
        error = nil
        task = Task {
            do {
                let (items, truncated) = try await NVD.cves(for: product, version: v.isEmpty ? nil : v)
                guard !Task.isCancelled else { return }
                results = items
                self.truncated = truncated
                selected = Set(items.map(\.id))
                if let keep = self.keep {
                    let kept = selected.intersection(keep)
                    if !kept.isEmpty { selected = kept }
                    self.keep = nil
                }
                searchedProduct = product
                searchedVersion = v.isEmpty ? nil : v
                searched = true
            } catch {
                guard !Task.isCancelled else { return }
                self.error = error.localizedDescription
            }
            busy = false
        }
    }

    func suggest() {
        let words = productText.replacingOccurrences(of: ":", with: " ").replacingOccurrences(of: "_", with: " ")
            .trimmingCharacters(in: .whitespaces)
        guard words.count >= 2 else { return }
        suggesting = true
        error = nil
        Task {
            do {
                suggestions = try await NVD.suggest(words)
                if suggestions.isEmpty { error = L("Aucun produit de la NVD ne correspond à « %@ ».", words) }
            } catch {
                self.error = error.localizedDescription
            }
            suggesting = false
        }
    }

    func cancel() { task?.cancel() }

    /// Fills the product from a detection plugin of the folder, and looks up its CVEs at once.
    func use(_ d: SoftwareDetection) {
        productText = "\(d.product.vendor):\(d.product.product)"
        appName = d.app
        detection = d.file
        search()
    }
}

struct CVEPane: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @ObservedObject var model: CVELookupModel
    @Binding var spec: PluginSpec
    let idProblem: String?
    @State private var hasKey = NVDKeyStore.hasKey

    private var detections: [SoftwareDetection] {
        CVEPlugin.detections(in: state.plugins.map { p -> (name: String, source: String) in
            (name: p.name, source: state.source(of: p.name) ?? "")
        })
    }

    var body: some View {
        let z = zoom.factor
        ScrollView {
            VStack(alignment: .leading, spacing: 9 * z) {
                Text("Recherche dans la base de vulnérabilités de la NVD les CVE qui touchent un logiciel, puis écrit un plugin qui compare la version trouvée sur chaque machine aux versions affectées.")
                    .zfont(12).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                Text("2. Le logiciel").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 4 * z)
                let found = detections
                if !found.isEmpty {
                    field(L("Détecté par un plugin de ce dossier"), nil) {
                        Menu(model.detection ?? L("Choisir…")) {
                            ForEach(found) { d in
                                Button { model.use(d) } label: { Text(verbatim: "\(d.app) (\(d.file))") }
                            }
                        }
                        .frame(maxWidth: 300 * z, alignment: .leading)
                    }
                } else {
                    Text("Aucun plugin de détection dans ce dossier : créez-en d'abord un avec un modèle « Détection de logiciels », sinon le plugin de vulnérabilité n'aura aucune version à comparer.")
                        .zfont(11).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                field(L("Identifiant CPE"), L("éditeur:produit, comme dans la NVD")) {
                    HStack {
                        TextField("", text: $model.productText, prompt: Text(verbatim: "apache:http_server"))
                            .font(.system(size: 12 * z, design: .monospaced))
                            .onSubmit { model.search() }
                        Button("Suggestions") { model.suggest() }
                            .disabled(model.suggesting || model.productText.trimmingCharacters(in: .whitespaces).count < 2)
                            .help("Cherche les produits de la NVD dont le nom contient ces mots")
                    }
                }
                if model.suggesting {
                    ProgressView().controlSize(.small)
                } else if !model.suggestions.isEmpty {
                    VStack(alignment: .leading, spacing: 2 * z) {
                        ForEach(model.suggestions.prefix(12)) { s in
                            Button {
                                model.productText = "\(s.product.vendor):\(s.product.product)"
                                if model.appName.isEmpty { model.appName = s.title }
                                model.suggestions = []
                            } label: {
                                HStack {
                                    Text(verbatim: "\(s.product.vendor):\(s.product.product)").zfont(11, design: .monospaced)
                                    Text(verbatim: s.title).zfont(11).foregroundStyle(.secondary).lineLimit(1)
                                    Spacer(minLength: 0)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(6 * z)
                    .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .controlBackgroundColor)))
                }
                HStack(alignment: .top, spacing: 10 * z) {
                    field(L("Version"), L("facultative")) {
                        TextField("", text: $model.version, prompt: Text(verbatim: "2.4.49"))
                            .font(.system(size: 12 * z, design: .monospaced))
                            .frame(width: 110 * z)
                            .onSubmit { model.search() }
                    }
                    field(L("Nom affiché"), nil) {
                        TextField("", text: $model.appName, prompt: Text(verbatim: model.product?.product ?? "Apache HTTP Server"))
                    }
                }
                Text("Sans version, le plugin couvre toutes les CVE du produit et signale celles qui touchent la version trouvée sur chaque machine. Avec une version, seules les CVE qui la touchent sont gardées.")
                    .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button {
                        model.search()
                    } label: {
                        Label("Chercher les CVE", systemImage: "magnifyingglass")
                    }
                    .disabled(model.busy || model.product == nil)
                    if model.busy {
                        ProgressView().controlSize(.small)
                        Text("Interrogation de la NVD…").zfont(11).foregroundStyle(.secondary)
                    }
                }

                if let error = model.error {
                    Label { Text(error).zfont(12).fixedSize(horizontal: false, vertical: true) } icon: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
                    }
                }

                if model.searched { results }

                if model.searched && !model.results.isEmpty {
                    Text("4. Ce qui apparaîtra dans le rapport").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 6 * z)
                    field(L("Nom"), L("laisser vide pour la proposition en gris")) {
                        TextField("", text: $model.name, prompt: Text(verbatim: CVEPlugin.defaultName(
                            model.appName.isEmpty ? (model.searchedProduct?.product ?? "") : model.appName,
                            version: model.searchedVersion, count: model.chosen.count)))
                    }
                    HStack(alignment: .top, spacing: 10 * z) {
                        field(L("Identifiant"), nil) {
                            TextField("", value: $spec.scriptID, format: .number.grouping(.never)).frame(width: 90 * z)
                        }
                        field(L("Sévérité"), nil) {
                            Text(verbatim: CVEPlugin.risk(model.chosen)).zfont(12.5).padding(.top, 3 * z)
                        }
                        field(L("Famille"), nil) { TextField("", text: $spec.family) }
                    }
                    if let idProblem { Text(idProblem).zfont(11).foregroundStyle(.red) }
                    Text("La sévérité est celle de la CVE la plus grave retenue (score CVSS de la NVD).")
                        .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }

                Text(hasKey ? L("Seuls l'identifiant CPE et la version sont envoyés à la NVD (services.nvd.nist.gov), avec votre clé d'API NVD.")
                            : L("Seuls l'identifiant CPE et la version sont envoyés à la NVD (services.nvd.nist.gov). Sans clé d'API NVD, la recherche est limitée à 5 demandes par 30 secondes : une clé gratuite s'ajoute dans les réglages."))
                    .zfont(10.5).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true).padding(.top, 2 * z)
            }
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12.5 * z))
            .padding(16 * z)
        }
        .onAppear { hasKey = NVDKeyStore.hasKey }
    }

    @ViewBuilder
    private var results: some View {
        let z = zoom.factor
        HStack {
            Text(L("3. CVE trouvées : %d", model.results.count)).zfont(12, weight: .semibold).foregroundStyle(.secondary)
            Spacer()
            if !model.results.isEmpty {
                Button(model.selected.count == model.results.count ? L("Tout décocher") : L("Tout cocher")) {
                    model.selected = model.selected.count == model.results.count ? [] : Set(model.results.map(\.id))
                }
                .buttonStyle(.link).zfont(11)
            }
        }
        .padding(.top, 6 * z)
        if model.truncated {
            Text(L("Ce produit a plus de %d CVE : seules les premières ont été lues. Indiquez une version pour une liste complète.", NVD.maxResults))
                .zfont(11).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
        if model.results.isEmpty {
            Text("Aucune CVE connue de la NVD ne touche ce produit dans cette version.")
                .zfont(12).foregroundStyle(.secondary)
        }
        VStack(alignment: .leading, spacing: 4 * z) {
            ForEach(model.results.prefix(300)) { c in row(c) }
            if model.results.count > 300 {
                Text(L("… et %d autres, toutes incluses si elles restent cochées.", model.results.count - 300))
                    .zfont(11).foregroundStyle(.secondary)
            }
        }
    }

    private func row(_ c: CVEItem) -> some View {
        let z = zoom.factor
        return HStack(alignment: .top, spacing: 7 * z) {
            Toggle("", isOn: Binding(
                get: { model.selected.contains(c.id) },
                set: { if $0 { model.selected.insert(c.id) } else { model.selected.remove(c.id) } }))
                .labelsHidden().toggleStyle(.checkbox)
            VStack(alignment: .leading, spacing: 2 * z) {
                HStack(spacing: 6 * z) {
                    Link(c.id, destination: URL(string: c.url)!).zfont(12, weight: .semibold)
                    if let score = c.score {
                        Text(String(format: "%.1f", score)).zfont(10.5, weight: .semibold).foregroundStyle(.white)
                            .padding(.horizontal, 5 * z).padding(.vertical, 1 * z)
                            .background(Capsule().fill(color(c.riskFactor)))
                    }
                    if c.exploited {
                        Text("Exploitée").zfont(10.5, weight: .semibold).foregroundStyle(.red)
                            .help("Dans le catalogue de la CISA des vulnérabilités exploitées activement")
                    }
                    Spacer(minLength: 0)
                    Text(verbatim: c.ranges.map(\.text).joined(separator: " ; ")).zfont(10.5, design: .monospaced)
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
                }
                Text(verbatim: c.summary).zfont(11).foregroundStyle(.secondary).lineLimit(2)
            }
        }
    }

    private func color(_ risk: String) -> Color {
        switch risk {
        case "Critical": return .purple
        case "High": return .red
        case "Medium": return .orange
        case "Low": return .green
        default: return .gray
        }
    }

    @ViewBuilder
    private func field<Content: View>(_ label: String, _ hint: String?, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 3 * zoom.factor) {
            HStack(spacing: 6 * zoom.factor) {
                Text(label).zfont(11.5, weight: .medium)
                if let hint { Text(hint).zfont(10.5).foregroundStyle(.tertiary) }
            }
            content()
        }
    }
}
