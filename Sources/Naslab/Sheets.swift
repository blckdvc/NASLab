import SwiftUI

// MARK: New plugin

struct NewPluginSheet: View {
    /// The plugin to rewrite with the AI generator, or nil to create a new one.
    var regenerating: String? = nil
    /// The plugin to reopen with the answers it was made from, or nil to create a new one.
    var editing: String? = nil
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.dismiss) private var dismiss
    @State private var spec = PluginSpec()
    @State private var didInit = false
    @Environment(\.openSettings) private var openSettings
    @State private var aiMode = false
    @State private var aiText = ""
    @State private var aiBusy = false
    @State private var aiError: String?
    @State private var aiTask: Task<Void, Never>?
    @State private var hasKey = APIKeyStore.hasKey
    @State private var cveMode = false
    @StateObject private var cve = CVELookupModel()
    /// For a regeneration: whether the description is the one the plugin was first generated from.
    @State private var originalRequest = false
    /// For an edit: what the sheet could read back from the plugin.
    @State private var editNote: EditNote?
    /// For an edit: the name the plugin had, so that its file is renamed only when the name changes.
    @State private var originalName = ""
    /// Whether the AI description was read back from the plugin being rewritten.
    @State private var aiSeeded = false
    /// For an edit: what the plugin was made with (a template's raw value, "ai" or "cve"), marked in the list.
    @State private var origin: String?

    private var originGroup: TemplateGroup? {
        if origin == "cve" { return .inventory }
        return origin.flatMap(PluginTemplate.init(rawValue:))?.group
    }

    /// The yellow dot that marks what the edited plugin was made with.
    private func originDot(_ on: Bool) -> some View {
        Circle().fill(Color.yellow).frame(width: 8 * zoom.factor, height: 8 * zoom.factor)
            .overlay(Circle().stroke(Color.orange.opacity(0.6), lineWidth: 0.5))
            .opacity(on ? 1 : 0)
            .help(L("Utilisé par ce plugin"))
            .accessibilityHidden(!on)
    }

    private enum EditNote { case saved, handEdited, guessed, unknown }

    /// The plugin that this sheet rewrites, if any.
    private var target: String? { regenerating ?? editing }

    private var idProblem: String? {
        if !Linter.customIDRange.contains(spec.scriptID) { return L("L'identifiant doit être compris entre 900001 et 999999.") }
        if let p = state.plugins.first(where: { $0.scriptID == spec.scriptID && $0.name != target }) {
            return L("Cet identifiant est déjà utilisé par « %@ ».", p.name)
        }
        return nil
    }

    private func binding(_ key: String) -> Binding<String> {
        Binding(get: { spec.values[key] ?? "" }, set: { spec.values[key] = $0 })
    }

    var body: some View {
        let z = zoom.factor
        let auto = spec.template.defaultTexts(spec)
        VStack(alignment: .leading, spacing: 0) {
            Group {
                if let regenerating {
                    Text(L("Régénérer « %@ » avec l'IA", regenerating))
                } else if let editing {
                    Text(L("Modifier « %@ »", editing))
                } else {
                    Text("Nouveau plugin")
                }
            }
            .zfont(17, weight: .semibold).lineLimit(1).truncationMode(.middle)
            .padding(.horizontal, 20 * z).padding(.top, 18 * z).padding(.bottom, 12 * z)
            Divider()
            HStack(alignment: .top, spacing: 0) {
                if regenerating == nil {
                    ScrollViewReader { proxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 5 * z) {
                            Text("1. Que doit vérifier le plugin ?").zfont(12, weight: .semibold).foregroundStyle(.secondary)
                            aiRow.padding(.top, 4 * z).id("ai")
                            ForEach(TemplateGroup.allCases) { group in
                                HStack(spacing: 5 * z) {
                                    Text(group.title).zfont(10.5, weight: originGroup == group ? .bold : .semibold)
                                        .foregroundStyle(originGroup == group ? .primary : .tertiary)
                                        .textCase(.uppercase)
                                    if originGroup == group { originDot(true) }
                                }
                                .padding(.top, 7 * z)
                                ForEach(PluginTemplate.allCases.filter { $0.group == group }) { t in
                                    templateRow(t).id(t.rawValue)
                                }
                                if group == .inventory { cveRow.id("cve") }
                            }
                        }
                        .padding(16 * z)
                    }
                    .task(id: origin) {
                        guard let id = origin else { return }
                        // Once the list is laid out: bring what the plugin was made with into view.
                        try? await Task.sleep(nanoseconds: 150_000_000)
                        withAnimation { proxy.scrollTo(id, anchor: .center) }
                    }
                    }
                    .frame(width: 330 * z)

                    Divider()
                }

                Group {
                    if aiMode { aiPane }
                    else if cveMode { CVEPane(model: cve, spec: $spec, idProblem: idProblem) }
                    else { rulesPane(auto) }
                }
                .frame(width: 450 * z)
            }
            .frame(height: 560 * z)
            Divider()
            HStack {
                if aiMode {
                    if aiBusy {
                        ProgressView().controlSize(.small)
                        Text("Le modèle écrit le plugin… cela peut prendre une minute.").zfont(11).foregroundStyle(.secondary)
                    }
                } else if cveMode {
                    if cve.searched && !cve.results.isEmpty {
                        Text(L("%d CVE retenues sur %d", cve.chosen.count, cve.results.count)).zfont(11).foregroundStyle(.secondary)
                    }
                } else {
                    Text(L("Fichier : %@", spec.fileName)).zfont(11, design: .monospaced).foregroundStyle(.secondary)
                }
                if editing != nil && !aiBusy {
                    Text("L'ancienne version ira dans la corbeille.").zfont(11).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Annuler") { aiTask?.cancel(); cve.cancel(); dismiss() }.keyboardShortcut(.cancelAction)
                if aiMode {
                    Button(target == nil ? L("Générer avec l'IA") : L("Régénérer")) { generateWithAI() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(aiBusy || !hasKey || idProblem != nil
                                  || aiText.trimmingCharacters(in: .whitespacesAndNewlines).count < 10)
                } else if cveMode {
                    Button(editing == nil ? L("Générer le plugin de vulnérabilité") : L("Mettre à jour le plugin")) {
                        let cveSpec = cveSpec
                        if let editing {
                            state.closeSheet { state.replacePlugin(editing, source: SavedSettings.source(for: cveSpec)) }
                        } else {
                            state.closeSheet { state.createCVEPlugin(cveSpec) }
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(idProblem != nil || cve.busy || cve.searchedProduct == nil || cve.chosen.isEmpty)
                } else {
                    Button(editing == nil ? L("Générer le plugin") : L("Mettre à jour le plugin")) {
                        let spec = spec
                        if let editing {
                            state.closeSheet {
                                state.replacePlugin(editing, fileName: spec.name == originalName ? nil : spec.fileName,
                                    source: SavedSettings.source(for: spec))
                            }
                        } else {
                            state.closeSheet { state.createPlugin(spec) }
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(idProblem != nil || spec.name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .padding(14 * z)
        }
        .onAppear {
            guard !didInit else { return }
            didInit = true
            spec.scriptID = state.nextFreeID
            if let regenerating {
                startRegeneration(regenerating)
                return
            }
            if let editing {
                startEdit(editing)
                return
            }
            if Demo.enabled {
                spec.author = "demo"
                spec.template = .httpVersion
                spec.name = "Wrenfield Server Outdated"
                spec.values = ["product": "Wrenfield Server", "regex": "Server: Wrenfield/([0-9.]+)", "fix": "2.4.1", "port": "8080"]
                if UserDefaults.standard.bool(forKey: "demoAI") {
                    aiMode = true
                    spec.risk = "High"
                    aiText = DemoData.aiDescription
                }
            }
        }
    }

    private func rulesPane(_ auto: (synopsis: String, description: String, solution: String)) -> some View {
        let z = zoom.factor
        return ScrollView {
            VStack(alignment: .leading, spacing: 9 * z) {
                Text(spec.template.summary).zfont(12).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let editNote, editNote != .saved {
                    aiNotice(editNote == .handEdited ? "pencil.circle.fill" : "info.circle.fill", .orange,
                             editNote == .handEdited
                             ? L("Le code de ce plugin a été modifié à la main depuis sa création : ces modifications seront remplacées par le code du modèle. L'ancienne version ira dans la corbeille.")
                             : editNote == .guessed
                             ? L("Ce plugin a été créé avant que NASLab n'enregistre ses réglages : le modèle a été deviné d'après son code, et seuls le nom, l'identifiant, la sévérité et la famille ont pu être repris. Complétez les détails du test, ou choisissez un autre modèle à gauche.")
                             : L("NASLab n'a pas retrouvé les réglages de ce plugin (créé à la main ou avant NASLab 0.7) : seuls le nom, l'identifiant, la sévérité et la famille ont été repris. Choisissez le modèle à gauche et complétez les détails, ou décrivez-le à l'IA.")) {
                        EmptyView()
                    }
                }

                Text("2. Les détails du test").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 4 * z)
                ForEach(spec.template.fields) { f in
                    field(f.label, f.hint.isEmpty ? nil : f.hint) {
                        if f.options.isEmpty {
                            TextField("", text: binding(f.key), prompt: Text(verbatim: f.fallback))
                                .font(.system(size: 12 * z, design: .monospaced))
                                .frame(maxWidth: f.short ? 110 * z : .infinity)
                        } else {
                            Picker("", selection: Binding(
                                get: { spec.values[f.key] ?? f.options[0].0 },
                                set: { spec.values[f.key] = $0 })) {
                                ForEach(f.options, id: \.0) { Text($0.1).tag($0.0) }
                            }
                            .labelsHidden().frame(maxWidth: 240 * z, alignment: .leading)
                        }
                    }
                }

                Text("3. Ce qui apparaîtra dans le rapport").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 6 * z)
                field(L("Nom"), L("le seul champ obligatoire")) { TextField("", text: $spec.name) }
                HStack(alignment: .top, spacing: 10 * z) {
                    field(L("Identifiant"), nil) {
                        TextField("", value: $spec.scriptID, format: .number.grouping(.never))
                            .frame(width: 90 * z)
                    }
                    field(L("Sévérité"), nil) {
                        Picker("", selection: $spec.risk) {
                            ForEach(Linter.riskFactors, id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden().frame(width: 110 * z)
                    }
                    field(L("Famille"), nil) { TextField("", text: $spec.family) }
                }
                if let idProblem {
                    Text(idProblem).zfont(11).foregroundStyle(.red)
                }
                field(L("Résumé"), nil) {
                    TextField("", text: $spec.synopsis, prompt: Text(verbatim: auto.synopsis), axis: .vertical).lineLimit(1...2)
                }
                field(L("Description"), nil) {
                    TextField("", text: $spec.description, prompt: Text(verbatim: auto.description), axis: .vertical).lineLimit(2...3)
                }
                field(L("Solution"), nil) {
                    TextField("", text: $spec.solution, prompt: Text(verbatim: auto.solution), axis: .vertical).lineLimit(1...2)
                }
                Text("Laissez un champ vide pour garder la proposition en gris. Les textes du rapport s'écrivent en anglais dans Nessus, et tout reste modifiable ensuite dans le code.")
                    .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12.5 * z))
            .padding(16 * z)
        }
    }

    private var aiRow: some View {
        let z = zoom.factor
        return Button {
            aiMode = true
            cveMode = false
            hasKey = APIKeyStore.hasKey
        } label: {
            HStack(spacing: 9 * z) {
                Image(systemName: "sparkles").font(.system(size: 14 * z))
                    .frame(width: 22 * z).foregroundStyle(aiMode ? Color.accentColor : .secondary)
                VStack(alignment: .leading, spacing: 1 * z) {
                    HStack(spacing: 5 * z) {
                        Text("Décrire librement (IA)").zfont(12.5, weight: aiMode ? .semibold : .regular)
                        if origin == "ai" { originDot(true) }
                    }
                    Text("Un modèle d'IA écrit le plugin à partir de votre description.").zfont(10.5).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 9 * z).padding(.vertical, 6 * z)
            .background(RoundedRectangle(cornerRadius: 7 * z)
                .fill(aiMode ? Color.accentColor.opacity(0.13) : Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 7 * z).stroke(aiMode ? Color.accentColor : .clear, lineWidth: 1.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var aiPane: some View {
        let z = zoom.factor
        return ScrollView {
            VStack(alignment: .leading, spacing: 9 * z) {
                Text("Décrivez le contrôle avec vos mots, en français ou en anglais. Le plugin est écrit par un modèle d'IA, puis relu par les vérifications de NASLab.")
                    .zfont(12).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                if aiSeeded {
                    aiNotice(originalRequest ? "arrow.clockwise.circle.fill" : "info.circle.fill", .accentColor,
                             originalRequest
                             ? L("Voici la description d'origine de ce plugin. Modifiez-la si besoin : la version actuelle sera placée dans la corbeille.")
                             : L("Ce plugin n'a pas été écrit par l'IA de NASLab : la description ci-dessous reprend son synopsis et sa description. Précisez-la si besoin : la version actuelle sera placée dans la corbeille.")) {
                        EmptyView()
                    }
                }
                Text("2. Ce que le plugin doit vérifier").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 4 * z)
                TextEditor(text: $aiText)
                    .font(.system(size: 12.5 * z))
                    .frame(height: 170 * z)
                    .padding(4 * z)
                    .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .textBackgroundColor)))
                    .overlay(RoundedRectangle(cornerRadius: 6 * z).stroke(Color(nsColor: .separatorColor)))
                    .disabled(aiBusy)
                Text("Dites où regarder (page web, port, commande, fichier, clé de registre), ce qui est attendu et ce qui doit être signalé.")
                    .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                Text("3. Ce qui apparaîtra dans le rapport").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 6 * z)
                HStack(alignment: .top, spacing: 10 * z) {
                    field(L("Identifiant"), nil) {
                        TextField("", value: $spec.scriptID, format: .number.grouping(.never)).frame(width: 90 * z)
                    }
                    field(L("Sévérité"), nil) {
                        Picker("", selection: $spec.risk) {
                            ForEach(Linter.riskFactors, id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden().frame(width: 110 * z)
                    }
                    field(L("Famille"), nil) { TextField("", text: $spec.family) }
                }
                if let idProblem { Text(idProblem).zfont(11).foregroundStyle(.red) }
                Text("Le nom et les textes du rapport sont rédigés par le modèle ; tout reste modifiable ensuite dans le code.")
                    .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                if !hasKey {
                    aiNotice("key.fill", .orange, L("Aucune clé d'API n'est enregistrée. Ajoutez-la dans les réglages, section « Génération par IA ».")) {
                        Button("Réglages…") { dismiss(); openSettings() }
                    }
                }
                if let aiError {
                    aiNotice("xmark.circle.fill", .red, aiError) { EmptyView() }
                }
                Text(L("Seuls votre description et les trois champs ci-dessus sont envoyés à l'API Claude d'Anthropic (modèle %@) ; l'usage est facturé sur votre compte. Relisez toujours un plugin généré avant de le déployer.", AIGenerator.model))
                    .zfont(10.5).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true).padding(.top, 2 * z)
            }
            .textFieldStyle(.roundedBorder)
            .font(.system(size: 12.5 * z))
            .padding(16 * z)
        }
    }

    private func aiNotice<Extra: View>(_ icon: String, _ color: Color, _ text: String, @ViewBuilder extra: () -> Extra) -> some View {
        HStack(alignment: .top, spacing: 8 * zoom.factor) {
            Image(systemName: icon).foregroundStyle(color).font(.system(size: 13 * zoom.factor))
            Text(text).zfont(12).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            extra()
        }
        .padding(9 * zoom.factor)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7 * zoom.factor).fill(color.opacity(0.1)))
    }

    private func generateWithAI() {
        var request = AIRequest()
        request.description = aiText
        request.scriptID = spec.scriptID
        request.risk = spec.risk
        request.family = spec.family
        request.author = spec.author
        // The plugin being rewritten keeps its identifier: it must not count as a duplicate.
        let target = self.target
        let used = state.usedIDs.filter { $0.value != target }
        let description = aiText
        aiBusy = true
        aiError = nil
        aiTask = Task { @MainActor in
            do {
                let source = Demo.enabled ? try await DemoData.simulateAI(request)
                                          : try await AIGenerator.generate(request, otherIDs: used)
                guard !Task.isCancelled else { return }
                // The answer arrives outside any user event: closing the sheet with dismiss() while the main
                // window changes under it can leave the window stuck behind an invisible sheet, with the
                // menus and toolbar disabled. Close it through the app state, and add the plugin once it is gone.
                // The description is kept in the file, so that the plugin can be regenerated later.
                let kept = AIRequestNote.embed(description, in: source)
                state.closeSheet {
                    if let target { state.replacePlugin(target, source: kept) }
                    else { state.createPlugin(aiSource: kept, scriptID: request.scriptID) }
                }
                return
            } catch {
                guard !Task.isCancelled else { return }
                aiError = error.localizedDescription
            }
            aiBusy = false
        }
    }

    /// Prefills the AI pane from the plugin being regenerated.
    private func startRegeneration(_ name: String) {
        aiMode = true
        let source = state.source(of: name) ?? ""
        let seed = RegenerationSeed(source: source)
        aiText = seed.description
        aiSeeded = true
        originalRequest = seed.isOriginal
        if let id = state.plugins.first(where: { $0.name == name })?.scriptID { spec.scriptID = id }
        if let risk = seed.risk { spec.risk = risk }
        if let family = seed.family { spec.family = family }
    }

    /// Prefills the sheet from the plugin being edited: its saved answers, or what can be read back from its code.
    private func startEdit(_ name: String) {
        let source = state.source(of: name) ?? ""
        let id = state.plugins.first(where: { $0.name == name })?.scriptID ?? spec.scriptID
        spec.scriptID = id
        if let saved = SavedSettings.extract(from: source) {
            if saved.isCVE {
                cveMode = true
                origin = "cve"
                if let family = saved.family { spec.family = family }
                if let author = saved.author, !author.isEmpty { spec.author = author }
                cve.productText = saved.cveProduct ?? ""
                cve.appName = saved.cveApp ?? ""
                cve.version = saved.cveVersion ?? ""
                cve.name = saved.name ?? ""
                cve.keep = saved.cves.map(Set.init)
                editNote = .saved
                cve.search()
                return
            }
            if let saved = saved.pluginSpec(scriptID: id) {
                spec = saved
                originalName = saved.name
                origin = saved.template.rawValue
                editNote = SavedSettings.source(for: saved) == source ? .saved : .handEdited
                return
            }
        }
        // Written by the AI generator: edit the request it was made from.
        if AIRequestNote.extract(from: source) != nil {
            startRegeneration(name)
            origin = "ai"
            return
        }
        // Made before the settings were kept, or by hand: keep what the report says, and guess the template.
        let seed = RegenerationSeed(source: source)
        aiText = seed.description
        aiSeeded = !aiText.isEmpty
        if let t = SavedSettings.guessTemplate(of: source) {
            spec.template = t
            origin = t.rawValue
            editNote = .guessed
        } else {
            editNote = .unknown
        }
        spec.name = RegenerationSeed.call("script_name", in: source) ?? ""
        originalName = spec.name
        if let risk = seed.risk { spec.risk = risk }
        else if spec.template.isDetection { spec.risk = "None" }
        if let family = seed.family { spec.family = family }
    }

    private func templateRow(_ t: PluginTemplate) -> some View {
        let z = zoom.factor
        let on = !aiMode && !cveMode && spec.template == t
        return Button {
            aiMode = false
            cveMode = false
            // A detection only records a version: it is reported as information.
            if t.isDetection != spec.template.isDetection { spec.risk = t.isDetection ? "None" : "Medium" }
            spec.template = t
            spec.values = [:]
        } label: {
            HStack(spacing: 9 * z) {
                Image(systemName: t.symbol).font(.system(size: 14 * z))
                    .frame(width: 22 * z).foregroundStyle(on ? Color.accentColor : .secondary)
                Text(t.title).zfont(12.5, weight: on ? .semibold : .regular)
                Spacer(minLength: 0)
                if origin == t.rawValue { originDot(true) }
            }
            .padding(.horizontal, 9 * z).padding(.vertical, 6 * z)
            .background(RoundedRectangle(cornerRadius: 7 * z)
                .fill(on ? Color.accentColor.opacity(0.13) : Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 7 * z).stroke(on ? Color.accentColor : .clear, lineWidth: 1.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(t.summary)
    }

    /// The vulnerability plugin to write from the CVEs kept.
    private var cveSpec: CVEPluginSpec {
        let product = cve.searchedProduct ?? CPEProduct(vendor: "example", product: "example")
        // The detection plugin of the product, when the folder has one.
        let detection = CVEPlugin.detections(in: state.plugins.map { p -> (name: String, source: String) in
            (name: p.name, source: state.source(of: p.name) ?? "")
        }).first { $0.product == product }
        return CVEPluginSpec(name: cve.name.trimmingCharacters(in: .whitespaces),
                             appName: cve.appName.trimmingCharacters(in: .whitespaces).isEmpty
                                ? (detection?.app ?? product.product) : cve.appName.trimmingCharacters(in: .whitespaces),
                             product: product, version: cve.searchedVersion, cves: cve.chosen,
                             scriptID: spec.scriptID, family: spec.family, author: spec.author,
                             detection: detection?.file)
    }

    private var cveRow: some View {
        let z = zoom.factor
        return Button {
            aiMode = false
            cveMode = true
        } label: {
            HStack(spacing: 9 * z) {
                Image(systemName: "exclamationmark.shield").font(.system(size: 14 * z))
                    .frame(width: 22 * z).foregroundStyle(cveMode ? Color.accentColor : .secondary)
                VStack(alignment: .leading, spacing: 1 * z) {
                    HStack(spacing: 5 * z) {
                        Text("Vulnérabilités connues (CVE)").zfont(12.5, weight: cveMode ? .semibold : .regular)
                        if origin == "cve" { originDot(true) }
                    }
                    Text("Récupère les CVE d'un logiciel détecté dans la NVD.").zfont(10.5).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 9 * z).padding(.vertical, 6 * z)
            .background(RoundedRectangle(cornerRadius: 7 * z)
                .fill(cveMode ? Color.accentColor.opacity(0.13) : Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 7 * z).stroke(cveMode ? Color.accentColor : .clear, lineWidth: 1.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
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

// MARK: New audit file, new check

/// Creates an audit file from a first check, or adds a check to the audit file being edited.
struct NewAuditSheet: View {
    let append: Bool
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.dismiss) private var dismiss
    @State private var spec = AuditSpec()
    @State private var platform: String?
    @State private var didInit = false

    private var templates: [AuditTemplate] {
        AuditTemplate.allCases.filter { platform == nil || $0.platform == platform }
    }

    private func binding(_ key: String) -> Binding<String> {
        Binding(get: { spec.values[key] ?? "" }, set: { spec.values[key] = $0 })
    }

    var body: some View {
        let z = zoom.factor
        let auto = spec.template.defaultTexts(spec)
        VStack(alignment: .leading, spacing: 0) {
            Text(append ? L("Ajouter un contrôle") : L("Nouveau fichier d'audit")).zfont(17, weight: .semibold)
                .padding(.horizontal, 20 * z).padding(.top, 18 * z).padding(.bottom, 12 * z)
            Divider()
            HStack(alignment: .top, spacing: 0) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 5 * z) {
                        Text(append ? L("1. Que doit vérifier le contrôle ?") : L("1. Que doit vérifier le premier contrôle ?"))
                            .zfont(12, weight: .semibold).foregroundStyle(.secondary)
                        ForEach(["Unix", "Windows"], id: \.self) { p in
                            if platform == nil || platform == p {
                                Text(p == "Unix" ? L("Linux et Unix") : L("Windows")).zfont(10.5, weight: .semibold).foregroundStyle(.tertiary)
                                    .textCase(.uppercase).padding(.top, 7 * z)
                                ForEach(AuditTemplate.allCases.filter { $0.platform == p }) { t in row(t) }
                            }
                        }
                        if templates.isEmpty {
                            Text("NASLab ne propose pas encore de contrôle pour ce type de fichier d'audit. Écrivez-le dans le code, avec l'aide de l'onglet Aide.")
                                .zfont(12).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.top, 8 * z)
                        }
                    }
                    .padding(16 * z)
                }
                .frame(width: 300 * z)

                Divider()

                ScrollView {
                    VStack(alignment: .leading, spacing: 9 * z) {
                        Text(spec.template.summary).zfont(12).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        if !append {
                            field(L("Nom du fichier d'audit"), L("obligatoire")) {
                                TextField("", text: $spec.title, prompt: Text(verbatim: "Larkspur Linux baseline"))
                            }
                        }
                        Text("2. Les détails du contrôle").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 4 * z)
                        ForEach(spec.template.fields) { f in
                            field(f.label, f.hint.isEmpty ? nil : f.hint) {
                                if f.options.isEmpty {
                                    TextField("", text: binding(f.key), prompt: Text(verbatim: f.fallback))
                                        .font(.system(size: 12 * z, design: .monospaced))
                                        .frame(maxWidth: f.short ? 110 * z : .infinity)
                                } else {
                                    Picker("", selection: Binding(
                                        get: { spec.values[f.key] ?? f.options[0].0 },
                                        set: { spec.values[f.key] = $0 })) {
                                        ForEach(f.options, id: \.0) { Text($0.1).tag($0.0) }
                                    }
                                    .labelsHidden().frame(maxWidth: 240 * z, alignment: .leading)
                                }
                            }
                        }
                        Text("3. Ce qui apparaîtra dans le rapport").zfont(12, weight: .semibold).foregroundStyle(.secondary).padding(.top, 6 * z)
                        field(L("Titre du contrôle"), nil) {
                            TextField("", text: $spec.description, prompt: Text(verbatim: auto.description), axis: .vertical).lineLimit(1...2)
                        }
                        field(L("Explication"), nil) {
                            TextField("", text: $spec.info, prompt: Text(verbatim: auto.info), axis: .vertical).lineLimit(2...3)
                        }
                        field(L("Solution"), nil) {
                            TextField("", text: $spec.solution, prompt: Text(verbatim: auto.solution), axis: .vertical).lineLimit(1...2)
                        }
                        Text("Laissez un champ vide pour garder la proposition en gris. Le titre de chaque contrôle doit être unique dans le fichier.")
                            .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12.5 * z))
                    .padding(16 * z)
                }
                .frame(width: 450 * z)
            }
            .frame(height: 520 * z)
            Divider()
            HStack {
                Text(append ? L("Ajouté à la fin de %@", state.selection ?? "") : L("Fichier : %@", spec.fileName))
                    .zfont(11, design: .monospaced).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("Annuler") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(append ? L("Ajouter le contrôle") : L("Créer le fichier d'audit")) {
                    if append { state.addCheck(spec) } else { state.createAudit(spec) }
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(templates.isEmpty || (!append && spec.title.trimmingCharacters(in: .whitespaces).isEmpty))
            }
            .padding(14 * z)
        }
        .onAppear {
            guard !didInit else { return }
            didInit = true
            if append {
                platform = state.auditPlatform ?? "Unix"
                if let first = templates.first { spec.template = first }
            }
            if Demo.enabled && !append {
                spec.title = "Larkspur Linux baseline"
                spec.template = .fileContent
                spec.values = ["file": "/etc/larkspur/console.conf", "regex": "^[\\s]*bind_address[\\s]*=",
                               "expect": "^[\\s]*bind_address[\\s]*=[\\s]*127\\.0\\.0\\.1[\\s]*$"]
                spec.description = "Ensure the Larkspur console only listens on the local address"
            }
        }
    }

    private func row(_ t: AuditTemplate) -> some View {
        let z = zoom.factor
        let on = spec.template == t
        return Button {
            spec.template = t
            spec.values = [:]
        } label: {
            HStack(spacing: 9 * z) {
                Image(systemName: t.symbol).font(.system(size: 14 * z))
                    .frame(width: 22 * z).foregroundStyle(on ? Color.accentColor : .secondary)
                Text(t.title).zfont(12.5, weight: on ? .semibold : .regular)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 9 * z).padding(.vertical, 6 * z)
            .background(RoundedRectangle(cornerRadius: 7 * z)
                .fill(on ? Color.accentColor.opacity(0.13) : Color(nsColor: .controlBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 7 * z).stroke(on ? Color.accentColor : .clear, lineWidth: 1.5))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(t.summary)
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

// MARK: Deploy

struct DeploySheet: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var zoom: Zoom
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openSettings) private var openSettings
    @AppStorage("rebuildOnDeploy", store: NessusSettings.store) private var rebuild = true
    @AppStorage("runMode", store: NessusSettings.store) private var runMode = "local"
    @State private var excluded: Set<String> = []

    var body: some View {
        let z = zoom.factor
        let settings = NessusSettings.load()
        let targets = state.deployTargets()
        let chosen = targets.filter { !excluded.contains($0.id) }
        let mainChosen = chosen.contains { $0.host == nil }
        let problem = Demo.enabled || !(mainChosen || targets.isEmpty) ? nil : settings.problem()
        VStack(alignment: .leading, spacing: 12 * z) {
            HStack(spacing: 10 * z) {
                Image(systemName: "shippingbox.fill").font(.system(size: 24 * z)).foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2 * z) {
                    Text(L("Déployer « %@ »", state.selection ?? "")).zfont(15, weight: .semibold)
                    Text(targets.count > 1 ? L("Vers %d scanner(s) sur %d", chosen.count, targets.count)
                         : (settings.mode == .local ? L("Dans le Nessus installé sur ce Mac")
                            : L("Dans le Nessus de %@", settings.sshHost.isEmpty ? "…" : settings.sshHost)))
                        .zfont(12).foregroundStyle(.secondary)
                }
            }

            if state.errorCount > 0 {
                notice("xmark.circle.fill", .red,
                       L("Ce plugin contient %d erreur(s). Corrigez-les d'abord : Nessus ne chargerait pas un plugin invalide.", state.errorCount))
            }
            if let problem { notice("exclamationmark.triangle.fill", .orange, problem) }

            if targets.count > 1 {
                Text("Destinations").zfont(11.5, weight: .semibold).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 5 * z) {
                    ForEach(targets) { t in
                        Toggle(isOn: Binding(
                            get: { !excluded.contains(t.id) },
                            set: { on in if on { excluded.remove(t.id) } else { excluded.insert(t.id) } })) {
                            Text(t.name).zfont(12, design: t.host == nil && settings.mode == .local ? .default : .monospaced)
                        }
                    }
                }
            }

            Toggle(isOn: $rebuild) {
                VStack(alignment: .leading, spacing: 2 * z) {
                    Text("Reconstruire la base de plugins et redémarrer Nessus").zfont(12.5)
                    Text("Nécessaire pour que le plugin apparaisse. Attention : le redémarrage interrompt les scans en cours.")
                        .zfont(11).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }

            Text("Commandes qui seront exécutées").zfont(11.5, weight: .semibold).foregroundStyle(.secondary)
            ScrollView {
                Text(chosen.map { t in
                    (targets.count > 1 ? "# " + t.name + "\n" : "") + state.deployPlan(for: t).map(\.display).joined(separator: "\n")
                }.joined(separator: "\n\n"))
                    .font(.system(size: 11 * z, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8 * z)
            }
            .frame(height: 130 * z)
            .background(RoundedRectangle(cornerRadius: 6 * z).fill(Color(nsColor: .textBackgroundColor)))
            .overlay(RoundedRectangle(cornerRadius: 6 * z).stroke(Color(nsColor: .separatorColor)))

            if settings.mode == .local && mainChosen {
                Text("macOS vous demandera votre mot de passe administrateur : NASLab ne le voit jamais.")
                    .zfont(11).foregroundStyle(.secondary)
            }
            if targets.count > 1 {
                Text("Les scanners sont traités l'un après l'autre ; l'échec de l'un n'arrête pas les suivants.")
                    .zfont(11).foregroundStyle(.secondary)
            }

            HStack {
                Button("Réglages…") { dismiss(); openSettings() }
                Spacer()
                Button("Annuler") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Déployer") {
                    dismiss()
                    state.deploy(to: chosen)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(state.errorCount > 0 || problem != nil || chosen.isEmpty)
            }
        }
        .padding(20 * z)
        .frame(width: 580 * z)
        .id(rebuild.description + runMode)
    }

    private func notice(_ icon: String, _ color: Color, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 8 * zoom.factor) {
            Image(systemName: icon).foregroundStyle(color).font(.system(size: 13 * zoom.factor))
            Text(text).zfont(12).fixedSize(horizontal: false, vertical: true)
        }
        .padding(9 * zoom.factor)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7 * zoom.factor).fill(color.opacity(0.1)))
    }
}

// MARK: Settings

struct SettingsView: View {
    @EnvironmentObject var zoom: Zoom
    @EnvironmentObject var state: AppState
    @AppStorage("runMode", store: NessusSettings.store) private var runMode = "local"
    @AppStorage("naslPath", store: NessusSettings.store) private var naslPath = ""
    @AppStorage("pluginsDir", store: NessusSettings.store) private var pluginsDir = ""
    @AppStorage("nessusdPath", store: NessusSettings.store) private var nessusdPath = ""
    @AppStorage("sshHost", store: NessusSettings.store) private var sshHost = ""
    @AppStorage("remoteNasl", store: NessusSettings.store) private var remoteNasl = ""
    @AppStorage("remotePluginsDir", store: NessusSettings.store) private var remotePluginsDir = ""
    @AppStorage("remoteNessusd", store: NessusSettings.store) private var remoteNessusd = ""
    @AppStorage("useSudo", store: NessusSettings.store) private var useSudo = true
    @AppStorage("trustedMode", store: NessusSettings.store) private var trustedMode = true
    @AppStorage("scannerHosts", store: NessusSettings.store) private var scannerHosts = ""
    @AppStorage("aiModel") private var aiModel = ""
    @AppStorage("scURL", store: NessusSettings.store) private var scURL = ""
    @AppStorage("tvmURL", store: NessusSettings.store) private var tvmURL = ""
    @State private var consoleDrafts: [String: String] = [:]
    @State private var consoleRefresh = 0
    @AppStorage(SelfSignedTrust.enabledKey, store: NessusSettings.store) private var scSelfSigned = false
    @State private var keyDraft = ""
    @State private var hasKey = APIKeyStore.hasKey
    @State private var nvdKeyDraft = ""
    @State private var hasNVDKey = NVDKeyStore.hasKey

    var body: some View {
        let z = zoom.factor
        Form {
            Section {
                Picker(L("Nessus se trouve"), selection: $runMode) {
                    Text("sur ce Mac").tag("local")
                    Text("sur une autre machine (SSH)").tag("ssh")
                }
                .pickerStyle(.radioGroup)
            }
            if runMode == "local" {
                Section(L("Nessus sur ce Mac")) {
                    TextField(L("Programme nasl"), text: $naslPath)
                    TextField(L("Dossier des plugins"), text: $pluginsDir)
                    TextField(L("Programme nessusd"), text: $nessusdPath)
                    status(Demo.enabled || FileManager.default.isExecutableFile(atPath: naslPath),
                           ok: L("nasl trouvé."), ko: L("nasl introuvable à cet emplacement."))
                }
            } else {
                Section(L("Nessus distant")) {
                    TextField(L("Hôte SSH"), text: $sshHost, prompt: Text(verbatim: "admin@scanner.example"))
                    TextField(L("Programme nasl"), text: $remoteNasl)
                    TextField(L("Dossier des plugins"), text: $remotePluginsDir)
                    TextField(L("Programme nessusd"), text: $remoteNessusd)
                    Toggle(L("Utiliser sudo sur la machine distante"), isOn: $useSudo)
                    Text("La connexion se fait avec votre clé SSH, sans mot de passe : « ssh hôte » doit déjà fonctionner dans le Terminal.")
                        .zfont(11).foregroundStyle(.secondary)
                }
            }
            Section(L("Autres scanners")) {
                TextEditor(text: $scannerHosts)
                    .font(.system(size: 12 * z, design: .monospaced))
                    .frame(height: 62 * z)
                    .autocorrectionDisabled()
                Text("Un hôte SSH par ligne, par exemple « admin@scanner2.example ». Le déploiement proposera de leur envoyer le plugin en même temps ; ils utilisent les chemins du Nessus distant.")
                    .zfont(11).foregroundStyle(.secondary)
                if runMode == "local" && !scannerHosts.isEmpty {
                    TextField(L("Dossier des plugins"), text: $remotePluginsDir)
                    TextField(L("Programme nessusd"), text: $remoteNessusd)
                    Toggle(L("Utiliser sudo sur la machine distante"), isOn: $useSudo)
                }
            }
            Section(L("Test")) {
                Toggle(L("Exécuter en mode de confiance (nasl -X)"), isOn: $trustedMode)
                Text("Nécessaire pour qu'un plugin non signé puisse utiliser toutes les fonctions de Nessus, comme les connexions réseau.")
                    .zfont(11).foregroundStyle(.secondary)
            }
            Section(L("Consoles Tenable")) {
                Text("Pour publier sur des scanners gérés. Les clés d'API se créent dans la console ; elles sont gardées dans le trousseau de macOS et ne sont envoyées qu'à cette console, en HTTPS.")
                    .zfont(11).foregroundStyle(.secondary)
                TextField(L("Adresse de Security Center"), text: $scURL, prompt: Text(verbatim: "https://sc.example.com"))
                consoleKeys(.securityCenter)
                Toggle(L("Accepter un certificat auto-signé (lab)"), isOn: $scSelfSigned)
                if scSelfSigned {
                    if let pin = SelfSignedTrust.pinned {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2 * z) {
                                Text("Certificat retenu (SHA-256) :").zfont(11).foregroundStyle(.secondary)
                                Text(verbatim: pin).font(.system(size: 9.5 * z, design: .monospaced)).textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                            Button("Oublier le certificat") { SelfSignedTrust.forget(); consoleRefresh += 1 }
                        }
                    }
                    Text("L'identité de Security Center n'est plus vérifiée par macOS : NASLab retient le certificat présenté au premier envoi et refuse ensuite tout autre certificat. À réserver à un lab ; sur un réseau que vous ne maîtrisez pas, vos clés d'API pourraient être interceptées lors de ce premier envoi.")
                        .zfont(11).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                TextField(L("Adresse de Vulnerability Management"), text: $tvmURL, prompt: Text(verbatim: ConsoleKind.cloudURL))
                consoleKeys(.vulnerabilityManagement)
            }
            .id(consoleRefresh)
            Section(L("Génération par IA")) {
                if hasKey {
                    HStack {
                        status(true, ok: L("Une clé d'API est enregistrée dans le trousseau."), ko: "")
                        Spacer()
                        Button("Supprimer la clé") { APIKeyStore.delete(); hasKey = APIKeyStore.hasKey }
                            .disabled(Demo.enabled)
                    }
                } else {
                    HStack {
                        SecureField(L("Clé d'API Claude"), text: $keyDraft, prompt: Text(verbatim: "sk-ant-…"))
                        Button("Enregistrer") {
                            APIKeyStore.save(keyDraft)
                            keyDraft = ""
                            hasKey = APIKeyStore.hasKey
                        }
                        .disabled(keyDraft.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
                TextField(L("Modèle"), text: $aiModel, prompt: Text(verbatim: AIGenerator.defaultModel))
                Text("Sert à écrire un plugin à partir d'une description libre. La clé se crée sur platform.claude.com ; elle est gardée dans le trousseau de macOS et n'est envoyée qu'à l'API d'Anthropic. L'usage est facturé sur votre compte.")
                    .zfont(11).foregroundStyle(.secondary)
            }
            Section(L("Base de vulnérabilités (NVD)")) {
                if hasNVDKey {
                    HStack {
                        status(true, ok: L("Une clé d'API NVD est enregistrée dans le trousseau."), ko: "")
                        Spacer()
                        Button("Supprimer la clé") { NVDKeyStore.delete(); hasNVDKey = NVDKeyStore.hasKey }
                            .disabled(Demo.enabled)
                    }
                } else {
                    HStack {
                        SecureField(L("Clé d'API NVD (facultative)"), text: $nvdKeyDraft)
                        Button("Enregistrer") {
                            NVDKeyStore.save(nvdKeyDraft)
                            nvdKeyDraft = ""
                            hasNVDKey = NVDKeyStore.hasKey
                        }
                        .disabled(nvdKeyDraft.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
                Text("La recherche des CVE interroge la NVD sans compte. Une clé gratuite, demandée sur nvd.nist.gov/developers/request-an-api-key, la rend dix fois plus rapide ; elle est gardée dans le trousseau de macOS et n'est envoyée qu'à la NVD.")
                    .zfont(11).foregroundStyle(.secondary)
            }
            Section(L("Dossier de travail")) {
                HStack {
                    Text(state.workspace.path).zfont(11.5, design: .monospaced).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button("Choisir…") { state.chooseWorkspace() }
                }
            }
        }
        .formStyle(.grouped)
        .font(.system(size: 12.5 * z))
        .frame(width: 520 * z, height: 640 * z)
        .onAppear { _ = NessusSettings.load() }
    }

    @ViewBuilder
    private func consoleKeys(_ kind: ConsoleKind) -> some View {
        if kind.hasKeys {
            HStack {
                status(true, ok: L("Clés d'API enregistrées dans le trousseau."), ko: "")
                Spacer()
                Button("Supprimer les clés") {
                    Keychain.delete(kind.accessAccount)
                    Keychain.delete(kind.secretAccount)
                    consoleRefresh += 1
                }
                .disabled(Demo.enabled)
            }
        } else {
            HStack {
                SecureField(L("Clé d'accès"), text: draft(kind.accessAccount))
                SecureField(L("Clé secrète"), text: draft(kind.secretAccount))
                Button("Enregistrer") {
                    Keychain.save(kind.accessAccount, consoleDrafts[kind.accessAccount] ?? "")
                    Keychain.save(kind.secretAccount, consoleDrafts[kind.secretAccount] ?? "")
                    consoleDrafts[kind.accessAccount] = nil
                    consoleDrafts[kind.secretAccount] = nil
                    consoleRefresh += 1
                }
                .disabled((consoleDrafts[kind.accessAccount] ?? "").isEmpty || (consoleDrafts[kind.secretAccount] ?? "").isEmpty)
            }
        }
    }

    private func draft(_ key: String) -> Binding<String> {
        Binding(get: { consoleDrafts[key] ?? "" }, set: { consoleDrafts[key] = $0 })
    }

    private func status(_ ok: Bool, ok okText: String, ko: String) -> some View {
        Label {
            Text(ok ? okText : ko).zfont(11.5)
        } icon: {
            Image(systemName: ok ? "checkmark.circle.fill" : "xmark.circle.fill").foregroundStyle(ok ? .green : .red)
        }
    }
}

// MARK: About

struct AboutView: View {
    @EnvironmentObject var zoom: Zoom
    @Environment(\.dismiss) private var dismiss

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.0"
    }

    var body: some View {
        let z = zoom.factor
        VStack(spacing: 10 * z) {
            Image(nsImage: appIconImage()).resizable().frame(width: 96 * z, height: 96 * z)
            Text("NASLab \(version)").zfont(18, weight: .semibold)
            Text("Écrire, vérifier, tester et déployer des plugins NASL personnalisés pour Nessus.")
                .zfont(12.5).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            Text("par blckdvc").zfont(12).foregroundStyle(.secondary)
            Text("Libre et open source — si le cœur vous en dit, offrez-moi quelques tokens :")
                .zfont(12).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).padding(.top, 6 * z)
            Button {
                if let url = URL(string: "https://paypal.me/lbenh") { NSWorkspace.shared.open(url) }
            } label: {
                if let url = Bundle.main.url(forResource: "buy-me-tokens", withExtension: "png"), let img = NSImage(contentsOf: url) {
                    Image(nsImage: img).resizable().frame(width: 179 * z, height: 40 * z)
                } else {
                    Text(verbatim: "Buy me tokens")
                }
            }
            .buttonStyle(.plain)
            Text("Inclut Sparkle, sous sa propre licence. NASLab est un outil indépendant ; Nessus et NASL appartiennent à leur éditeur.")
                .zfont(10.5).foregroundStyle(.tertiary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true).padding(.top, 4 * z)
            Button("OK") { dismiss() }.keyboardShortcut(.defaultAction).padding(.top, 4 * z)
        }
        .padding(24 * z)
        .frame(width: 360 * z)
    }
}
