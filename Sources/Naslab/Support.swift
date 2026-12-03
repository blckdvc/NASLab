import SwiftUI

/// Localized string: keys are the French texts used in code.
func L(_ key: String) -> String {
    NSLocalizedString(key, comment: "")
}

func L(_ key: String, _ args: CVarArg...) -> String {
    String(format: NSLocalizedString(key, comment: ""), arguments: args)
}

enum Demo {
    static let enabled = UserDefaults.standard.bool(forKey: "demoData")
    /// idle, running, done, failed
    static let stage = UserDefaults.standard.string(forKey: "demoStage") ?? "idle"
}

/// Interface zoom, stored and applied to every size in the UI.
final class Zoom: ObservableObject {
    static let shared = Zoom()
    @Published var factor: Double {
        didSet { UserDefaults.standard.set(factor, forKey: "zoomFactor") }
    }

    init() {
        let stored = UserDefaults.standard.double(forKey: "zoomFactor")
        factor = stored == 0 ? 1 : min(2, max(0.7, stored))
    }

    func zoomIn() { factor = min(2, ((factor + 0.1) * 10).rounded() / 10) }
    func zoomOut() { factor = max(0.7, ((factor - 0.1) * 10).rounded() / 10) }
    func reset() { factor = 1 }
}

extension View {
    func zfont(_ size: CGFloat, weight: Font.Weight = .regular, design: Font.Design = .default) -> some View {
        modifier(ZoomedFont(size: size, weight: weight, design: design))
    }
}

struct ZoomedFont: ViewModifier {
    @EnvironmentObject var zoom: Zoom
    let size: CGFloat
    let weight: Font.Weight
    let design: Font.Design
    func body(content: Content) -> some View {
        content.font(.system(size: size * zoom.factor, weight: weight, design: design))
    }
}

func appIconImage() -> NSImage {
    if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
       let img = NSImage(contentsOf: url) {
        return img
    }
    return NSApp.applicationIconImage
}

func menuBarIcon() -> NSImage {
    let src = appIconImage()
    let img = NSImage(size: NSSize(width: 18, height: 18))
    img.lockFocus()
    src.draw(in: NSRect(x: 0, y: 0, width: 18, height: 18))
    img.unlockFocus()
    return img
}

func formatBytes(_ n: Int) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file)
}

func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
