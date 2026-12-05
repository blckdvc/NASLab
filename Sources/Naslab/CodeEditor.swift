import SwiftUI
import AppKit

/// NASL source editor: syntax colours, line numbers, markers on lines with problems.
struct CodeEditor: NSViewRepresentable {
    @Binding var text: String
    var fontSize: CGFloat
    var kind: FileKind = .nasl
    var issues: [LintIssue]
    var jump: JumpRequest?
    var onChange: () -> Void
    var onWord: (String?) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> EditorContainer {
        let scroll = NSTextView.scrollableTextView()
        let tv = scroll.documentView as! NSTextView
        tv.delegate = context.coordinator
        tv.isRichText = false
        tv.allowsUndo = true
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.isContinuousSpellCheckingEnabled = false
        tv.isGrammarCheckingEnabled = false
        tv.usesFindBar = true
        tv.isIncrementalSearchingEnabled = true
        tv.textContainerInset = NSSize(width: 6, height: 8)
        tv.backgroundColor = .textBackgroundColor
        tv.isHorizontallyResizable = true
        tv.textContainer?.widthTracksTextView = false
        tv.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        scroll.hasHorizontalScroller = true
        _ = tv.layoutManager  // stay on TextKit 1 for the line-number ruler

        let ruler = LineRuler(textView: tv, scrollView: scroll)
        context.coordinator.textView = tv
        context.coordinator.ruler = ruler

        tv.string = text
        context.coordinator.kind = kind
        context.coordinator.apply(fontSize: fontSize)
        return EditorContainer(scroll: scroll, ruler: ruler)
    }

    func updateNSView(_ container: EditorContainer, context: Context) {
        let c = context.coordinator
        c.parent = self
        guard let tv = c.textView else { return }
        if tv.string != text {
            c.kind = kind
            tv.string = text
            tv.undoManager?.removeAllActions()
            c.highlight()
            tv.scrollToBeginningOfDocument(nil)
        }
        if c.fontSize != fontSize { c.apply(fontSize: fontSize) }
        var marks: [Int: Severity] = [:]
        for i in issues { marks[i.line] = max(marks[i.line] ?? .info, i.severity) }
        if c.ruler?.marks != marks {
            c.ruler?.marks = marks
            c.ruler?.needsDisplay = true
        }
        if let jump, jump.token != c.lastJump {
            c.lastJump = jump.token
            c.go(toLine: jump.line)
        }
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: CodeEditor
        weak var textView: NSTextView?
        weak var ruler: LineRuler?
        var fontSize: CGFloat = 0
        var kind: FileKind = .nasl
        var lastJump: UUID?
        private var pending: DispatchWorkItem?

        init(_ parent: CodeEditor) { self.parent = parent }

        func apply(fontSize size: CGFloat) {
            fontSize = size
            guard let tv = textView else { return }
            tv.font = NSFont.monospacedSystemFont(ofSize: size, weight: .regular)
            ruler?.fontSize = size
            ruler?.thickness = max(34, size * 3.4)
            highlight()
            ruler?.needsDisplay = true
        }

        func textDidChange(_ notification: Notification) {
            guard let tv = textView else { return }
            parent.text = tv.string
            if tv.textStorage?.length ?? 0 > 120_000 {
                // Large files are recoloured once typing pauses.
                pending?.cancel()
                let work = DispatchWorkItem { [weak self] in self?.highlight() }
                pending = work
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4, execute: work)
            } else {
                highlight()
            }
            parent.onChange()
            ruler?.needsDisplay = true
        }

        func textViewDidChangeSelection(_ notification: Notification) {
            guard let tv = textView else { return }
            let s = tv.string as NSString
            let loc = min(tv.selectedRange().location, s.length)
            func isWord(_ c: unichar) -> Bool {
                (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95 || (c >= 48 && c <= 57)
            }
            var a = loc, b = loc
            while a > 0 && isWord(s.character(at: a - 1)) { a -= 1 }
            while b < s.length && isWord(s.character(at: b)) { b += 1 }
            let word = b > a ? s.substring(with: NSRange(location: a, length: b - a)) : nil
            DispatchQueue.main.async { self.parent.onWord(word) }
        }

        /// Two spaces instead of a tab, and keep the indentation on a new line.
        func textView(_ tv: NSTextView, doCommandBy selector: Selector) -> Bool {
            if selector == #selector(NSResponder.insertTab(_:)) {
                tv.insertText("  ", replacementRange: tv.selectedRange())
                return true
            }
            if selector == #selector(NSResponder.insertNewline(_:)) {
                let s = tv.string as NSString
                let lineRange = s.lineRange(for: NSRange(location: tv.selectedRange().location, length: 0))
                let line = s.substring(with: lineRange)
                let indent = String(line.prefix { $0 == " " || $0 == "\t" })
                tv.insertText("\n" + indent, replacementRange: tv.selectedRange())
                return true
            }
            return false
        }

        func go(toLine line: Int) {
            guard let tv = textView else { return }
            let s = tv.string as NSString
            var current = 1
            var loc = 0
            while current < line && loc < s.length {
                loc = NSMaxRange(s.lineRange(for: NSRange(location: loc, length: 0)))
                current += 1
            }
            let range = s.lineRange(for: NSRange(location: min(loc, s.length), length: 0))
            tv.setSelectedRange(NSRange(location: range.location, length: 0))
            tv.scrollRangeToVisible(range)
            tv.showFindIndicator(for: NSRange(location: range.location, length: max(0, range.length - 1)))
            tv.window?.makeFirstResponder(tv)
        }

        func highlight() {
            guard let tv = textView, let storage = tv.textStorage else { return }
            let full = NSRange(location: 0, length: storage.length)
            let font = NSFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
            let bold = NSFont.monospacedSystemFont(ofSize: fontSize, weight: .semibold)
            storage.beginEditing()
            storage.setAttributes([.font: font, .foregroundColor: NSColor.textColor], range: full)
            if kind == .audit {
                for span in Audit.parse(storage.string, spans: true).spans where NSMaxRange(span.range) <= storage.length {
                    let color: NSColor
                    switch span.kind {
                    case .comment: color = .secondaryLabelColor
                    case .tag: color = .systemPink
                    case .key: color = .systemTeal
                    case .string: color = .systemRed
                    case .constant: color = .systemPurple
                    case .number: color = .systemOrange
                    }
                    storage.addAttribute(.foregroundColor, value: color, range: span.range)
                    if span.kind == .tag { storage.addAttribute(.font, value: bold, range: span.range) }
                }
                storage.endEditing()
                return
            }
            for tok in Nasl.tokenize(storage.string) {
                var color: NSColor?
                var f: NSFont?
                switch tok.kind {
                case .comment: color = .secondaryLabelColor
                case .string: color = .systemRed
                case .number: color = .systemOrange
                case .keyword: color = .systemPink; f = bold
                case .identifier:
                    if Nasl.constants.contains(tok.text) || tok.text.hasPrefix("ACT_")
                        || tok.text.hasPrefix("SECURITY_") || tok.text.hasPrefix("AUDIT_") || tok.text.hasPrefix("HKEY_") {
                        color = .systemPurple
                    } else if tok.text.hasPrefix("script_") {
                        color = .systemTeal
                    } else if Help.byName[tok.text] != nil {
                        color = .systemBlue
                    }
                default: break
                }
                if let color { storage.addAttribute(.foregroundColor, value: color, range: tok.range) }
                if let f { storage.addAttribute(.font, value: f, range: tok.range) }
            }
            storage.endEditing()
        }
    }
}

/// Lays out the line-number gutter to the left of the scrolling text.
final class EditorContainer: NSView {
    let scroll: NSScrollView
    let ruler: LineRuler

    init(scroll: NSScrollView, ruler: LineRuler) {
        self.scroll = scroll
        self.ruler = ruler
        super.init(frame: .zero)
        addSubview(scroll)
        addSubview(ruler)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let w = ruler.thickness
        ruler.frame = NSRect(x: 0, y: 0, width: w, height: bounds.height)
        scroll.frame = NSRect(x: w, y: 0, width: max(0, bounds.width - w), height: bounds.height)
    }
}

final class LineRuler: NSView {
    var marks: [Int: Severity] = [:]
    var fontSize: CGFloat = 12
    var thickness: CGFloat = 40 { didSet { superview?.needsLayout = true } }
    private weak var textView: NSTextView?
    private weak var scrollView: NSScrollView?

    override var isFlipped: Bool { true }

    init(textView: NSTextView, scrollView: NSScrollView) {
        self.textView = textView
        self.scrollView = scrollView
        super.init(frame: .zero)
        clipsToBounds = true
        scrollView.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(refresh),
                                               name: NSView.boundsDidChangeNotification,
                                               object: scrollView.contentView)
    }

    required init?(coder: NSCoder) { fatalError() }

    @objc private func refresh() { needsDisplay = true }

    override func draw(_ dirtyRect: NSRect) {
        guard let tv = textView, let lm = tv.layoutManager, let tc = tv.textContainer else { return }
        NSColor.windowBackgroundColor.setFill()
        bounds.fill()

        let s = tv.string as NSString
        let visible = lm.glyphRange(forBoundingRect: tv.visibleRect, in: tc)
        let firstChar = lm.characterIndexForGlyph(at: visible.location)
        var line = 1
        var idx = 0
        while idx < firstChar {
            idx = NSMaxRange(s.lineRange(for: NSRange(location: idx, length: 0)))
            line += 1
        }
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: fontSize * 0.85, weight: .regular),
            .foregroundColor: NSColor.tertiaryLabelColor
        ]
        let inset = tv.textContainerInset.height
        let end = NSMaxRange(lm.characterRange(forGlyphRange: visible, actualGlyphRange: nil))

        func draw(_ number: Int, at y: CGFloat, height: CGFloat) {
            if let sev = marks[number] {
                let color: NSColor = sev == .error ? .systemRed : (sev == .warning ? .systemOrange : .systemBlue)
                color.withAlphaComponent(0.85).setFill()
                let d = fontSize * 0.5
                NSBezierPath(ovalIn: NSRect(x: 4, y: y + (height - d) / 2, width: d, height: d)).fill()
            }
            let label = "\(number)" as NSString
            let size = label.size(withAttributes: attrs)
            label.draw(at: NSPoint(x: thickness - size.width - 6, y: y + (height - size.height) / 2), withAttributes: attrs)
        }

        while idx <= s.length {
            let lineRange = s.lineRange(for: NSRange(location: idx, length: 0))
            let glyphs = lm.glyphRange(forCharacterRange: NSRange(location: lineRange.location, length: max(lineRange.length, 0)), actualCharacterRange: nil)
            var r: NSRect
            if idx == s.length {
                r = lm.extraLineFragmentRect
                if r.height == 0 { break }
            } else {
                r = lm.lineFragmentRect(forGlyphAt: glyphs.location, effectiveRange: nil)
            }
            let y = r.minY + inset - tv.visibleRect.minY
            draw(line, at: y, height: r.height)
            if idx >= end || lineRange.length == 0 { break }
            idx = NSMaxRange(lineRange)
            line += 1
        }
    }
}
