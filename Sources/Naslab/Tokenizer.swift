import Foundation

enum TokenKind {
    case comment, string, number, identifier, keyword, op, punct
}

struct Token {
    let kind: TokenKind
    let text: String
    let range: NSRange
    let line: Int
    var unterminated = false
}

enum Nasl {
    static let keywords: Set<String> = [
        "if", "else", "for", "foreach", "while", "repeat", "until", "function", "return",
        "local_var", "global_var", "include", "import", "break", "continue", "exit", "x",
        "namespace", "object", "var", "public", "private", "switch", "case", "default"
    ]
    static let constants: Set<String> = ["TRUE", "FALSE", "NULL"]
    static let categories: [String] = [
        "ACT_INIT", "ACT_SCANNER", "ACT_SETTINGS", "ACT_GATHER_INFO", "ACT_ATTACK",
        "ACT_MIXED_ATTACK", "ACT_DESTRUCTIVE_ATTACK", "ACT_DENIAL", "ACT_KILL_HOST",
        "ACT_FLOOD", "ACT_END", "ACT_END2"
    ]

    /// Splits NASL source into tokens. Never fails: malformed input yields flagged tokens.
    static func tokenize(_ source: String) -> [Token] {
        let s = source as NSString
        let n = s.length
        var tokens: [Token] = []
        var i = 0
        var line = 1

        func ch(_ k: Int) -> unichar { k < n ? s.character(at: k) : 0 }
        let nl: unichar = 10, hash: unichar = 35, dq: unichar = 34, sq: unichar = 39, bs: unichar = 92

        func isIdentStart(_ c: unichar) -> Bool {
            (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 95
        }
        func isDigit(_ c: unichar) -> Bool { c >= 48 && c <= 57 }
        let opChars = Set("=!<>+-*/%&|^~".utf16)
        let punctChars = Set("(){}[];,:.@".utf16)

        while i < n {
            let c = ch(i)
            if c == nl { line += 1; i += 1; continue }
            if c == 32 || c == 9 || c == 13 { i += 1; continue }

            if c == hash {
                var j = i
                while j < n && ch(j) != nl { j += 1 }
                let r = NSRange(location: i, length: j - i)
                tokens.append(Token(kind: .comment, text: s.substring(with: r), range: r, line: line))
                i = j
                continue
            }

            if c == dq || c == sq {
                let startLine = line
                var j = i + 1
                var closed = false
                while j < n {
                    let d = ch(j)
                    if d == nl { line += 1 }
                    if c == sq && d == bs { j += 2; continue }
                    if d == c { closed = true; j += 1; break }
                    j += 1
                }
                j = min(j, n)
                let r = NSRange(location: i, length: j - i)
                tokens.append(Token(kind: .string, text: s.substring(with: r), range: r,
                                    line: startLine, unterminated: !closed))
                i = j
                continue
            }

            if isDigit(c) {
                var j = i + 1
                while j < n && (isDigit(ch(j)) || isIdentStart(ch(j))) { j += 1 }
                let r = NSRange(location: i, length: j - i)
                tokens.append(Token(kind: .number, text: s.substring(with: r), range: r, line: line))
                i = j
                continue
            }

            if isIdentStart(c) {
                var j = i + 1
                while j < n && (isIdentStart(ch(j)) || isDigit(ch(j))) { j += 1 }
                let r = NSRange(location: i, length: j - i)
                let text = s.substring(with: r)
                tokens.append(Token(kind: keywords.contains(text) ? .keyword : .identifier,
                                    text: text, range: r, line: line))
                i = j
                continue
            }

            if opChars.contains(c) {
                var j = i + 1
                while j < n && opChars.contains(ch(j)) && j - i < 4 { j += 1 }
                let r = NSRange(location: i, length: j - i)
                tokens.append(Token(kind: .op, text: s.substring(with: r), range: r, line: line))
                i = j
                continue
            }

            if punctChars.contains(c) {
                let r = NSRange(location: i, length: 1)
                tokens.append(Token(kind: .punct, text: s.substring(with: r), range: r, line: line))
                i += 1
                continue
            }

            i += 1
        }
        return tokens
    }
}
