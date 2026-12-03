// Prints the CGWindowID of the largest on-screen window of an app (default: Naslab), optionally matching a title.
import CoreGraphics
import Foundation
let owner = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "Naslab"
let pick = CommandLine.arguments.count > 2 ? CommandLine.arguments[2] : "largest"
let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
var wins: [(Int, Double)] = []
for w in list where (w[kCGWindowOwnerName as String] as? String) == owner && (w[kCGWindowLayer as String] as? Int) == 0 {
    let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
    wins.append((w[kCGWindowNumber as String] as? Int ?? 0, (b["Width"] ?? 0) * (b["Height"] ?? 0)))
}
wins.sort { $0.1 > $1.1 }
if let w = (pick == "smallest" ? wins.last : wins.first) { print(w.0) }
