// Draws the NASLab icon (1024 px PNG): a flask holding a pair of braces.
// Usage: swift tools/make-icon.swift <output.png>
import AppKit

let size: CGFloat = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size),
                           bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                           colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext

// macOS proportions: 824 px rounded square on a 1024 canvas, with a drop shadow.
let plate = CGRect(x: 100, y: 100, width: 824, height: 824)
let platePath = CGPath(roundedRect: plate, cornerWidth: 185, cornerHeight: 185, transform: nil)

ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
ctx.addPath(platePath)
ctx.setFillColor(NSColor.black.cgColor)
ctx.fillPath()
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(platePath)
ctx.clip()
let bg = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                    colors: [NSColor(red: 0.07, green: 0.16, blue: 0.24, alpha: 1).cgColor,
                             NSColor(red: 0.03, green: 0.08, blue: 0.14, alpha: 1).cgColor] as CFArray,
                    locations: [0, 1])!
ctx.drawLinearGradient(bg, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
ctx.restoreGState()

// Flask outline
let flask = CGMutablePath()
flask.move(to: CGPoint(x: 432, y: 770))
flask.addLine(to: CGPoint(x: 432, y: 600))
flask.addLine(to: CGPoint(x: 272, y: 330))
flask.addQuadCurve(to: CGPoint(x: 330, y: 232), control: CGPoint(x: 232, y: 232))
flask.addLine(to: CGPoint(x: 694, y: 232))
flask.addQuadCurve(to: CGPoint(x: 752, y: 330), control: CGPoint(x: 792, y: 232))
flask.addLine(to: CGPoint(x: 592, y: 600))
flask.addLine(to: CGPoint(x: 592, y: 770))

// Liquid
ctx.saveGState()
ctx.addPath(flask)
ctx.closePath()
ctx.clip()
let liquid = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                        colors: [NSColor(red: 0.10, green: 0.86, blue: 0.72, alpha: 1).cgColor,
                                 NSColor(red: 0.05, green: 0.55, blue: 0.85, alpha: 1).cgColor] as CFArray,
                        locations: [0, 1])!
ctx.clip(to: CGRect(x: 0, y: 0, width: 1024, height: 500))
ctx.drawLinearGradient(liquid, start: CGPoint(x: 300, y: 500), end: CGPoint(x: 740, y: 232), options: [])
ctx.restoreGState()

ctx.setStrokeColor(NSColor.white.cgColor)
ctx.setLineWidth(38)
ctx.setLineJoin(.round)
ctx.setLineCap(.round)
ctx.addPath(flask)
ctx.strokePath()
ctx.move(to: CGPoint(x: 392, y: 780))
ctx.addLine(to: CGPoint(x: 632, y: 780))
ctx.strokePath()

// Braces in the liquid
let text = NSAttributedString(string: "{ }", attributes: [
    .font: NSFont.monospacedSystemFont(ofSize: 200, weight: .heavy),
    .foregroundColor: NSColor(red: 0.03, green: 0.10, blue: 0.16, alpha: 1)
])
let ts = text.size()
text.draw(at: CGPoint(x: 512 - ts.width / 2, y: 258))

// Bubbles
ctx.setFillColor(NSColor.white.withAlphaComponent(0.9).cgColor)
ctx.fillEllipse(in: CGRect(x: 478, y: 560, width: 44, height: 44))
ctx.fillEllipse(in: CGRect(x: 530, y: 650, width: 30, height: 30))

NSGraphicsContext.current = nil
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon.png"
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
