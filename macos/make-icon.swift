import AppKit
import CoreGraphics

guard CommandLine.arguments.count > 1 else {
    fputs("Usage: make-icon.swift <output-1024.png>\n", stderr)
    exit(1)
}

let outputPath = CommandLine.arguments[1]
let size = 1024
let colorSpace = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(
    data: nil,
    width: size,
    height: size,
    bitsPerComponent: 8,
    bytesPerRow: 0,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
) else {
    exit(1)
}

let s = CGFloat(size)
let inset: CGFloat = s * 0.085
let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
let radius: CGFloat = rect.width * 0.225

// Clip to macOS squircle-like rounded rect
let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
ctx.saveGState()
ctx.addPath(bgPath)
ctx.clip()

// Deep obsidian vertical gradient
let bgColors = [
    CGColor(red: 0.09, green: 0.11, blue: 0.15, alpha: 1.0),
    CGColor(red: 0.04, green: 0.05, blue: 0.07, alpha: 1.0)
] as CFArray
if let grad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 1.0]) {
    ctx.drawLinearGradient(grad, start: CGPoint(x: s / 2, y: rect.maxY), end: CGPoint(x: s / 2, y: rect.minY), options: [])
}

// Soft ambient emerald + blue glows
let glowBlue = [
    CGColor(red: 0.41, green: 0.66, blue: 1.0, alpha: 0.22),
    CGColor(red: 0.41, green: 0.66, blue: 1.0, alpha: 0.0)
] as CFArray
if let g = CGGradient(colorsSpace: colorSpace, colors: glowBlue, locations: [0.0, 1.0]) {
    ctx.drawRadialGradient(g, startCenter: CGPoint(x: s * 0.34, y: s * 0.68), startRadius: 10, endCenter: CGPoint(x: s * 0.34, y: s * 0.68), endRadius: s * 0.44, options: [])
}

let glowMint = [
    CGColor(red: 0.24, green: 0.84, blue: 0.55, alpha: 0.20),
    CGColor(red: 0.24, green: 0.84, blue: 0.55, alpha: 0.0)
] as CFArray
if let g = CGGradient(colorsSpace: colorSpace, colors: glowMint, locations: [0.0, 1.0]) {
    ctx.drawRadialGradient(g, startCenter: CGPoint(x: s * 0.68, y: s * 0.34), startRadius: 10, endCenter: CGPoint(x: s * 0.68, y: s * 0.34), endRadius: s * 0.42, options: [])
}

// Center radar / globe geometry
let center = CGPoint(x: s / 2, y: s / 2)
let outerR = s * 0.275

// Concentric subtle rings
for (factor, alpha) in [(1.0, 0.26), (0.68, 0.22), (0.36, 0.28)] as [(CGFloat, CGFloat)] {
    let r = outerR * factor
    ctx.setStrokeColor(CGColor(red: 0.82, green: 0.88, blue: 0.96, alpha: alpha))
    ctx.setLineWidth(factor == 1.0 ? 8 : 5)
    ctx.strokeEllipse(in: CGRect(x: center.x - r, y: center.y - r, width: r * 2, height: r * 2))
}

// Dashed orbit ring
ctx.saveGState()
ctx.setStrokeColor(CGColor(red: 0.41, green: 0.66, blue: 1.0, alpha: 0.72))
ctx.setLineWidth(6)
ctx.setLineDash(phase: 0, lengths: [18, 16])
let orbitR = outerR * 0.84
ctx.strokeEllipse(in: CGRect(x: center.x - orbitR, y: center.y - orbitR, width: orbitR * 2, height: orbitR * 2))
ctx.restoreGState()

// Meridian & Equator arcs
ctx.setStrokeColor(CGColor(red: 0.85, green: 0.90, blue: 0.98, alpha: 0.20))
ctx.setLineWidth(4.5)
ctx.strokeEllipse(in: CGRect(x: center.x - outerR * 0.52, y: center.y - outerR, width: outerR * 1.04, height: outerR * 2))
ctx.move(to: CGPoint(x: center.x - outerR, y: center.y))
ctx.addLine(to: CGPoint(x: center.x + outerR, y: center.y))
ctx.strokePath()

// Three route nodes connected smoothly (entry -> hub -> exit)
let p1 = CGPoint(x: center.x - outerR * 0.64, y: center.y + outerR * 0.26)
let p2 = CGPoint(x: center.x, y: center.y)
let p3 = CGPoint(x: center.x + outerR * 0.64, y: center.y - outerR * 0.26)

ctx.setStrokeColor(CGColor(red: 0.24, green: 0.84, blue: 0.55, alpha: 0.85))
ctx.setLineWidth(8)
ctx.setLineCap(.round)
ctx.move(to: p1)
ctx.addLine(to: p2)
ctx.addLine(to: p3)
ctx.strokePath()

func drawDot(_ pt: CGPoint, radius: CGFloat, color: CGColor, halo: CGColor) {
    ctx.setFillColor(halo)
    ctx.fillEllipse(in: CGRect(x: pt.x - radius * 1.9, y: pt.y - radius * 1.9, width: radius * 3.8, height: radius * 3.8))
    ctx.setFillColor(color)
    ctx.fillEllipse(in: CGRect(x: pt.x - radius, y: pt.y - radius, width: radius * 2, height: radius * 2))
}

drawDot(p1, radius: 18, color: CGColor(red: 0.41, green: 0.66, blue: 1.0, alpha: 1.0), halo: CGColor(red: 0.41, green: 0.66, blue: 1.0, alpha: 0.26))
drawDot(p2, radius: 22, color: CGColor(red: 0.95, green: 0.97, blue: 1.0, alpha: 1.0), halo: CGColor(red: 0.95, green: 0.97, blue: 1.0, alpha: 0.22))
drawDot(p3, radius: 20, color: CGColor(red: 0.24, green: 0.84, blue: 0.55, alpha: 1.0), halo: CGColor(red: 0.24, green: 0.84, blue: 0.55, alpha: 0.30))

ctx.restoreGState()

// Crisp outer hairline stroke
ctx.addPath(bgPath)
ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.14))
ctx.setLineWidth(4)
ctx.strokePath()

guard let cgImage = ctx.makeImage() else { exit(1) }
let rep = NSBitmapImageRep(cgImage: cgImage)
guard let pngData = rep.representation(using: .png, properties: [:]) else { exit(1) }
try pngData.write(to: URL(fileURLWithPath: outputPath))
