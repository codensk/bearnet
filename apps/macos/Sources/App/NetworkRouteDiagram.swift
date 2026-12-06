import SwiftUI

private func nodeSymbol(_ symbol: String, at point: CGPoint, in context: GraphicsContext, tint: Color) {
    let bounds = CGRect(x: point.x - 19, y: point.y - 19, width: 38, height: 38)
    let tile = Path(roundedRect: bounds, cornerRadius: 10)
    context.fill(tile, with: .color(BearNetPalette.raised))
    context.stroke(tile, with: .color(BearNetPalette.line), lineWidth: 1)
    context.draw(
        Text(Image(systemName: symbol)).font(.system(size: 15, weight: .medium)).foregroundStyle(tint),
        at: point
    )
}

private func nodeLabel(_ title: String, at point: CGPoint, in context: GraphicsContext, anchor: UnitPoint = .center) {
    context.draw(
        Text(title).font(.system(size: 11, weight: .medium)).foregroundStyle(BearNetPalette.secondary),
        at: point,
        anchor: anchor
    )
}

struct NetworkRouteDiagram: View {
    let tunnel: SystemExtensionState
    let filter: SystemExtensionState
    let blocked: Bool
    var connecting = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if connecting && !reduceMotion {
                TimelineView(.animation(minimumInterval: 1.0 / 30)) { tick in
                    let cycle = tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.45) / 1.45
                    diagram(signal: cycle)
                }
            } else {
                diagram(signal: connecting ? 0.58 : nil)
            }
        }
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    private func diagram(signal: Double?) -> some View {
        Canvas { context, size in
            let midY = size.height / 2
            let mac = CGPoint(x: 42, y: midY)
            let junction = CGPoint(x: 136, y: midY)
            let tunnelNode = CGPoint(x: 226, y: midY - 35)
            let filterNode = CGPoint(x: 226, y: midY + 35)

            let lead = Path {
                $0.move(to: mac)
                $0.addLine(to: junction)
            }
            context.stroke(lead, with: .color(BearNetPalette.muted.opacity(0.5)), lineWidth: 1)

            branch(from: junction, to: tunnelNode, label: "Туннель", active: tunnel == .active, in: context)
            branch(from: junction, to: filterNode, label: "Фильтр", active: filter == .active, in: context)

            if let signal {
                let route = Path {
                    $0.move(to: CGPoint(x: mac.x + 19, y: mac.y))
                    $0.addLine(to: junction)
                    addBranch(from: junction, to: tunnelNode, to: &$0)
                }
                let wave = route.trimmedPath(from: max(0, signal - 0.19), to: signal)
                let tint = BearNetPalette.accent.opacity(min(1, signal * 9, (1 - signal) * 9))
                context.stroke(wave, with: .color(tint), style: StrokeStyle(lineWidth: 2, lineCap: .round))
            }

            nodeSymbol("laptopcomputer", at: mac, in: context, tint: BearNetPalette.primary)
            nodeLabel("Этот Mac", at: CGPoint(x: mac.x, y: mac.y + 34), in: context)

            if blocked && !connecting {
                nodeSymbol("lock.fill", at: junction, in: context, tint: BearNetPalette.secondary)
            } else {
                let center = Path(ellipseIn: CGRect(x: junction.x - 3, y: midY - 3, width: 6, height: 6))
                context.fill(center, with: .color(BearNetPalette.muted))
            }
        }
    }

    private func branch(from start: CGPoint, to end: CGPoint, label: String, active: Bool, in context: GraphicsContext) {
        let path = Path {
            $0.move(to: start)
            addBranch(from: start, to: end, to: &$0)
        }
        let tint = active && !blocked ? BearNetPalette.accent : BearNetPalette.muted
        context.stroke(path, with: .color(tint.opacity(0.5)),
                       style: StrokeStyle(lineWidth: 1, dash: active ? [] : [3, 5]))
        let ring = Path(ellipseIn: CGRect(x: end.x - 6, y: end.y - 6, width: 12, height: 12))
        context.fill(ring, with: .color(BearNetPalette.surface))
        context.stroke(ring, with: .color(tint), lineWidth: 1)
        nodeLabel(label, at: CGPoint(x: end.x + 16, y: end.y), in: context, anchor: .leading)
    }

    private func addBranch(from start: CGPoint, to end: CGPoint, to path: inout Path) {
        path.addCurve(to: end, control1: CGPoint(x: start.x + 40, y: start.y),
                      control2: CGPoint(x: end.x - 40, y: end.y))
    }
}

struct ConnectedRouteDiagram: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var startedAt: Date? = .now
    private let duration: TimeInterval = 1.15

    var body: some View {
        Group {
            if let startedAt, !reduceMotion {
                TimelineView(.animation) { tick in
                    let elapsed = min(1, max(0, tick.date.timeIntervalSince(startedAt) / duration))
                    diagram(progress: 1 - (1 - elapsed) * (1 - elapsed))
                }
            } else {
                diagram(progress: 1)
            }
        }
        .task {
            try? await Task.sleep(for: .seconds(duration))
            if !Task.isCancelled { startedAt = nil }
        }
        .accessibilityHidden(true)
        .allowsHitTesting(false)
    }

    private func diagram(progress: Double) -> some View {
        Canvas { context, size in
            let midY = size.height / 2
            let mac = CGPoint(x: 42, y: midY)
            let relay = CGPoint(x: 123, y: midY)
            let globe = CGRect(x: size.width - 184, y: midY - 80, width: 160, height: 160)
            let destination = CGPoint(x: globe.midX + 34, y: globe.midY - 23)

            drawGlobe(in: context, bounds: globe)
            let route = Path { path in
                path.move(to: mac)
                path.addLine(to: CGPoint(x: globe.minX, y: midY))
                path.addQuadCurve(to: destination, control: CGPoint(x: globe.midX - 32, y: globe.midY - 65))
            }
            let accent = BearNetPalette.accent
            let track = StrokeStyle(lineWidth: 1.5, lineCap: .round)
            context.stroke(route, with: .color(accent.opacity(0.25)), style: track)

            let activeRoute = route.trimmedPath(from: 0, to: progress)
            context.stroke(activeRoute, with: .color(accent), style: track)
            if progress > 0, let point = activeRoute.currentPoint {
                let bounds = CGRect(x: point.x - 4, y: point.y - 4, width: 8, height: 8)
                context.fill(Path(ellipseIn: bounds), with: .color(accent))
            }

            nodeSymbol("laptopcomputer", at: mac, in: context, tint: BearNetPalette.primary)
            nodeSymbol("lock.fill", at: relay, in: context, tint: accent)
            nodeLabel("Этот Mac", at: CGPoint(x: mac.x, y: midY + 34), in: context)
            nodeLabel("Туннель", at: CGPoint(x: relay.x, y: midY + 34), in: context)
        }
    }

    private func drawGlobe(in context: GraphicsContext, bounds: CGRect) {
        let outline = Path(ellipseIn: bounds)
        context.fill(outline, with: .color(BearNetPalette.background))
        for inset in [0.23, 0.38] {
            let meridian = Path(ellipseIn: bounds.insetBy(dx: bounds.width * inset, dy: 0))
            context.stroke(meridian, with: .color(BearNetPalette.muted.opacity(0.19)), lineWidth: 1)
        }
        for latitude in [-0.5, 0, 0.5] {
            let halfWidth = bounds.width / 2 * sqrt(1 - latitude * latitude)
            let y = bounds.midY + latitude * bounds.height / 2
            let line = Path {
                $0.move(to: CGPoint(x: bounds.midX - halfWidth, y: y))
                $0.addLine(to: CGPoint(x: bounds.midX + halfWidth, y: y))
            }
            context.stroke(line, with: .color(BearNetPalette.muted.opacity(0.19)), lineWidth: 1)
        }
        // Land geometry from Natural Earth (public domain).
        context.draw(context.resolve(Image("EarthLand")), in: bounds)
        context.stroke(outline, with: .color(BearNetPalette.muted.opacity(0.48)), lineWidth: 1)
    }
}
