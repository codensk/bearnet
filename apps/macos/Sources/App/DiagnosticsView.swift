import AppKit
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

enum DiagnosticsReport {
    static func render(tunnel: SystemExtensionState, filter: SystemExtensionState,
                       vpn: NEVPNStatus, metrics: TunnelStatus?) -> String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "—"
        var lines = [
            "BearNet \(version) (\(build))",
            "macOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "Туннель: \(tunnel.title)",
            "Сетевой фильтр: \(filter.title)",
            "Состояние VPN (NEVPNStatus): \(vpn.rawValue)"
        ]
        if let status = metrics {
            lines.append("Транспорт: \(status.transport?.rawValue ?? "—")")
            if let latency = status.pingNanoseconds {
                lines.append("Пинг сервера: \(Double(latency) / 1_000_000) мс")
            }
            lines.append("Получено байт: \(status.bytesIn)")
            lines.append("Отправлено байт: \(status.bytesOut)")
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

struct DiagnosticsView: View {
    let connection: ConnectionController
    let activator: SystemExtensionActivator
    @Environment(\.dismiss) private var dismiss
    @State private var saveFailed = false

    private var report: String {
        DiagnosticsReport.render(tunnel: activator.state(for: .tunnel), filter: activator.state(for: .guardFilter),
                                 vpn: connection.status, metrics: connection.tunnelStatus)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Диагностика").font(.title2.weight(.semibold))
            ScrollView {
                Text(report)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(minHeight: 158)
            if saveFailed { Text("Не удалось сохранить отчёт.").foregroundStyle(.secondary) }
            HStack {
                Spacer()
                Button("Готово") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Сохранить…", action: save).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 480)
    }

    private func save() {
        let contents = Data(report.utf8)
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "BearNet-diagnostics.txt"
        panel.allowedContentTypes = [.plainText]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            do {
                try contents.write(to: url, options: .atomic)
                saveFailed = false
            } catch {
                saveFailed = true
            }
        }
    }
}
