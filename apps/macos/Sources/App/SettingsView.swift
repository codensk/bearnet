import ServiceManagement
import SwiftUI

struct SettingsView: View {
    let connection: ConnectionController
    @Environment(\.dismiss) private var dismiss
    @Environment(\.controlActiveState) private var activeState
    @State private var loginStatus = SMAppService.mainApp.status
    @State private var loginError = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Настройки").font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Toggle("Запускать BearNet при входе в macOS", isOn: Binding(
                get: { loginStatus == .enabled || loginStatus == .requiresApproval },
                set: setLaunchAtLogin
            ))
            if loginStatus == .requiresApproval {
                Button("Разрешить автозапуск в системных настройках") {
                    SMAppService.openSystemSettingsLoginItems()
                }
            }
            if loginError {
                Text("Не удалось изменить автозапуск. Проверьте «Объекты входа» в macOS.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Divider()
            RoutingSettingsView(isConnected: connection.active || connection.busy || connection.guarded)
            Button("Готово") { dismiss() }
                .keyboardShortcut(.cancelAction)
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(24)
        .frame(width: 530)
        .onChange(of: activeState) { loginStatus = SMAppService.mainApp.status }
    }

    private func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            loginError = false
        } catch {
            loginError = true
        }
        loginStatus = SMAppService.mainApp.status
    }
}
