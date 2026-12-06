import AppKit
import Combine
import NetworkExtension
import SwiftUI

enum BearNetPalette {
    static let background = Color(red: 0.066, green: 0.078, blue: 0.086)
    static let surface = Color(red: 0.094, green: 0.108, blue: 0.120)
    static let raised = Color(red: 0.131, green: 0.148, blue: 0.164)
    static let primary = Color(red: 0.916, green: 0.933, blue: 0.945)
    static let secondary = Color(red: 0.681, green: 0.723, blue: 0.752)
    static let muted = Color(red: 0.548, green: 0.595, blue: 0.626)
    static let line = primary.opacity(0.10)
    static let accent = Color(.sRGB, red: 31.0 / 255, green: 203.0 / 255, blue: 244.0 / 255)
}

struct ActivationView: View {
    let activator: SystemExtensionActivator
    @Environment(\.controlActiveState) private var controlActiveState
    @State private var showingHelp = false
    @State private var showingProfiles = false
    @State private var showingDiagnostics = false
    @State private var showingSettings = false
    @State private var confirmUnprotected = false
    @State private var didAppear = false
    @State private var connection = ConnectionController()
    @State private var transport: ProfileTransport?
    private let metricsTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var tunnelState: SystemExtensionState { activator.state(for: .tunnel) }
    private var guardState: SystemExtensionState { activator.state(for: .guardFilter) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                header
                routePanel
                connectionControls
                if !activator.allActive {
                    components
                    footer
                }
            }
            .frame(maxWidth: 940)
            .padding(.horizontal, 32)
            .padding(.top, 32)
            .padding(.bottom, 24)
            .frame(maxWidth: .infinity)
        }
        .background(BearNetPalette.background.ignoresSafeArea())
        .foregroundStyle(BearNetPalette.primary)
        .tint(BearNetPalette.accent)
        .onAppear {
            guard !didAppear else { return }
            didAppear = true
            activator.refresh(activateIfNeeded: true)
        }
        .task {
            if activator.availability == .available { await connection.restore() }
            else { connection.reloadProfiles() }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in connection.updateStatus() }
        .onReceive(metricsTimer) { _ in connection.refreshMetrics() }
        .onChange(of: connection.selection) { transport = nil }
        .onOpenURL(perform: connection.importProfile)
        .onChange(of: controlActiveState) { _, state in
            if state == .key { activator.refresh() }
        }
        .confirmationDialog("Выключить VPN и защиту?", isPresented: $confirmUnprotected, titleVisibility: .visible) {
            Button("Выключить защиту", role: .destructive) { Task { await connection.disconnect() } }
        } message: {
            Text("macOS снова сможет отправлять трафик напрямую.")
        }
        .sheet(isPresented: $showingHelp) { helpSheet }
        .sheet(isPresented: $showingDiagnostics) { DiagnosticsView(connection: connection, activator: activator) }
        .sheet(isPresented: $showingSettings) { SettingsView(connection: connection) }
        .sheet(isPresented: $showingProfiles, onDismiss: connection.reloadProfiles) {
            ProfilesView(store: connection.store, connection: connection, protectedProfileID: connection.active ? connection.profileID : nil)
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image("BearNetLogo")
                .resizable()
                .frame(width: 32, height: 32)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .accessibilityHidden(true)
            Text("BearNet")
                .font(.system(size: 20, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()
            Button("Профили", systemImage: "tray.full") { showingProfiles = true }
                .keyboardShortcut("p", modifiers: .command)
            Button("Настройки", systemImage: "gearshape") { showingSettings = true }
                .labelStyle(.iconOnly)
                .help("Настройки")
                .keyboardShortcut(",", modifiers: .command)
            Button("Диагностика", systemImage: "stethoscope") { showingDiagnostics = true }
                .labelStyle(.iconOnly)
                .help("Диагностика")
        }
        .tint(BearNetPalette.primary)
    }

    private var connectionTitle: String {
        switch connection.status {
        case .connected: "VPN подключён"
        case .connecting: "Подключение"
        case .reasserting: connection.tunnelStatus?.engineFailed == true ? "Трафик закрыт" : "Переподключение"
        case .disconnecting: "Отключение"
        default: connection.guarded ? "Трафик закрыт" : "VPN отключён"
        }
    }

    private var routeTitle: String {
        if connection.startupStage == .cancelling { return "Отмена подключения" }
        if connection.starting && connection.status != .connected { return "Подключение" }
        if connection.active || connection.guarded { return connectionTitle }
        if !activator.allActive { return "Подготовка подключения" }
        return connection.selectedProfile == nil ? "Добавьте профиль" : "Готово к подключению"
    }

    private var routeDetail: String {
        if let stage = connection.startupStage, stage == .cancelling || connection.status != .connected {
            return stage.detail
        }
        switch connection.status {
        case .connected:
            let status = connection.tunnelStatus
            let name = status?.transport == .httpsOnly ? "HTTPS" : status?.transport == .udpOnly ? "UDP" : "BearNet"
            if let rtt = status?.pingNanoseconds {
                return "\(name) · пинг \(max(1, rtt / 1_000_000)) мс"
            }
            return "Трафик проходит через туннель \(name)."
        case .connecting: return "Проверяем ключ сервера и настраиваем маршруты."
        case .reasserting:
            return connection.tunnelStatus?.engineFailed == true
                ? "Ошибка туннеля. Отключите VPN и подключитесь снова."
                : "Прямой трафик заблокирован, пока туннель восстанавливает связь."
        case .disconnecting: return "macOS завершает VPN-соединение."
        default: break
        }
        if connection.guarded { return "Подключитесь снова или выключите защиту." }
        if !activator.allActive { return "Разрешите расширения BearNet в настройках macOS." }
        return connection.selectedProfile?.name ?? "Импортируйте файл .bearnet со своего VPN-сервера."
    }

    private var routePanel: some View {
        HStack(spacing: 24) {
            VStack(alignment: .leading, spacing: 12) {
                Text(routeTitle)
                    .foregroundStyle(connection.status == .connected ? BearNetPalette.accent : BearNetPalette.primary)
                    .font(.system(size: 36, weight: .medium))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Text(routeDetail)
                    .font(.system(size: 14))
                    .foregroundStyle(BearNetPalette.secondary)
                    .lineLimit(3)
                    .lineSpacing(3)
                    .monospacedDigit()
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            routeGraphic.frame(width: 344, height: 192)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 20)
        .background(BearNetPalette.surface)
        .clipShape(RoundedRectangle(cornerRadius: 16))
        .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(BearNetPalette.line) }
    }

    @ViewBuilder private var connectionControls: some View {
        if activator.allActive || connection.active || connection.guarded {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .bottom, spacing: 16) {
                    if !connection.profiles.isEmpty {
                        controlColumn("Профиль", width: 224) {
                            Picker("Профиль", selection: $connection.selection) {
                                ForEach(connection.profiles) { profile in
                                    Text(profile.name).lineLimit(1).tag(Optional(profile.id))
                                }
                            }
                        }
                        .disabled(connection.active || connection.busy)
                        controlColumn("Транспорт", width: 144) {
                            Picker("Транспорт", selection: $transport) {
                                Text("Из профиля").tag(nil as ProfileTransport?)
                                Text("Авто").tag(Optional(ProfileTransport.auto))
                                Text("UDP").tag(Optional(ProfileTransport.udpOnly))
                                Text("HTTPS").tag(Optional(ProfileTransport.httpsOnly))
                            }
                        }
                        .disabled(connection.active || connection.busy)
                    } else if !connection.active {
                        Button("Импортировать профиль…") { showingProfiles = true }
                    }
                    Spacer()
                    if !connection.active, !connection.guarded, let profile = connection.selectedProfile {
                        Button("Проверить пинг", systemImage: "waveform.path") {
                            connection.probe(profile, transport: transport)
                        }
                        .disabled(connection.busy || connection.probingProfile != nil)
                    }
                    if connection.starting {
                        Button("Отменить") { Task { await connection.disconnect() } }
                            .disabled(connection.status == .disconnecting || connection.startupStage == .cancelling)
                    } else if connection.active {
                        Button("Отключить") { confirmUnprotected = true }
                            .disabled(connection.status == .disconnecting || connection.busy)
                    } else {
                        if connection.guarded {
                            Button("Выключить защиту") { confirmUnprotected = true }
                                .disabled(connection.busy)
                        }
                        if let profile = connection.selectedProfile {
                            Button {
                                Task { await connection.connect(profile, transport: transport) }
                            } label: {
                                Text(connection.guarded ? "Подключиться снова" : "Подключить")
                                    .foregroundStyle(BearNetPalette.background)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(BearNetPalette.accent)
                            .disabled(connection.busy || !activator.allActive)
                        }
                    }
                }
                .controlSize(.large)
                .tint(BearNetPalette.primary)
                if !connection.active, !connection.starting, let id = connection.selection, let result = connection.probes[id] {
                    Text(result.title)
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(BearNetPalette.secondary)
                }
                if connection.status == .connected, let metrics = connection.tunnelStatus {
                    let received = ByteCountFormatter.string(fromByteCount: Int64(clamping: metrics.bytesIn), countStyle: .binary)
                    let sent = ByteCountFormatter.string(fromByteCount: Int64(clamping: metrics.bytesOut), countStyle: .binary)
                    HStack(spacing: 16) {
                        Text("Получено \(received) · Отправлено \(sent)")
                        if let speed = connection.speed {
                            let receiveRate = ByteCountFormatter.string(fromByteCount: Int64(clamping: speed.received), countStyle: .file)
                            let sendRate = ByteCountFormatter.string(fromByteCount: Int64(clamping: speed.sent), countStyle: .file)
                            Text("↓ \(receiveRate)/с · ↑ \(sendRate)/с")
                                .accessibilityLabel("Приём \(receiveRate) в секунду, отправка \(sendRate) в секунду")
                        }
                        if let started = metrics.connectedAt {
                            Text(started, style: .timer)
                                .accessibilityLabel("Длительность подключения")
                        }
                    }
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(BearNetPalette.secondary)
                    if let quota = metrics.quota {
                        let used = ByteCountFormatter.string(fromByteCount: Int64(clamping: quota.usedBytes), countStyle: .file)
                        Group {
                            if let remaining = quota.remainingBytes, let limit = quota.limitBytes {
                                let left = ByteCountFormatter.string(fromByteCount: Int64(clamping: remaining), countStyle: .file)
                                let total = ByteCountFormatter.string(fromByteCount: Int64(clamping: limit), countStyle: .file)
                                Text("Квота: осталось \(left) из \(total)")
                            } else {
                                Text("Квота без лимита · использовано \(used)")
                            }
                        }
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(BearNetPalette.secondary)
                    }
                }
            }
        }
        if let error = connection.error {
            Label(error, systemImage: "exclamationmark.circle")
                .font(.callout)
                .foregroundStyle(BearNetPalette.secondary)
        }
    }

    private func controlColumn<Control: View>(_ title: String, width: CGFloat, @ViewBuilder control: () -> Control) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.callout.weight(.medium))
                .foregroundStyle(BearNetPalette.secondary)
                .accessibilityHidden(true)
            control().labelsHidden().frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(width: width)
    }

    @ViewBuilder private var routeGraphic: some View {
        if connection.startupStage == .cancelling {
            NetworkRouteDiagram(tunnel: tunnelState, filter: guardState, blocked: connection.guarded)
        } else if connection.status == .connected {
            ConnectedRouteDiagram()
        } else {
            let connecting = connection.starting || connection.status == .connecting ||
                (connection.status == .reasserting && connection.tunnelStatus?.engineFailed != true)
            NetworkRouteDiagram(tunnel: tunnelState, filter: guardState, blocked: connection.guarded,
                                connecting: connecting)
        }
    }

    private var components: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Системные расширения")
                    .font(.system(size: 14, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if activator.availability == .available {
                    Button(action: { activator.refresh() }) {
                        Label("Проверить состояние", systemImage: "arrow.clockwise")
                            .labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Проверить состояние расширений")
                    .disabled(activator.isBusy)
                }
            }
            VStack(spacing: 0) {
                componentRow(.tunnel, name: "Туннель", symbol: "point.topleft.down.to.point.bottomright.curvepath", detail: "Обработка IP-пакетов VPN")
                Rectangle().fill(BearNetPalette.line).frame(height: 1).padding(.leading, 60)
                componentRow(.guardFilter, name: "Сетевой фильтр", symbol: "line.3.horizontal.decrease", detail: "Разрешение на загрузку расширения")
            }
            .background(BearNetPalette.surface, in: RoundedRectangle(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(BearNetPalette.line) }
        }
    }

    private func componentRow(_ component: BearNetExtension, name: String, symbol: String, detail: String) -> some View {
        let state = activator.state(for: component)
        return HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(BearNetPalette.secondary)
                .frame(width: 32, height: 32)
                .background(BearNetPalette.raised, in: RoundedRectangle(cornerRadius: 8))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(name).font(.system(size: 14, weight: .medium))
                Text(detail).font(.system(size: 12)).foregroundStyle(BearNetPalette.muted)
            }
            Spacer(minLength: 16)
            HStack(spacing: 8) {
                Image(systemName: state.symbol)
                    .accessibilityHidden(true)
                Text(state.title)
            }
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(state == .active ? BearNetPalette.accent : BearNetPalette.secondary)
            .fixedSize(horizontal: true, vertical: false)
            .help(state.hint)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(name), \(detail), \(state.title)")
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: 60)
    }

    private var footer: some View {
        HStack(alignment: .center, spacing: 20) {
            VStack(alignment: .leading, spacing: 4) {
                Text(footerTitle).font(.system(size: 13, weight: .semibold))
                Text(footerDetail)
                    .font(.system(size: 12))
                    .foregroundStyle(BearNetPalette.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 16)
            footerAction
        }
        .padding(.top, 2)
    }

    @ViewBuilder private var footerAction: some View {
        if activator.needsApproval && activator.availability == .available {
            Button("Открыть Системные настройки", action: openSystemSettings)
                .buttonStyle(.borderedProminent)
                .tint(BearNetPalette.accent)
                .controlSize(.large)
                .fixedSize()
        } else if activator.availability == .available && !activator.allActive && !activator.needsRestart {
            Button("Активировать расширения", action: activator.activate)
                .buttonStyle(.borderedProminent)
                .tint(BearNetPalette.accent)
                .controlSize(.large)
                .disabled(activator.isBusy)
                .fixedSize()
        } else if activator.availability != .available {
            Button("Как активировать") { showingHelp = true }
                .buttonStyle(.bordered)
                .controlSize(.large)
                .fixedSize()
        }
    }

    private var footerTitle: String {
        switch activator.availability {
        case .preview: return "Локальная сборка"
        case .outsideApplications: return "Переместите BearNet в «Программы»"
        case .missingExtensions: return "Неполная сборка"
        case .available: break
        }
        if activator.needsApproval { return "Требуется разрешение macOS" }
        if activator.needsRestart { return "Перезагрузите Mac" }
        return failure?.title ?? "Первый запуск"
    }

    private var footerDetail: String {
        switch activator.availability {
        case .preview: return "Для активации нужна подписанная сборка BearNet."
        case .outsideApplications: return "Откройте приложение снова из папки «Программы»."
        case .missingExtensions: return "Установите сборку, в которую включены оба расширения BearNet."
        case .available: break
        }
        if activator.needsApproval { return approvalInstructions }
        if activator.needsRestart { return "После перезагрузки откройте BearNet и проверьте состояние расширений." }
        return failure?.detail ?? "macOS может запросить подтверждение для каждого расширения."
    }

    private var failure: ActivationFailure? {
        for state in [tunnelState, guardState] {
            if case .failed(let failure) = state { return failure }
        }
        return nil
    }

    private var approvalInstructions: String {
        if #available(macOS 15, *) {
            return "Откройте «Основные» → «Объекты входа и расширения» → «Сетевые расширения» и разрешите BearNet."
        }
        return "Откройте «Конфиденциальность и безопасность» и разрешите BearNet."
    }

    private func openSystemSettings() {
        let pane: String
        if #available(macOS 15, *) {
            pane = "com.apple.LoginItems-Settings.extension"
        } else {
            pane = "com.apple.preference.security?General"
        }
        if let url = URL(string: "x-apple.systempreferences:\(pane)") {
            NSWorkspace.shared.open(url)
        }
    }

    private var helpSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Активация в macOS")
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Text("Откройте подписанную сборку BearNet из папки «Программы» и нажмите «Активировать расширения».")
            Text(approvalInstructions)
                .foregroundStyle(BearNetPalette.secondary)
            Button("Готово") { showingHelp = false }
                .keyboardShortcut(.defaultAction)
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(24)
        .frame(width: 436)
    }
}

extension SystemExtensionState {
    var title: String {
        switch self {
        case .unknown: "Не проверено"
        case .uninstalled: "Не установлено"
        case .activating: "Активация"
        case .needsApproval: "Ожидает разрешения"
        case .active: "Активно"
        case .deactivating: "Отключение"
        case .needsRestart: "Нужна перезагрузка"
        case .failed(let failure): failure.title
        }
    }

    var hint: String {
        if case .failed(let failure) = self { return failure.detail }
        return title
    }

    var symbol: String {
        switch self {
        case .active: "checkmark.circle.fill"
        case .activating, .deactivating, .needsApproval, .needsRestart: "clock"
        case .failed: "exclamationmark.circle"
        case .unknown, .uninstalled: "circle.dashed"
        }
    }
}

private extension ActivationFailure {
    var title: String {
        switch self {
        case .permission: "Требуется разрешение"
        case .cancelled: "Запрос отменён"
        case .signing: "Ошибка подписи"
        case .location: "Неверная папка"
        case .missingExtension: "Расширение не найдено"
        case .system: "Ошибка macOS"
        }
    }

    var detail: String {
        switch self {
        case .permission: "Проверьте разрешения расширений в Системных настройках и повторите запрос."
        case .cancelled: "Запрос можно повторить кнопкой активации."
        case .signing: "Обновите сборку BearNet с действующей подписью и профилями Apple."
        case .location: "Переместите BearNet в папку «Программы» и откройте снова."
        case .missingExtension: "Переустановите BearNet из сборки с обоими расширениями."
        case .system: "Повторите запрос активации после проверки Системных настроек."
        }
    }
}
