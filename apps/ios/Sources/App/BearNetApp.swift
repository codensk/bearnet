import NetworkExtension
import Security
import SwiftUI
import UniformTypeIdentifiers

@main
struct BearNetApp: App {
    var body: some Scene {
        WindowGroup { ProfilesScreen() }
    }
}

private struct ProfilesScreen: View {
    @State private var vpn = VPNController()
    @State private var profiles: [ProfileSummary] = []
    @State private var importing = false
    @State private var editing: ProfileSummary?
    @State private var renaming = false
    @State private var name = ""
    @State private var sheet: ProfileSheet?
    @State private var transports: [UUID: ProfileTransport] = [:]
    @State private var errorMessage: String?
    @State private var probe: LatencyProbe?
    @State private var probeID: UUID?
    @State private var probeTask: Task<Void, Never>?
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme

    private let store = IOSProfileStore.make(shared: VPNController.available)
    private var tint: Color {
        colorScheme == .dark
            ? Color(red: 31 / 255, green: 203 / 255, blue: 244 / 255)
            : Color(red: 0, green: 98 / 255, blue: 132 / 255)
    }
    private let profileType = UTType(exportedAs: "com.codensk.bearnet.profile", conformingTo: .data)

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label(vpn.title, systemImage: vpn.status == .connected ? "lock.shield.fill" : "lock.shield")
                        .font(.headline)
                        .foregroundStyle(vpn.status == .connected ? Color.green : Color.primary)
                        .accessibilityIdentifier("vpnStatus")
                    if !VPNController.available {
                        Text("В этой сборке доступны импорт профилей и проверка связи с сервером.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    if let selectedID = vpn.selectedID, !vpn.isIdle,
                       let profile = profiles.first(where: { $0.id == selectedID }) {
                        Text(profile.name).font(.footnote).foregroundStyle(.secondary)
                    }
                    if vpn.isConfiguring || vpn.status == .connecting || vpn.status == .reasserting {
                        ProgressView("Устанавливаем соединение")
                    }
                    if VPNController.available, !vpn.isIdle {
                        Button("Отключить", action: vpn.disconnect)
                            .disabled(vpn.isConfiguring || vpn.status == .disconnecting)
                    }
                }
                Section("Профили") {
                    if profiles.isEmpty {
                        ContentUnavailableView("Нет профилей", systemImage: "doc.badge.plus",
                                               description: Text("Загрузите файл .bearnet из панели сервера."))
                    }
                    ForEach(profiles) { profile in profileRow(profile) }
                }
            }
            .navigationTitle("BearNet")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button("Маршрутизация", systemImage: "gearshape") { sheet = .routing }
                        .labelStyle(.iconOnly)
                    Button("Импортировать профиль", systemImage: "plus") { importing = true }
                        .labelStyle(.iconOnly)
                }
            }
        }
        .tint(tint)
        .task {
            reloadProfiles()
            await refreshVPN()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await refreshVPN() } }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            if vpn.updateStatus() {
                errorMessage = "VPN не подключился. Проверьте связь с сервером и попробуйте снова."
            }
        }
        .onDisappear { probeTask?.cancel() }
        .fileImporter(isPresented: $importing, allowedContentTypes: [profileType]) { result in
            do {
                _ = try requireStore().importFile(result.get())
                reloadProfiles()
            } catch { showProfileError(error) }
        }
        .sheet(item: $sheet) { item in
            switch item {
            case .routing:
                RoutingSettingsScreen(isConnected: !vpn.isIdle)
            case .transport(let choices):
                NavigationStack {
                    List {
                        transportOption("Из профиля", value: nil, for: choices.profile)
                        transportOption("UDP", value: .udpOnly, for: choices.profile)
                        if choices.supportsHTTPS {
                            transportOption("Авто", value: .auto, for: choices.profile)
                            transportOption("HTTPS", value: .httpsOnly, for: choices.profile)
                        }
                    }
                    .navigationTitle("Транспорт")
                    .navigationBarTitleDisplayMode(.inline)
                }
                .presentationDetents([.medium, .large])
            }
        }
        .alert("Переименовать профиль", isPresented: $renaming) {
            TextField("Имя", text: $name)
            Button("Сохранить") {
                guard let editing else { return }
                do {
                    try requireStore().rename(editing, to: name)
                    reloadProfiles()
                } catch { showProfileError(error) }
            }
            Button("Отмена", role: .cancel) {}
        }
        .alert("BearNet", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK") { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func profileRow(_ profile: ProfileSummary) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(profile.name).font(.headline)
                    Button((transports[profile.id] ?? profile.transport).displayName, systemImage: "chevron.down") {
                        chooseTransport(for: profile)
                    }
                    .font(.caption)
                    .buttonStyle(.borderless)
                    .disabled(!vpn.isIdle || probe == .checking || isExpired(profile))
                    .accessibilityLabel("Транспорт: \((transports[profile.id] ?? profile.transport).displayName)")
                }
                Spacer()
                Menu {
                    Button("Переименовать", systemImage: "pencil") {
                        editing = profile
                        name = profile.name
                        renaming = true
                    }
                    Button("Удалить", systemImage: "trash", role: .destructive) {
                        do {
                            try requireStore().delete(id: profile.id)
                            setTransport(nil, for: profile)
                            if probeID == profile.id {
                                probeTask?.cancel()
                                probeID = nil
                                probe = nil
                            }
                            reloadProfiles()
                        } catch { showProfileError(error) }
                    }
                    .disabled(vpn.selectedID == profile.id && !vpn.isIdle)
                } label: {
                    Label("Действия с профилем", systemImage: "ellipsis.circle")
                        .labelStyle(.iconOnly)
                }
            }
            if VPNController.available {
                Button("Подключить") {
                    Task {
                        let routing: RoutingPolicy
                        do { routing = try RoutingPolicy.load() }
                        catch {
                            errorMessage = "Не удалось прочитать правила маршрутизации."
                            return
                        }
                        do { try await vpn.connect(profile, transport: transports[profile.id], routing: routing) }
                        catch { errorMessage = "Не удалось запустить VPN. Проверьте профиль и разрешение iOS." }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(!vpn.isIdle || probe == .checking || isExpired(profile))
            }
            Button("Проверить связь", systemImage: "waveform.path") { check(profile) }
                .buttonStyle(.bordered)
                .disabled(!vpn.isIdle || probe == .checking || isExpired(profile))
            if probeID == profile.id, let probe {
                if probe == .checking {
                    ProgressView(probe.title)
                } else {
                    Text(probe.title).font(.footnote).foregroundStyle(.secondary)
                }
            }
            if isExpired(profile) {
                Text("Срок действия профиля истёк").font(.footnote).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 6)
    }

    private enum ProfileSheet: Identifiable {
        case routing
        case transport(TransportChoices)

        var id: String {
            switch self {
            case .routing: "routing"
            case .transport(let choices): choices.profile.id.uuidString
            }
        }
    }

    private struct TransportChoices {
        let profile: ProfileSummary
        let supportsHTTPS: Bool
    }

    private func chooseTransport(for profile: ProfileSummary) {
        do {
            var bytes = try requireStore().secretMaterial(for: profile.id)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            let metadata = try ProfileParser.validatedMetadata(bytes)
            sheet = .transport(TransportChoices(profile: profile, supportsHTTPS: metadata.httpsEndpoint != nil))
        } catch { showProfileError(error) }
    }

    private func transportOption(_ title: String, value: ProfileTransport?, for profile: ProfileSummary) -> some View {
        Button {
            setTransport(value, for: profile)
            sheet = nil
        } label: {
            HStack {
                Text(title)
                Spacer()
                if transports[profile.id] == value {
                    Image(systemName: "checkmark").accessibilityLabel("Выбрано")
                }
            }
        }
    }

    private func setTransport(_ value: ProfileTransport?, for profile: ProfileSummary) {
        transports[profile.id] = value
        UserDefaults.standard.set(value?.rawValue, forKey: transportKey(for: profile))
        if probeID == profile.id {
            probeID = nil
            probe = nil
        }
    }

    private func transportKey(for profile: ProfileSummary) -> String {
        "bearnet.ios.transport.\(profile.id.uuidString)"
    }

    private func isExpired(_ profile: ProfileSummary) -> Bool {
        profile.expiresAt.map { $0 <= .now } ?? false
    }

    private func check(_ profile: ProfileSummary) {
        probeTask?.cancel()
        probeID = profile.id
        probe = .checking
        probeTask = Task {
            do {
                var contents = try requireStore().secretMaterial(for: profile.id)
                defer { contents.resetBytes(in: 0..<contents.count) }
                let result = try await LatencyProbe.measure(contents, transport: transports[profile.id])
                try Task.checkCancellation()
                probe = result
            } catch is CancellationError {
                if probeID == profile.id { probe = nil }
            } catch {
                probe = .unavailable
                showProfileError(error)
            }
        }
    }

    private func refreshVPN() async {
        do { try await vpn.refresh() }
        catch { errorMessage = "Не удалось прочитать настройки VPN." }
    }

    private func reloadProfiles() {
        do {
            profiles = try requireStore().list()
            transports = Dictionary(uniqueKeysWithValues: profiles.compactMap { profile in
                UserDefaults.standard.string(forKey: transportKey(for: profile))
                    .flatMap(ProfileTransport.init(rawValue:)).map { (profile.id, $0) }
            })
        } catch { showProfileError(error) }
    }

    private func requireStore() throws -> KeychainProfileStore {
        guard let store else { throw ProfileImportError.keychain(errSecMissingEntitlement) }
        return store
    }

    private func showProfileError(_ error: Error) {
        switch error as? ProfileImportError {
        case .expired: errorMessage = "Срок действия профиля истёк. Выпустите новый в панели BearNet."
        case .duplicate: errorMessage = "Этот профиль уже импортирован."
        case .tooLarge: errorMessage = "Файл профиля слишком большой."
        case .invalid: errorMessage = "Проверьте файл .bearnet или имя профиля."
        case .keychain: errorMessage = "Не удалось открыть защищённое хранилище профилей."
        default: errorMessage = "Не удалось прочитать файл профиля."
        }
    }
}
