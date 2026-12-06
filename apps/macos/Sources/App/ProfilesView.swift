import SwiftUI
import UniformTypeIdentifiers

struct ProfilesView: View {
    let store: KeychainProfileStore
    let connection: ConnectionController
    var protectedProfileID: UUID?
    @Environment(\.dismiss) private var dismiss
    @State private var profiles: [ProfileSummary] = []
    @State private var importing = false
    @State private var deleting: ProfileSummary?
    @State private var renaming: ProfileSummary?
    @State private var newName = ""
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("Профили").font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Импортировать…", systemImage: "square.and.arrow.down") { importing = true }
                    .keyboardShortcut("i", modifiers: .command)
            }
            if profiles.isEmpty {
                ContentUnavailableView(
                    "Нет профилей",
                    systemImage: "point.3.connected.trianglepath.dotted",
                    description: Text("Выберите файл .bearnet, выданный сервером.")
                )
                .frame(minHeight: 152)
            } else {
                List(profiles) { profile in
                    row(profile)
                }
                .frame(minHeight: 152, maxHeight: 280)
            }
            if let error {
                Label(error, systemImage: "exclamationmark.circle")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Button("Готово") { dismiss() }
                .keyboardShortcut(.cancelAction)
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(24)
        .frame(width: 548)
        .onAppear { perform {} }
        .fileImporter(isPresented: $importing, allowedContentTypes: [UTType(filenameExtension: "bearnet") ?? .data]) { result in
            perform { try store.importFile(result.get()) }
        }
        .confirmationDialog(
            "Удалить профиль?", isPresented: presented($deleting), titleVisibility: .visible, presenting: deleting
        ) { profile in
            Button("Удалить", role: .destructive) { perform { try store.delete(id: profile.id) } }
        } message: { profile in
            Text(profile.name)
        }
        .alert("Переименовать профиль", isPresented: presented($renaming), presenting: renaming) { profile in
            TextField("Имя профиля", text: $newName)
            Button("Сохранить") { perform { try store.rename(profile, to: newName) } }
            Button("Отмена", role: .cancel) {}
        }
    }

    private func row(_ profile: ProfileSummary) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(profile.name).font(.system(size: 14, weight: .medium)).lineLimit(1)
                if let expiry = profile.expiresAt {
                    Text("Действует до \(expiry.formatted(date: .abbreviated, time: .omitted))")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let result = connection.probes[profile.id] {
                    Text(result.title).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button {
                newName = profile.name
                renaming = profile
            } label: {
                Label("Переименовать \(profile.name)", systemImage: "pencil").labelStyle(.iconOnly)
            }
            .buttonStyle(.borderless)
            .help("Переименовать")
            Button {
                connection.probe(profile, transport: nil)
            } label: {
                Label("Проверить пинг \(profile.name)", systemImage: "waveform.path").labelStyle(.iconOnly)
            }
            .buttonStyle(.borderless)
            .help("Проверить пинг")
            .disabled(connection.active || connection.busy || connection.guarded || connection.probingProfile != nil)
            Menu {
                Button("Дублировать") { perform { try store.duplicate(profile) } }
                Button("Удалить…", role: .destructive) { deleting = profile }
                    .disabled(profile.id == protectedProfileID)
            } label: {
                Label("Действия с профилем \(profile.name)", systemImage: "ellipsis.circle")
                    .labelStyle(.iconOnly)
            }
            .fixedSize()
        }
        .padding(.vertical, 4)
    }

    private func presented(_ profile: Binding<ProfileSummary?>) -> Binding<Bool> {
        Binding(get: { profile.wrappedValue != nil }, set: { if !$0 { profile.wrappedValue = nil } })
    }

    private func perform(_ action: () throws -> Void) {
        do {
            try action()
            profiles = try store.list()
            error = nil
        } catch let failure as ProfileImportError {
            error = switch failure {
            case .expired: "Срок действия профиля истёк. Запросите новый файл у администратора сервера."
            case .tooLarge: "Файл профиля превышает 1 МБ."
            case .duplicate: "Этот профиль уже импортирован."
            case .invalid: "Проверьте формат файла BearNet или имя профиля."
            case .unreadable: "Не удалось прочитать выбранный файл."
            case .keychain: "Не удалось получить доступ к Связке ключей."
            }
        } catch {
            self.error = "Не удалось завершить операцию с профилем."
        }
    }
}
