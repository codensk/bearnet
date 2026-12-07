import SwiftUI

struct RoutingSettingsScreen: View {
    let isConnected: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var mode: RoutingPolicy.Mode = .all
    @State private var rules = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Через VPN", selection: $mode) {
                        ForEach(RoutingPolicy.Mode.allCases, id: \.self) { value in
                            Text(value.title).tag(value)
                        }
                    }
                } footer: {
                    Text(isConnected
                         ? "Правила общие для всех профилей. Изменения вступят в силу при следующем подключении."
                         : "Правила общие для всех профилей.")
                }
                if mode != .all {
                    Section {
                        TextEditor(text: $rules)
                            .font(.system(.body, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .frame(minHeight: 140)
                            .accessibilityLabel("Правила маршрутизации")
                    } header: {
                        Text("Домены и IP-адреса")
                    } footer: {
                        Text("По одному правилу на строку. Можно указать IP, CIDR, example.com или *.example.com. Сайты на одном IP используют общий маршрут.")
                    }
                }
                if let error {
                    Section { Text(error).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Маршрутизация")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Отмена", role: .cancel) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Сохранить", action: save)
                }
            }
        }
        .onAppear {
            do {
                let policy = try RoutingPolicy.load()
                mode = policy.mode
                rules = policy.rules.joined(separator: "\n")
            } catch {
                self.error = "Не удалось прочитать правила маршрутизации."
            }
        }
    }

    private func save() {
        do {
            let policy = try RoutingPolicy.parse(mode: mode, rules: rules.components(separatedBy: .newlines))
            try policy.save()
            dismiss()
        } catch RoutingPolicy.Validation.invalidRule(let rule) {
            error = "Проверьте правило «\(rule)»."
        } catch RoutingPolicy.Validation.tooManyRules {
            error = "Можно добавить до 64 правил."
        } catch RoutingPolicy.Validation.emptyList {
            error = "Добавьте хотя бы одно правило."
        } catch {
            self.error = "Не удалось сохранить правила."
        }
    }
}
