import SwiftUI

struct RoutingSettingsView: View {
    let isConnected: Bool
    @State private var mode: RoutingPolicy.Mode = .all
    @State private var text = ""
    @State private var error: String?
    @State private var saved = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Маршрутизация").font(.headline)
            Text("Для всех профилей BearNet")
                .font(.callout).foregroundStyle(.secondary)
            Picker("Через VPN", selection: $mode) {
                ForEach(RoutingPolicy.Mode.allCases, id: \.self) { value in
                    Text(value.title).tag(value)
                }
            }
            .pickerStyle(.segmented)
            if mode != .all {
                Text("По одному правилу на строку. IP, CIDR, example.com или *.example.com.")
                    .font(.caption).foregroundStyle(.secondary)
                TextEditor(text: $text)
                    .font(.system(.body, design: .monospaced))
                    .frame(height: 104)
                    .border(.secondary.opacity(0.3))
                    .accessibilityLabel("Правила маршрутизации")
                Text("BearNet обновляет IP указанных доменов через DNS туннеля. Для других адресов, полученных браузером через свой DNS, добавьте IP или CIDR. У сайтов на одном IP будет общий маршрут.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                Button("Сохранить правила", action: save)
                if let error {
                    Text(error).font(.callout).foregroundStyle(.orange)
                } else if saved {
                    Text(isConnected ? "Применятся при следующем подключении" : "Правила сохранены")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .onChange(of: text) { saved = false }
        .onChange(of: mode) { saved = false }
        .onAppear {
            do {
                let policy = try RoutingPolicy.load()
                mode = policy.mode
                text = policy.rules.joined(separator: "\n")
            } catch {
                self.error = "Не удалось прочитать правила маршрутизации"
            }
        }
    }

    private func save() {
        do {
            let policy = try RoutingPolicy.parse(mode: mode, rules: text.components(separatedBy: .newlines))
            try policy.save()
            error = nil
            saved = true
        } catch RoutingPolicy.Validation.invalidRule(let rule) {
            error = "Проверьте правило «\(rule)»"
        } catch RoutingPolicy.Validation.tooManyRules {
            error = "Допускается до 64 правил"
        } catch RoutingPolicy.Validation.emptyList {
            error = "Добавьте хотя бы одно правило"
        } catch {
            self.error = "Не удалось сохранить правила"
        }
    }
}
