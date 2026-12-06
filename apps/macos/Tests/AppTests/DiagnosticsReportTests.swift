import XCTest
@testable import BearNet

@MainActor
final class DiagnosticsReportTests: XCTestCase {
    func testExportContainsOnlyExplicitDiagnosticFields() {
        let metrics = TunnelStatus(transport: .httpsOnly, pathRTTNanoseconds: 12_500_000, bytesIn: 1024, bytesOut: 2048)
        let lines = DiagnosticsReport.render(tunnel: .active, filter: .active, vpn: .connected, metrics: metrics)
            .split(separator: "\n")
        XCTAssertEqual(lines.count, 9)
        XCTAssertTrue(lines[0].hasPrefix("BearNet "))
        XCTAssertTrue(lines[1].hasPrefix("macOS "))
        XCTAssertEqual(Array(lines.dropFirst(2)), [
            "Туннель: Активно",
            "Сетевой фильтр: Активно",
            "Состояние VPN (NEVPNStatus): 3",
            "Транспорт: https-only",
            "Пинг сервера: 12.5 мс",
            "Получено байт: 1024",
            "Отправлено байт: 2048"
        ])
    }
}
