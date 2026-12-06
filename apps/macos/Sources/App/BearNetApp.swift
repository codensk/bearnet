import AppKit
import SwiftUI

@main
struct BearNetApp: App {
    @State private var activator = SystemExtensionActivator()

    var body: some Scene {
        Window("BearNet", id: "main") {
            ActivationView(activator: activator)
                .frame(minWidth: 820, minHeight: activator.allActive ? 430 : 560)
                .preferredColorScheme(.dark)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 900, height: 560)
    }
}
