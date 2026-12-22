import SwiftUI
import ScanKit

@main
struct NetworkScannerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = AppModel()

    var body: some Scene {
        Window(L("Simple Network Scanner"), id: "main") {
            ContentView()
                .environment(model).environment(delegate.updater)
                .frame(minWidth: 1080, minHeight: 560)
        }
        .defaultSize(width: 1340, height: 820)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .appInfo) { UpdateCommand().environment(model).environment(delegate.updater) }
            CommandMenu("Scan") {
                Button(model.isScanning ? L("Stop Scan") : L("Scan Network")) { model.toggleScan() }.keyboardShortcut("r")
                Button(L("Restore Suggested Range")) { model.resetRange() }.disabled(!model.rangeEdited)
                Menu(L("Scanned Ranges")) {
                    ForEach(Array(model.scans.enumerated()), id: \.element.id) { index, scan in
                        let item = Toggle(scan.range, isOn: Binding { model.shownScan == scan.id } set: { _ in model.show(scan) })
                        if index < 9 { item.keyboardShortcut(KeyEquivalent(Character(String(index + 1)))) } else { item }
                    }
                }.disabled(model.scans.isEmpty || model.isScanning)
                Divider()
                Button(L("Newly Connected")) { model.sidebar = .plugIn }.keyboardShortcut("k").disabled(model.isScanning)
                Button(L("Find Foreign IP Addresses")) { model.sidebar = .foreign }.keyboardShortcut("k", modifiers: [.command, .shift]).disabled(model.isScanning)
                Divider()
                Button(L("Export as CSV…")) { model.exportCSV() }.keyboardShortcut("e").disabled(model.isScanning || model.visible.isEmpty)
                Button(L("Copy IP Addresses of Devices Shown")) { model.copy(model.visible.map(\.ip.description).joined(separator: "\n")) }
                    .keyboardShortcut("c", modifiers: [.command, .shift]).disabled(model.visible.isEmpty)
            }
        }
        Settings { SettingsView().environment(model).environment(delegate.updater) }
    }
}

private struct UpdateCommand: View {
    @Environment(\.openSettings) private var openSettings
    @Environment(AppModel.self) private var model
    @Environment(Updater.self) private var updater
    var body: some View { Button(L("Check for Updates…")) { model.settingsTab = .updates; openSettings(); updater.check(byUser: true) } }
}
