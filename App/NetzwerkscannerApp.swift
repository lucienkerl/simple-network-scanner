import SwiftUI

@main
struct NetzwerkscannerApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        Window("Netzwerkscanner", id: "main") {
            ContentView()
                .environment(model)
                .frame(minWidth: 1080, minHeight: 560)
        }
        .defaultSize(width: 1340, height: 820)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Scan") {
                Button(model.isScanning ? "Scan stoppen" : "Netz scannen") { model.toggleScan() }.keyboardShortcut("r")
                Button("Vorgeschlagenen Bereich wiederherstellen") { model.resetRange() }.disabled(!model.rangeEdited)
                Menu("Gescannte Bereiche") {
                    ForEach(Array(model.scans.enumerated()), id: \.element.id) { index, scan in
                        let item = Toggle(scan.range, isOn: Binding { model.shownScan == scan.id } set: { _ in model.show(scan) })
                        if index < 9 { item.keyboardShortcut(KeyEquivalent(Character(String(index + 1)))) } else { item }
                    }
                }.disabled(model.scans.isEmpty || model.isScanning)
                Divider()
                Button("Einsteck-Modus") { model.sidebar = .plugIn }.keyboardShortcut("k").disabled(model.isScanning)
                Button("Fremde IP-Adressen suchen") { model.sidebar = .foreign }.keyboardShortcut("k", modifiers: [.command, .shift]).disabled(model.isScanning)
                Divider()
                Button("Als CSV exportieren …") { model.exportCSV() }.keyboardShortcut("e").disabled(model.isScanning || model.visible.isEmpty)
                Button("IP-Adressen der angezeigten Geräte kopieren") { model.copy(model.visible.map(\.ip.description).joined(separator: "\n")) }
                    .keyboardShortcut("c", modifiers: [.command, .shift]).disabled(model.visible.isEmpty)
            }
        }
        Settings { SettingsView().environment(model) }
    }
}
