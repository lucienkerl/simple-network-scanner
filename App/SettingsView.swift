import SwiftUI
import ScanKit

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        TabView(selection: $model.settingsTab) {
            Tab("Ports", systemImage: "cable.connector", value: AppModel.SettingsTab.ports) { PortSettings() }
            Tab("Standorte", systemImage: "building.2", value: AppModel.SettingsTab.sites) { SiteSettings() }
            Tab("Verlauf", systemImage: "clock", value: AppModel.SettingsTab.history) { HistorySettings() }
        }.frame(width: 660, height: 560)
    }
}

private struct PortSettings: View {
    @Environment(AppModel.self) private var model
    @State private var selection: UUID?
    @State private var confirmsReset = false

    var body: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Diese Ports prüft jeder Scan").font(.headline)
                Text("Mehrere Ports trennst du mit Komma, Bereiche schreibst du als 9000-9010. Für einen einzelnen Scan genügt das Feld „Zusätzliche Ports“ im Hauptfenster.").foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Table($model.portEntries, selection: $selection) {
                TableColumn("Aktiv") { $entry in Toggle("Aktiv", isOn: $entry.enabled).labelsHidden().toggleStyle(.switch).controlSize(.mini) }.width(44)
                TableColumn("Name") { $entry in TextField("Name", text: $entry.name) }
                TableColumn("Ports") { $entry in
                    HStack {
                        TextField("z. B. 8090", text: $entry.ports).monospacedDigit()
                        if entry.parsed?.isEmpty ?? true { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).help("Kein gültiger Port. Der Eintrag wird übersprungen.") }
                    }
                }
                TableColumn("Öffnen mit") { $entry in Picker("Öffnen mit", selection: $entry.openWith) { ForEach(OpenWith.allCases, id: \.self) { Text($0.rawValue).tag($0) } }.labelsHidden() }.width(110)
            }
            HStack {
                Button("Port hinzufügen", systemImage: "plus") { let entry = PortEntry("Neuer Dienst", ""); model.portEntries.insert(entry, at: 0); selection = entry.id }
                Button("Entfernen", systemImage: "minus") { model.portEntries.removeAll { $0.id == selection }; selection = nil }.disabled(selection == nil)
                Spacer()
                Button("Standard wiederherstellen …") { confirmsReset = true }
            }
        }.padding(20)
        .confirmationDialog("Portliste zurücksetzen?", isPresented: $confirmsReset) {
            Button("Zurücksetzen", role: .destructive) { model.portEntries = PortEntry.defaults }
        } message: { Text("Eigene Einträge gehen dabei verloren.") }
    }
}

private struct HistorySettings: View {
    @Environment(AppModel.self) private var model
    @State private var confirms = false
    var body: some View {
        Form {
            Section {
                LabeledContent("Bekannte Netze", value: "\(model.history.networks.count)")
                LabeledContent("Bekannte Geräte", value: "\(model.history.networks.values.reduce(0) { $0 + $1.devices.count })")
                Button("Verlauf löschen …", role: .destructive) { confirms = true }
            } footer: { Text("Der Verlauf liegt nur auf diesem Mac. Er bestimmt, welche Geräte als neu gelten, und enthält deine eigenen Gerätenamen.") }
        }.formStyle(.grouped)
        .confirmationDialog("Verlauf löschen?", isPresented: $confirms) { Button("Löschen", role: .destructive) { model.clearHistory() } } message: { Text("Eigene Namen gehen verloren. Der nächste Scan gilt wieder als erster.") }
    }
}
