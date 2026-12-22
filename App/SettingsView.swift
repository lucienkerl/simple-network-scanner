import SwiftUI
import ScanKit

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        TabView(selection: $model.settingsTab) {
            Tab("Ports", systemImage: "cable.connector", value: AppModel.SettingsTab.ports) { PortSettings() }
            Tab(L("Sites"), systemImage: "building.2", value: AppModel.SettingsTab.sites) { SiteSettings() }
            Tab(L("History"), systemImage: "clock", value: AppModel.SettingsTab.history) { HistorySettings() }
            Tab("Updates", systemImage: "arrow.down.circle", value: AppModel.SettingsTab.updates) { UpdateSettings() }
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
                Text(L("Every scan checks these ports")).font(.headline)
                Text(L("Separate multiple ports with commas and write ranges as 9000-9010. For a single scan, use the “Additional Ports” field in the main window.")).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Table($model.portEntries, selection: $selection) {
                TableColumn(L("Active")) { $entry in Toggle(L("Active"), isOn: $entry.enabled).labelsHidden().toggleStyle(.switch).controlSize(.mini) }.width(44)
                TableColumn("Name") { $entry in TextField("Name", text: $entry.name) }
                TableColumn("Ports") { $entry in
                    HStack {
                        TextField("z. B. 8090", text: $entry.ports).monospacedDigit()
                        if entry.parsed?.isEmpty ?? true { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).help(L("Not a valid port. This entry is skipped.")) }
                    }
                }
                TableColumn(L("Open With")) { $entry in Picker(L("Open With"), selection: $entry.openWith) { ForEach(OpenWith.allCases, id: \.self) { Text($0.title).tag($0) } }.labelsHidden() }.width(110)
            }
            HStack {
                Button(L("Add Port"), systemImage: "plus") { let entry = PortEntry(L("New Service"), ""); model.portEntries.insert(entry, at: 0); selection = entry.id }
                Button(L("Remove"), systemImage: "minus") { model.portEntries.removeAll { $0.id == selection }; selection = nil }.disabled(selection == nil)
                Spacer()
                Button(L("Restore Defaults…")) { confirmsReset = true }
            }
        }.padding(20)
        .confirmationDialog(L("Reset the port list?"), isPresented: $confirmsReset) {
            Button(L("Reset"), role: .destructive) { model.portEntries = PortEntry.defaults }
        } message: { Text(L("Your own entries will be lost.")) }
    }
}

private struct HistorySettings: View {
    @Environment(AppModel.self) private var model
    @State private var confirms = false
    var body: some View {
        Form {
            Section {
                LabeledContent(L("Known Networks"), value: "\(model.history.networks.count)")
                LabeledContent(L("Known Devices"), value: "\(model.history.networks.values.reduce(0) { $0 + $1.devices.count })")
                Button(L("Delete History…"), role: .destructive) { confirms = true }
            } footer: { Text(L("The history is stored only on this Mac. It determines which devices count as new and contains the names you gave to devices.")) }
        }.formStyle(.grouped)
        .confirmationDialog(L("Delete the history?"), isPresented: $confirms) { Button(L("Delete"), role: .destructive) { model.clearHistory() } } message: { Text(L("Your own names will be lost. The next scan counts as the first one again.")) }
    }
}
