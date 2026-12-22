import SwiftUI
import ScanKit

struct ContentView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var newName = ""

    private var subtitle: String {
        if let watch = model.watch { return watch.items.isEmpty ? (watch.candidates.first?.network.description ?? "") : watch.items.count == 1 ? "1 Gerät" : "\(watch.items.count) Geräte" }
        guard model.hasScanned else { return "Noch nicht gescannt" }
        let count = model.sidebar == .missing ? model.missing.count : model.visible.count
        return (count == 1 ? "1 Gerät" : "\(count) Geräte") + " in \(model.shownRange)"
    }

    private var inspected: Device? {
        if let watch = model.watch { return watch.device(watch.selection) }
        return model.hasScanned && model.sidebar != .missing ? model.selectedDevice : nil
    }

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            Sidebar().navigationSplitViewColumnWidth(min: 180, ideal: 210, max: 280)
        } detail: {
            VStack(spacing: 0) {
                if let watch = model.watch { WatchView(watch: watch).id(model.sidebar) } else if model.hasScanned { if model.sidebar == .missing { MissingTable() } else { FilterBar(); Divider(); DeviceTable() } } else { StartView() }
                StatusBar()
            }
            .navigationTitle((model.sidebar ?? .all).title)
            .navigationSubtitle(subtitle)
            .toolbar { ScanToolbar() }
            .searchable(text: $model.query, placement: .toolbar, prompt: "Name, IP, port:502")
            .inspector(isPresented: .constant(inspected != nil)) {
                Group { if let device = inspected { DeviceInspector(device: device) } }.inspectorColumnWidth(min: 270, ideal: 300, max: 400)
            }
        }
        .onChange(of: scenePhase) { if scenePhase == .active { Task { await model.refreshAdapters() } } }
        .alert("Eingabe prüfen", isPresented: Binding { model.errorMessage != nil } set: { if !$0 { model.errorMessage = nil } }) {} message: { Text(model.errorMessage ?? "") }
        .confirmationDialog("Großen Bereich scannen?", isPresented: Binding { model.largeScanWarning != nil } set: { if !$0 { model.largeScanWarning = nil } }) {
            Button("Scannen") { model.startScan(confirmed: true) }
            Button("Abbrechen", role: .cancel) {}
        } message: { Text(model.largeScanWarning ?? "") }
        .alert("Gerät umbenennen", isPresented: Binding { model.renaming != nil } set: { if !$0 { model.renaming = nil } }, presenting: model.renaming) { device in
            TextField(device.name, text: $newName)
            Button("Sichern") { model.rename(device, to: newName) }
            Button("Abbrechen", role: .cancel) {}
        } message: { _ in Text("Leer lassen, um den erkannten Namen zu verwenden.") }
        .onChange(of: model.renaming) { newName = model.renaming.flatMap { model.history.known($0)?.customName } ?? "" }
    }
}

struct Sidebar: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        List(selection: $model.sidebar) {
            Section("Geräte") { row(.all); row(.new); row(.missing) }
            Section("Gerät suchen") { ForEach([SidebarItem.plugIn, .foreign], id: \.self) { Label($0.title, systemImage: $0.symbol).tag($0) } }
            Section("Gerätearten") { ForEach(ScanKit.Category.allCases, id: \.self) { row(.category($0)) } }
            if !model.scans.isEmpty { Section("Gescannte Bereiche") { ForEach(model.scans) { ScanRow(scan: $0) } } }
        }
    }
    private func row(_ item: SidebarItem) -> some View {
        Label(item.title, systemImage: item.symbol).badge(model.hasScanned ? model.count(item) : 0).tag(item)
    }
}

private struct ScanRow: View {
    @Environment(AppModel.self) private var model
    let scan: StoredScan
    var body: some View {
        let shown = model.shownScan == scan.id
        Button { model.show(scan) } label: {
            HStack {
                Label {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(scan.range).monospacedDigit().lineLimit(1).truncationMode(.middle).fontWeight(shown ? .semibold : .regular)
                        Text("\(scan.devices.count == 1 ? "1 Gerät" : "\(scan.devices.count) Geräte"), \(scan.date.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.secondary)
                    }
                } icon: { Image(systemName: "network") }
                Spacer(minLength: 4)
                if shown { Image(systemName: "checkmark").foregroundStyle(.secondary).accessibilityLabel("Wird angezeigt") }
            }.contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(model.isScanning).selectionDisabled().help("\(scan.range) ohne neuen Scan anzeigen")
        .contextMenu {
            Button("Erneut scannen") { model.rescan(scan) }.disabled(model.isScanning)
            Button("Aus der Liste entfernen") { model.remove(scan) }.disabled(model.isScanning)
        }
    }
}

struct ScanToolbar: ToolbarContent {
    @Environment(AppModel.self) private var model
    var body: some ToolbarContent {
        @Bindable var model = model
        ToolbarItem {
            Menu {
                ForEach(NetworkAdapter.Group.allCases, id: \.self) { group in
                    let items = model.adapters.filter { $0.group == group }
                    if !items.isEmpty {
                        Section(group.rawValue) {
                            ForEach(items) { a in
                                Toggle(isOn: Binding { model.selectedAdapters.contains(a.id) } set: { model.setAdapter(a, on: $0) }) {
                                    Text(a.name)
                                    Text(a.isLocal ? "\(a.network.description)  ·  \(a.note)" : a.note)
                                }
                            }
                        }
                    }
                }
            } label: { Label(model.adapterLabel, systemImage: "network").labelStyle(.titleAndIcon) }
            .help("Netzwerkadapter auswählen, auch mehrere")
            .disabled(model.isScanning)
        }
        ToolbarItem {
            HStack(spacing: 6) {
                Text("Bereich").foregroundStyle(.secondary)
                TextField("Bereich", text: $model.rangeText, prompt: Text("10.0.0.0/24")).textFieldStyle(.plain).frame(width: 150).monospacedDigit().onSubmit { model.startScan() }
                    .accessibilityLabel("Bereich")
                if model.rangeEdited {
                    Button("Vorschlag wiederherstellen", systemImage: "arrow.uturn.backward") { model.resetRange() }.labelStyle(.iconOnly).buttonStyle(.plain).help("Vorschlag wiederherstellen")
                }
            }.padding(.horizontal, 10).disabled(model.isScanning)
        }
        Gap()
        ToolbarItem {
            HStack(spacing: 6) {
                Text("Zusätzliche Ports").foregroundStyle(.secondary)
                TextField("Zusätzliche Ports", text: $model.extraPortsText, prompt: Text("optional").foregroundStyle(.tertiary)).textFieldStyle(.plain).frame(width: 80).monospacedDigit().onSubmit { model.startScan() }
                    .accessibilityLabel("Zusätzliche Ports")
            }.padding(.horizontal, 10).help("Nur für diesen Scan, z. B. 8090 oder 9000-9010").disabled(model.isScanning)
        }
        Gap()
        ToolbarItem(placement: .primaryAction) {
            Button(model.isScanning ? "Stopp" : "Scannen") { model.toggleScan() }.buttonStyle(.borderedProminent).disabled(model.rangeText.isEmpty)
        }
    }
}

/// Trennt die Glasflächen der Symbolleiste ab macOS 26.
private struct Gap: ToolbarContent {
    var body: some ToolbarContent {
        if #available(macOS 26, *) { ToolbarSpacer(.fixed) }
    }
}

struct StartView: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "network").font(.system(size: 60, weight: .light)).foregroundStyle(.tint).padding(.bottom, 10)
            Text(model.rangeText.isEmpty ? "Kein Netz gefunden" : model.rangeText).font(.title).bold().lineLimit(2).textSelection(.enabled)
            Text(model.rangeText.isEmpty ? "Verbinde den Mac mit einem Netzwerk." : "Vorbelegt über \(model.adapterLabel). Adapter und Bereich kannst du oben ändern.")
                .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 320)
            Button("Netz scannen") { model.startScan() }.buttonStyle(.borderedProminent).controlSize(.extraLarge).keyboardShortcut(.defaultAction).padding(.top, 14).disabled(model.rangeText.isEmpty)
        }.frame(maxWidth: .infinity, maxHeight: .infinity).padding()
    }
}

struct StatusBar: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        Divider()
        HStack {
            if model.isScanning {
                Text(model.needsPermission ? "Warte auf Zugriff auf das lokale Netzwerk" : model.phase)
                Spacer()
                ProgressView(value: model.progress).frame(width: 180).controlSize(.small)
            } else if let end = model.watch?.end {
                Text("Läuft, bis du die Seite verlässt, längstens bis \(end.formatted(date: .omitted, time: .shortened))"); Spacer()
            } else if let notice = model.notice { Text(notice); Spacer() }
            else if model.watch != nil { Text("Läuft nicht im Hintergrund"); Spacer() }
            else if model.hasScanned { Text(model.summary).lineLimit(1).truncationMode(.tail).help(model.summary).textSelection(.enabled); Spacer() }
            else if let last = model.history.lastScan { Text("Letzter Scan: \(last.formatted(date: .long, time: .shortened))"); Spacer() }
            else { Text("Noch kein Scan auf diesem Mac"); Spacer() }
        }.font(.callout).foregroundStyle(.secondary).padding(.horizontal, 14).frame(height: 30)
    }
}
