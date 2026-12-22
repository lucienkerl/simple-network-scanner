import SwiftUI
import ScanKit

struct ContentView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var newName = ""

    private var subtitle: String {
        if let watch = model.watch { return watch.items.isEmpty ? (watch.candidates.first?.network.description ?? "") : watch.items.count == 1 ? L("1 device") : L("\(watch.items.count) devices") }
        guard model.hasScanned else { return L("Not scanned yet") }
        let count = model.sidebar == .missing ? model.missing.count : model.visible.count
        return (count == 1 ? L("1 device") : L("\(count) devices")) + " in \(model.shownRange)"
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
                UpdateNotice()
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
        .alert(L("Check Your Input"), isPresented: Binding { model.errorMessage != nil } set: { if !$0 { model.errorMessage = nil } }) {} message: { Text(model.errorMessage ?? "") }
        .confirmationDialog(L("Scan a large range?"), isPresented: Binding { model.largeScanWarning != nil } set: { if !$0 { model.largeScanWarning = nil } }) {
            Button(L("Scan")) { model.startScan(confirmed: true) }
            Button(L("Cancel"), role: .cancel) {}
        } message: { Text(model.largeScanWarning ?? "") }
        .alert(L("Rename Device"), isPresented: Binding { model.renaming != nil } set: { if !$0 { model.renaming = nil } }, presenting: model.renaming) { device in
            TextField(device.name, text: $newName)
            Button(L("Save")) { model.rename(device, to: newName) }
            Button(L("Cancel"), role: .cancel) {}
        } message: { _ in Text(L("Leave empty to use the detected name.")) }
        .onChange(of: model.renaming) { newName = model.renaming.flatMap { model.history.known($0)?.customName } ?? "" }
    }
}

struct Sidebar: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var model = model
        List(selection: $model.sidebar) {
            Section(L("Devices")) { row(.all); row(.new); row(.missing) }
            Section(L("Find a Device")) { ForEach([SidebarItem.plugIn, .foreign], id: \.self) { Label($0.title, systemImage: $0.symbol).tag($0) } }
            Section(L("Device Types")) { ForEach(ScanKit.Category.allCases, id: \.self) { row(.category($0)) } }
            if !model.scans.isEmpty { Section(L("Scanned Ranges")) { ForEach(model.scans) { ScanRow(scan: $0) } } }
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
                        Text("\(scan.devices.count == 1 ? L("1 device") : L("\(scan.devices.count) devices")), \(scan.date.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.secondary)
                    }
                } icon: { Image(systemName: "network") }
                Spacer(minLength: 4)
                if shown { Image(systemName: "checkmark").foregroundStyle(.secondary).accessibilityLabel(L("Currently shown")) }
            }.contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(model.isScanning).selectionDisabled().help(L("Show \(scan.range) without scanning again"))
        .contextMenu {
            Button(L("Scan Again")) { model.rescan(scan) }.disabled(model.isScanning)
            Button(L("Remove from List")) { model.remove(scan) }.disabled(model.isScanning)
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
                        Section(group.title) {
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
            .help(L("Choose one or more network adapters"))
            .disabled(model.isScanning)
        }
        ToolbarItem {
            HStack(spacing: 6) {
                Text(L("Range")).foregroundStyle(.secondary)
                TextField(L("Range"), text: $model.rangeText, prompt: Text("10.0.0.0/24")).textFieldStyle(.plain).frame(width: 150).monospacedDigit().onSubmit { model.startScan() }
                    .accessibilityLabel(L("Range"))
                if model.rangeEdited {
                    Button(L("Restore Suggestion"), systemImage: "arrow.uturn.backward") { model.resetRange() }.labelStyle(.iconOnly).buttonStyle(.plain).help(L("Restore Suggestion"))
                }
            }.padding(.horizontal, 10).disabled(model.isScanning)
        }
        Gap()
        ToolbarItem {
            HStack(spacing: 6) {
                Text(L("Additional Ports")).foregroundStyle(.secondary)
                TextField(L("Additional Ports"), text: $model.extraPortsText, prompt: Text(L("optional")).foregroundStyle(.tertiary)).textFieldStyle(.plain).frame(width: 80).monospacedDigit().onSubmit { model.startScan() }
                    .accessibilityLabel(L("Additional Ports"))
            }.padding(.horizontal, 10).help(L("For this scan only, e.g. 8090 or 9000-9010")).disabled(model.isScanning)
        }
        Gap()
        ToolbarItem(placement: .primaryAction) {
            Button(model.isScanning ? L("Stop") : L("Scan")) { model.toggleScan() }.buttonStyle(.borderedProminent).disabled(model.rangeText.isEmpty)
        }
    }
}

/// Separates the glass areas of the toolbar on macOS 26 and later.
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
            Text(model.rangeText.isEmpty ? L("No Network Found") : model.rangeText).font(.title).bold().lineLimit(2).textSelection(.enabled)
            Text(model.rangeText.isEmpty ? L("Connect this Mac to a network.") : L("Suggested from \(model.adapterLabel). You can change the adapter and range above."))
                .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 320)
            Button(L("Scan Network")) { model.startScan() }.buttonStyle(.borderedProminent).controlSize(.extraLarge).keyboardShortcut(.defaultAction).padding(.top, 14).disabled(model.rangeText.isEmpty)
        }.frame(maxWidth: .infinity, maxHeight: .infinity).padding()
    }
}

struct StatusBar: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        Divider()
        HStack {
            if model.isScanning {
                Text(model.needsPermission ? L("Waiting for access to the local network") : model.phase)
                Spacer()
                ProgressView(value: model.progress).frame(width: 180).controlSize(.small)
            } else if let end = model.watch?.end {
                Text(L("Runs until you leave this page, until \(end.formatted(date: .omitted, time: .shortened)) at the latest")); Spacer()
            } else if let notice = model.notice { Text(notice); Spacer() }
            else if model.watch != nil { Text(L("Does not run in the background")); Spacer() }
            else if model.hasScanned { Text(model.summary).lineLimit(1).truncationMode(.tail).help(model.summary).textSelection(.enabled); Spacer() }
            else if let last = model.history.lastScan { Text(L("Last scan: \(last.formatted(date: .long, time: .shortened))")); Spacer() }
            else { Text(L("No scans on this Mac yet")); Spacer() }
        }.font(.callout).foregroundStyle(.secondary).padding(.horizontal, 14).frame(height: 30)
    }
}
