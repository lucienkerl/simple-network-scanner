import SwiftUI
import ScanKit

struct DeviceTable: View {
    @Environment(AppModel.self) private var model
    typealias Row = AppModel.Row

    var body: some View {
        @Bindable var model = model
        let rows = model.visible, new = rows.filter(\.isNew), known = rows.filter { !$0.isNew }
        VStack(spacing: 0) {
        if !new.isEmpty { NewBanner(new: new) }
        Table(of: Row.self, selection: $model.selection, sortOrder: $model.sortOrder) {
            TableColumn("Name", value: \.name, comparator: .localizedStandard) { row in
                Label { HStack(spacing: 5) { Text(row.name).fontWeight(row.isNew ? .semibold : .regular); if let note = row.note { Image(systemName: "note.text").foregroundStyle(.secondary).help(note).accessibilityLabel(L("Note: \(note)")) } } } icon: {
                    Image(systemName: row.device.categories.first?.symbol ?? "shippingbox").foregroundStyle(row.isNew ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary)).frame(width: 20)
                }.help(row.device.kind)
            }.width(min: 150, ideal: 230)
            TableColumn(L("IP Address"), value: \.ip) { Text($0.ip.description).monospacedDigit().fontWeight($0.isNew ? .semibold : .regular) }.width(min: 95, ideal: 110)
            TableColumn(L("Vendor"), value: \.vendor, comparator: .localizedStandard) { Text($0.vendor).foregroundStyle($0.device.vendor == nil ? .secondary : .primary) }.width(min: 90, ideal: 140)
            TableColumn(L("MAC Address"), value: \.mac) { Text($0.mac).monospacedDigit().foregroundStyle(.secondary) }.width(min: 125, ideal: 135)
            TableColumn(L("Services"), value: \.services) { Text($0.services).foregroundStyle(.secondary).help($0.services) }.width(min: 100, ideal: 200)
        } rows: {
            if new.isEmpty { ForEach(known) } else {
                Section(L("New since last scan: \(new.count)")) { ForEach(new) }
                if !known.isEmpty { Section(L("Already known: \(known.count)")) { ForEach(known) } }
            }
        }
        .contextMenu(forSelectionType: IPv4.self) { ips in menu(ips) } primaryAction: { ips in
            if let ip = ips.first, let device = model.devices[ip] { model.open(device) }
        }
        .overlay { if rows.isEmpty { EmptyState().frame(maxWidth: .infinity, maxHeight: .infinity).background(.background) } }
        }
    }

    @ViewBuilder private func menu(_ ips: Set<IPv4>) -> some View {
        if !ips.isEmpty {
            let list = ips.sorted().compactMap { model.devices[$0] }
            Button(ips.count == 1 ? L("Copy IP Address") : L("Copy \(ips.count) IP Addresses")) { model.copy(list.map(\.ip.description).joined(separator: "\n")) }
            if let d = list.first, list.count == 1 {
                if let mac = d.mac { Button(L("Copy MAC Address")) { model.copy(mac) } }
                Divider()
                ForEach(d.ports.filter { $0.openWith != .none }, id: \.number) { port in Button(L("Open \(port.service) (Port \(port.number))")) { model.open(d, port) } }
                Divider()
                Button(L("Rename…")) { model.renaming = d }.disabled(model.isScanning)
                Button(L("Check All Ports")) { model.selection = ips; model.sweep(d) }.disabled(model.isScanning || model.sweepProgress(d) != nil)
                Button(L("Wake Up (Wake-on-LAN)")) { model.wake([(model.name(d), d.mac, d.ip)]) }.disabled(!model.canWake(d.mac, d.ip))
            }
        }
    }
}

private struct NewBanner: View {
    @Environment(AppModel.self) private var model
    let new: [AppModel.Row]
    var body: some View {
        HStack {
            Image(systemName: "sparkles").foregroundStyle(.tint)
            Text(new.count == 1 ? L("1 new device") : L("\(new.count) new devices")).bold()
            if let date = model.baseline { Text(L("Compared with \(date.formatted(date: .abbreviated, time: .shortened))")).foregroundStyle(.secondary) }
            Spacer()
            Button(new.count == 1 ? L("Copy IP Address") : L("Copy IP Addresses")) { model.copy(new.map(\.ip.description).joined(separator: "\n")) }
        }.padding(.horizontal, 14).frame(height: 40).background(.bar)
    }
}

private struct EmptyState: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        if model.needsPermission {
            ContentUnavailableView {
                Label(L("No Access to the Local Network"), systemImage: "lock.shield")
            } description: { Text(L("Allow access in the macOS prompt or in System Settings. The scan then starts on its own.")) } actions: { Button(L("Open System Settings")) { model.openPrivacySettings() } }
        } else if model.isScanning {
            ContentUnavailableView(L("Searching"), systemImage: "network", description: Text(L("Devices appear as soon as they respond.")))
        } else if let port = model.unscannedPorts.first {
            ContentUnavailableView {
                Label(L("Port \(port) Was Not Scanned"), systemImage: "questionmark.circle")
            } description: { Text(L("The last scan did not check this port.")) } actions: { Button(L("Scan Again with Port \(port)")) { model.scanMissingPorts() }.buttonStyle(.borderedProminent) }
        } else if model.devices.isEmpty {
            ContentUnavailableView(L("No Devices Found"), systemImage: "network.slash", description: Text(L("Nothing responded in this range.")))
        } else if model.sidebar == .new && model.filters.isEmpty && model.query.isEmpty {
            ContentUnavailableView(L("No New Devices"), systemImage: "sparkles", description: Text(model.baseline == nil ? L("This was the first scan of this network. New devices will appear here from the next scan on.") : L("Nothing has been added since the last scan.")))
        } else {
            ContentUnavailableView(L("No Matching Devices"), systemImage: "line.3.horizontal.decrease.circle", description: Text(L("Change the filter or the search.")))
        }
    }
}
