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
                Label { HStack(spacing: 5) { Text(row.name).fontWeight(row.isNew ? .semibold : .regular); if let note = row.note { Image(systemName: "note.text").foregroundStyle(.secondary).help(note).accessibilityLabel("Notiz: \(note)") } } } icon: {
                    Image(systemName: row.device.categories.first?.symbol ?? "shippingbox").foregroundStyle(row.isNew ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary)).frame(width: 20)
                }.help(row.device.kind)
            }.width(min: 150, ideal: 230)
            TableColumn("IP-Adresse", value: \.ip) { Text($0.ip.description).monospacedDigit().fontWeight($0.isNew ? .semibold : .regular) }.width(min: 95, ideal: 110)
            TableColumn("Hersteller", value: \.vendor, comparator: .localizedStandard) { Text($0.vendor).foregroundStyle($0.device.vendor == nil ? .secondary : .primary) }.width(min: 90, ideal: 140)
            TableColumn("MAC-Adresse", value: \.mac) { Text($0.mac).monospacedDigit().foregroundStyle(.secondary) }.width(min: 125, ideal: 135)
            TableColumn("Dienste", value: \.services) { Text($0.services).foregroundStyle(.secondary).help($0.services) }.width(min: 100, ideal: 200)
        } rows: {
            if new.isEmpty { ForEach(known) } else {
                Section("Neu seit dem letzten Scan: \(new.count)") { ForEach(new) }
                if !known.isEmpty { Section("Bereits bekannt: \(known.count)") { ForEach(known) } }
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
            Button(ips.count == 1 ? "IP-Adresse kopieren" : "\(ips.count) IP-Adressen kopieren") { model.copy(list.map(\.ip.description).joined(separator: "\n")) }
            if let d = list.first, list.count == 1 {
                if let mac = d.mac { Button("MAC-Adresse kopieren") { model.copy(mac) } }
                Divider()
                ForEach(d.ports.filter { $0.openWith != .none }, id: \.number) { port in Button("\(port.service) öffnen (Port \(String(port.number)))") { model.open(d, port) } }
                Divider()
                Button("Umbenennen …") { model.renaming = d }.disabled(model.isScanning)
                Button("Alle Ports prüfen") { model.selection = ips; model.sweep(d) }.disabled(model.isScanning || model.sweepProgress(d) != nil)
                Button("Aufwecken (Wake-on-LAN)") { model.wake([(model.name(d), d.mac, d.ip)]) }.disabled(!model.canWake(d.mac, d.ip))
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
            Text(new.count == 1 ? "1 neues Gerät" : "\(new.count) neue Geräte").bold()
            if let date = model.baseline { Text("Verglichen mit \(date.formatted(date: .abbreviated, time: .shortened))").foregroundStyle(.secondary) }
            Spacer()
            Button(new.count == 1 ? "IP-Adresse kopieren" : "IP-Adressen kopieren") { model.copy(new.map(\.ip.description).joined(separator: "\n")) }
        }.padding(.horizontal, 14).frame(height: 40).background(.bar)
    }
}

private struct EmptyState: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        if model.needsPermission {
            ContentUnavailableView {
                Label("Zugriff auf das lokale Netzwerk fehlt", systemImage: "lock.shield")
            } description: { Text("Erlaube den Zugriff in der Meldung von macOS oder in den Systemeinstellungen. Der Scan startet dann von selbst.") } actions: { Button("Systemeinstellungen öffnen") { model.openPrivacySettings() } }
        } else if model.isScanning {
            ContentUnavailableView("Suche läuft", systemImage: "network", description: Text("Geräte erscheinen, sobald sie antworten."))
        } else if let port = model.unscannedPorts.first {
            ContentUnavailableView {
                Label("Port \(port) wurde nicht gescannt", systemImage: "questionmark.circle")
            } description: { Text("Der letzte Scan hat diesen Port nicht geprüft.") } actions: { Button("Mit Port \(port) erneut scannen") { model.scanMissingPorts() }.buttonStyle(.borderedProminent) }
        } else if model.devices.isEmpty {
            ContentUnavailableView("Keine Geräte gefunden", systemImage: "network.slash", description: Text("In diesem Bereich hat nichts geantwortet."))
        } else if model.sidebar == .new && model.filters.isEmpty && model.query.isEmpty {
            ContentUnavailableView("Keine neuen Geräte", systemImage: "sparkles", description: Text(model.baseline == nil ? "Das war der erste Scan dieses Netzes. Ab dem nächsten Scan erscheinen hier neue Geräte." : "Seit dem letzten Scan ist nichts dazugekommen."))
        } else {
            ContentUnavailableView("Keine passenden Geräte", systemImage: "line.3.horizontal.decrease.circle", description: Text("Ändere den Filter oder die Suche."))
        }
    }
}
