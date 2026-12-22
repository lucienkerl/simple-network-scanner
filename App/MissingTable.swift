import SwiftUI
import ScanKit

/// Known devices that did not respond in the scan shown. They can be woken up from here.
struct MissingTable: View {
    typealias Item = ScanHistory.Missing
    @Environment(AppModel.self) private var model
    @State private var selection: Set<String> = []
    @State private var sortOrder: [KeyPathComparator<Item>] = [KeyPathComparator(\.lastSeen, order: .reverse)]

    var body: some View {
        let items = model.missing.sorted(using: sortOrder)
        VStack(spacing: 0) {
            HStack {
                Text(L("Seen before, no response in the scan shown")).foregroundStyle(.secondary)
                Spacer()
                Button(L("Wake Up"), systemImage: "power") { wake(selection) }
                    .disabled(!items.contains { selection.contains($0.id) && model.canWake($0.mac, $0.ip) }).help(L("Sends a Wake-on-LAN packet"))
            }.padding(.horizontal, 14).frame(height: 42)
            Divider()
            Table(items, selection: $selection, sortOrder: $sortOrder) {
                TableColumn("Name", value: \.name, comparator: .localizedStandard) { item in
                    HStack { Text(item.name); if let note = item.note { Image(systemName: "note.text").foregroundStyle(.secondary).help(note).accessibilityLabel(L("Note: \(note)")) } }
                }.width(min: 150, ideal: 230)
                TableColumn(L("Last IP Address"), value: \.ip) { Text($0.ip.description).monospacedDigit() }.width(min: 110, ideal: 120)
                TableColumn(L("Vendor")) { Text($0.vendor ?? "").foregroundStyle(.secondary) }.width(min: 90, ideal: 160)
                TableColumn(L("MAC Address")) { Text($0.mac ?? "").monospacedDigit().foregroundStyle(.secondary) }.width(min: 125, ideal: 135)
                TableColumn(L("Last Seen"), value: \.lastSeen) { Text($0.lastSeen.formatted(date: .abbreviated, time: .shortened)).foregroundStyle(.secondary) }.width(min: 130, ideal: 160)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                let chosen = items.filter { ids.contains($0.id) }
                if !chosen.isEmpty {
                    Button(L("Wake Up (Wake-on-LAN)")) { wake(ids) }.disabled(!chosen.contains { model.canWake($0.mac, $0.ip) })
                    Button(L("Copy MAC Address")) { model.copy(chosen.compactMap(\.mac).joined(separator: "\n")) }.disabled(chosen.allSatisfy { $0.mac == nil })
                    Divider()
                    Button(L("Remove from History")) { model.forget(chosen); selection.subtract(ids) }
                }
            }
            .overlay {
                if items.isEmpty {
                    ContentUnavailableView(model.isScanning ? L("Searching") : L("All Known Devices Responded"), systemImage: model.isScanning ? "network" : "checkmark.circle",
                                           description: Text(model.isScanning ? L("Missing devices appear after the scan.") : L("Devices from earlier scans of this range appear here when they are missing.")))
                        .frame(maxWidth: .infinity, maxHeight: .infinity).background(.background)
                }
            }
        }
    }

    private func wake(_ ids: Set<String>) { model.wake(model.missing.filter { ids.contains($0.id) }.map { ($0.name, $0.mac, $0.ip) }) }
}
