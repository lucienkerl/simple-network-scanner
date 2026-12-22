import SwiftUI
import ScanKit

/// Bekannte Geräte, die im angezeigten Scan nicht geantwortet haben. Von hier lassen sie sich aufwecken.
struct MissingTable: View {
    typealias Item = ScanHistory.Missing
    @Environment(AppModel.self) private var model
    @State private var selection: Set<String> = []
    @State private var sortOrder: [KeyPathComparator<Item>] = [KeyPathComparator(\.lastSeen, order: .reverse)]

    var body: some View {
        let items = model.missing.sorted(using: sortOrder)
        VStack(spacing: 0) {
            HStack {
                Text("Früher gesehen, im angezeigten Scan ohne Antwort").foregroundStyle(.secondary)
                Spacer()
                Button("Aufwecken", systemImage: "power") { wake(selection) }
                    .disabled(!items.contains { selection.contains($0.id) && model.canWake($0.mac, $0.ip) }).help("Sendet ein Wake-on-LAN-Paket")
            }.padding(.horizontal, 14).frame(height: 42)
            Divider()
            Table(items, selection: $selection, sortOrder: $sortOrder) {
                TableColumn("Name", value: \.name, comparator: .localizedStandard) { item in
                    HStack { Text(item.name); if let note = item.note { Image(systemName: "note.text").foregroundStyle(.secondary).help(note).accessibilityLabel("Notiz: \(note)") } }
                }.width(min: 150, ideal: 230)
                TableColumn("Letzte IP-Adresse", value: \.ip) { Text($0.ip.description).monospacedDigit() }.width(min: 110, ideal: 120)
                TableColumn("Hersteller") { Text($0.vendor ?? "").foregroundStyle(.secondary) }.width(min: 90, ideal: 160)
                TableColumn("MAC-Adresse") { Text($0.mac ?? "").monospacedDigit().foregroundStyle(.secondary) }.width(min: 125, ideal: 135)
                TableColumn("Zuletzt gesehen", value: \.lastSeen) { Text($0.lastSeen.formatted(date: .abbreviated, time: .shortened)).foregroundStyle(.secondary) }.width(min: 130, ideal: 160)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                let chosen = items.filter { ids.contains($0.id) }
                if !chosen.isEmpty {
                    Button("Aufwecken (Wake-on-LAN)") { wake(ids) }.disabled(!chosen.contains { model.canWake($0.mac, $0.ip) })
                    Button("MAC-Adresse kopieren") { model.copy(chosen.compactMap(\.mac).joined(separator: "\n")) }.disabled(chosen.allSatisfy { $0.mac == nil })
                    Divider()
                    Button("Aus dem Verlauf entfernen") { model.forget(chosen); selection.subtract(ids) }
                }
            }
            .overlay {
                if items.isEmpty {
                    ContentUnavailableView(model.isScanning ? "Suche läuft" : "Alle bekannten Geräte haben geantwortet", systemImage: model.isScanning ? "network" : "checkmark.circle",
                                           description: Text(model.isScanning ? "Fehlende Geräte erscheinen nach dem Scan." : "Geräte aus früheren Scans dieses Bereichs erscheinen hier, sobald sie fehlen."))
                        .frame(maxWidth: .infinity, maxHeight: .infinity).background(.background)
                }
            }
        }
    }

    private func wake(_ ids: Set<String>) { model.wake(model.missing.filter { ids.contains($0.id) }.map { ($0.name, $0.mac, $0.ip) }) }
}
