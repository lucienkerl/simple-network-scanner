import Foundation

public struct KnownDevice: Codable, Sendable, Equatable {
    public var firstSeen: Date
    public var lastSeen: Date
    public var lastIP: IPv4
    public var customName: String?
    public var note: String?
    /// Zuletzt im Netz gefundener Name. Hilft, wenn ein Gerät bei einem Scan nicht auf Bonjour oder DNS antwortet.
    public var foundName: String?
    public var foundSource: NameSource?
}

public struct NetworkHistory: Codable, Sendable {
    public var lastScan: Date?
    /// Bereits vollständig gescannte Adressen. Nur dort kann ein Gerät „neu“ sein.
    public var covered = IntervalSet()
    public var devices: [String: KnownDevice] = [:]
}

/// Verlauf je Netz. „Neu“ heißt: in einem schon gescannten Bereich noch nie gesehen.
/// Einmal als neu erkannte Geräte bleiben es bis zum Beenden der App.
public struct ScanHistory: Codable, Sendable {
    public private(set) var networks: [String: NetworkHistory] = [:]
    private var sessionNew: Set<String> = []
    private var comparedWith: [String: Date] = [:]
    private enum CodingKeys: CodingKey { case networks }
    public init() {}

    private func id(_ d: Device) -> String { d.network + "|" + d.key }
    public func isNew(_ d: Device) -> Bool { sessionNew.contains(id(d)) }
    public func known(_ d: Device) -> KnownDevice? { networks[d.network]?.devices[d.key] }
    /// Sucht eine MAC-Adresse in allen Netzen, zuletzt gesehene zuerst.
    public func known(mac: String) -> KnownDevice? { networks.values.compactMap { $0.devices[mac] }.max { $0.lastSeen < $1.lastSeen } }
    /// Zeitpunkt des Scans, mit dem in dieser Sitzung verglichen wird.
    public func baseline(_ network: String) -> Date? { comparedWith[network] }
    public var lastScan: Date? { networks.values.compactMap(\.lastScan).max() }

    public mutating func record(_ devices: [Device], addresses: IntervalSet, completed: Bool, at date: Date = Date()) {
        for (network, group) in Dictionary(grouping: devices, by: \.network) where !network.isEmpty {
            var entry = networks[network] ?? NetworkHistory()
            if comparedWith[network] == nil, let last = entry.lastScan { comparedWith[network] = last }
            // Lokale Geräte ohne MAC (etwa nach einem Abbruch) sind nicht wiederzuerkennen und dürfen nicht als neu gelten.
            for d in group where d.mac != nil || network.hasPrefix("vpn ") {
                // Frühere Versionen haben manche geroutete Geräte unter ihrer MAC abgelegt.
                if let mac = d.mac, d.key != mac, let old = entry.devices.removeValue(forKey: mac), entry.devices[d.key] == nil { entry.devices[d.key] = old }
                if var known = entry.devices[d.key] {
                    known.lastSeen = date; known.lastIP = d.ip
                    entry.devices[d.key] = known
                } else {
                    entry.devices[d.key] = KnownDevice(firstSeen: date, lastSeen: date, lastIP: d.ip)
                    if entry.covered.contains(d.ip.raw) { sessionNew.insert(id(d)) }
                }
            }
            for d in group {
                if let best = d.names.min(by: { $0.key < $1.key }), best.key < .modbus { entry.devices[d.key]?.foundName = best.value; entry.devices[d.key]?.foundSource = best.key }
            }
            if completed { entry.lastScan = date; entry.covered = entry.covered.union(addresses) }
            networks[network] = entry
        }
    }

    /// Ergänzt einen früher gefundenen Namen, wenn dieser Scan nur einen Titel der Weboberfläche oder gar keinen Namen ergab.
    public func completed(_ d: Device) -> Device {
        guard d.mac != nil || d.network.hasPrefix("vpn "), d.names.keys.allSatisfy({ $0 >= .modbus }), let k = known(d), let name = k.foundName, let source = k.foundSource else { return d }
        var x = d
        x.names[source] = name
        x.evidence.removeAll { $0.hasPrefix("Name von:") }
        x.evidence.append("Name aus früherem Scan: \(source.label)")
        return x
    }

    public mutating func rename(_ d: Device, to name: String) {
        let text = name.trimmingCharacters(in: .whitespacesAndNewlines)
        networks[d.network]?.devices[d.key]?.customName = text.isEmpty ? nil : text
    }

    public mutating func setNote(_ d: Device, to text: String) {
        networks[d.network]?.devices[d.key]?.note = text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : text
    }

    public struct Missing: Identifiable, Sendable {
        public let network: String, key: String, name: String, ip: IPv4, mac: String?, vendor: String?, note: String?, lastSeen: Date
        public var id: String { network + "|" + key }
    }
    /// Früher gesehene Geräte im gescannten Bereich, die in diesem Ergebnis fehlen.
    public func missing(from devices: [Device], in addresses: IntervalSet) -> [Missing] {
        let present = Set(devices.map(id))
        return Set(devices.map(\.network)).filter { !$0.isEmpty }.flatMap { network in
            (networks[network]?.devices ?? [:]).filter { !present.contains(network + "|" + $0.key) && addresses.contains($0.value.lastIP.raw) }.map { key, k in
                let mac = key.contains(":") ? key : nil, vendor = mac.flatMap { Vendors.isRandom($0) ? nil : Vendors.name(for: $0) }
                return Missing(network: network, key: key, name: k.customName ?? k.foundName ?? vendor.map { "\($0)-Gerät" } ?? "Unbekanntes Gerät", ip: k.lastIP, mac: mac, vendor: vendor, note: k.note, lastSeen: k.lastSeen)
            }
        }
    }
    public mutating func forget(_ m: Missing) { networks[m.network]?.devices[m.key] = nil }

    public mutating func clear() { self = ScanHistory() }
}
