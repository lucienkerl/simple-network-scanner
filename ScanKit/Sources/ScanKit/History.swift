import Foundation

public struct KnownDevice: Codable, Sendable, Equatable {
    public var firstSeen: Date
    public var lastSeen: Date
    public var lastIP: IPv4
    public var customName: String?
    public var note: String?
    /// Name last found on the network. Helps when a device does not answer Bonjour or DNS during a scan.
    public var foundName: String?
    public var foundSource: NameSource?
}

public struct NetworkHistory: Codable, Sendable {
    public var lastScan: Date?
    /// Addresses already scanned completely. Only there can a device be "new".
    public var covered = IntervalSet()
    public var devices: [String: KnownDevice] = [:]
}

/// History per network. "New" means: never seen before in a range that was already scanned.
/// Devices once detected as new stay new until the app quits.
public struct ScanHistory: Codable, Sendable {
    public private(set) var networks: [String: NetworkHistory] = [:]
    private var sessionNew: Set<String> = []
    private var comparedWith: [String: Date] = [:]
    private enum CodingKeys: CodingKey { case networks }
    public init() {}

    private func id(_ d: Device) -> String { d.network + "|" + d.key }
    public func isNew(_ d: Device) -> Bool { sessionNew.contains(id(d)) }
    public func known(_ d: Device) -> KnownDevice? { networks[d.network]?.devices[d.key] }
    /// Looks up a MAC address in all networks, most recently seen first.
    public func known(mac: String) -> KnownDevice? { networks.values.compactMap { $0.devices[mac] }.max { $0.lastSeen < $1.lastSeen } }
    /// Time of the scan used for comparison in this session.
    public func baseline(_ network: String) -> Date? { comparedWith[network] }
    public var lastScan: Date? { networks.values.compactMap(\.lastScan).max() }

    public mutating func record(_ devices: [Device], addresses: IntervalSet, completed: Bool, at date: Date = Date()) {
        for (network, group) in Dictionary(grouping: devices, by: \.network) where !network.isEmpty {
            var entry = networks[network] ?? NetworkHistory()
            if comparedWith[network] == nil, let last = entry.lastScan { comparedWith[network] = last }
            // Local devices without a MAC (e.g. after a cancelled scan) cannot be recognized again and must not count as new.
            for d in group where d.mac != nil || network.hasPrefix("vpn ") {
                // Earlier versions stored some routed devices under their MAC.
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

    /// Adds a previously found name if this scan yielded only a web page title or no name at all.
    public func completed(_ d: Device) -> Device {
        guard d.mac != nil || d.network.hasPrefix("vpn "), d.names.keys.allSatisfy({ $0 >= .modbus }), let k = known(d), let name = k.foundName, let source = k.foundSource else { return d }
        var x = d
        x.names[source] = name
        x.evidence.removeAll { text in NameSource.allCases.contains { text == L("Name from: \($0.label)") } }
        x.evidence.append(L("Name from earlier scan: \(source.label)"))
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
    /// Devices seen before in the scanned range that are missing from this result.
    public func missing(from devices: [Device], in addresses: IntervalSet) -> [Missing] {
        let present = Set(devices.map(id))
        return Set(devices.map(\.network)).filter { !$0.isEmpty }.flatMap { network in
            (networks[network]?.devices ?? [:]).filter { !present.contains(network + "|" + $0.key) && addresses.contains($0.value.lastIP.raw) }.map { key, k in
                let mac = key.contains(":") ? key : nil, vendor = mac.flatMap { Vendors.isRandom($0) ? nil : Vendors.name(for: $0) }
                return Missing(network: network, key: key, name: k.customName ?? k.foundName ?? vendor.map { L("\($0) device") } ?? L("Unknown device"), ip: k.lastIP, mac: mac, vendor: vendor, note: k.note, lastSeen: k.lastSeen)
            }
        }
    }
    public mutating func forget(_ m: Missing) { networks[m.network]?.devices[m.key] = nil }

    public mutating func clear() { self = ScanHistory() }
}
