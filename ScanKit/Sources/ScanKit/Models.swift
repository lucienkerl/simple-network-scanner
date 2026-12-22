import Foundation

public enum OpenWith: String, Codable, Sendable, CaseIterable {
    case none = "Nichts", http = "HTTP", https = "HTTPS", ssh = "SSH", smb = "SMB", vnc = "VNC"
    public var scheme: String? {
        switch self { case .none: nil; case .http: "http"; case .https: "https"; case .ssh: "ssh"; case .smb: "smb"; case .vnc: "vnc" }
    }
    public var isWeb: Bool { self == .http || self == .https }
}

public struct PortEntry: Identifiable, Hashable, Codable, Sendable {
    public var id: UUID
    public var name: String
    public var ports: String
    public var openWith: OpenWith
    public var enabled: Bool
    /// Text, den eine echte Weboberfläche dieses Produkts enthält. Sonst wäre der Port allein nur ein Hinweis.
    public var signature: String?

    public init(_ name: String, _ ports: String, _ openWith: OpenWith = .none, signature: String? = nil, enabled: Bool = true) {
        id = UUID(); self.name = name; self.ports = ports; self.openWith = openWith; self.signature = signature; self.enabled = enabled
    }
    public var parsed: IntervalSet? { try? InputParser.ports(ports) }

    public static var defaults: [PortEntry] { [
        PortEntry("Modbus", "502"),
        PortEntry("ESPHome", "6053"),
        PortEntry("Proxmox VE", "8006", .https, signature: "proxmox"),
        PortEntry("Proxmox Backup Server", "8007", .https, signature: "proxmox"),
        PortEntry("Synology DSM", "5000, 5001", .https, signature: "synology|diskstation|syno"),
        PortEntry("Home Assistant", "8123", .http, signature: "home assistant"),
        PortEntry("HTTP", "80, 8080", .http),
        PortEntry("HTTPS", "443, 8443", .https),
        PortEntry("SSH", "22", .ssh),
        PortEntry("SMB", "445", .smb),
        PortEntry("DNS", "53"),
        PortEntry("RTSP", "554"),
        PortEntry("Drucken", "631, 9100"),
        PortEntry("MQTT", "1883, 8883"),
        PortEntry("Remotedesktop", "3389"),
        PortEntry("Bildschirmfreigabe", "5900", .vnc)
    ] }
}

public struct OpenPort: Hashable, Codable, Sendable {
    public let number: UInt16
    public var service: String
    public var openWith: OpenWith
    public var detail: String?
}

public enum Category: String, CaseIterable, Codable, Sendable {
    case esp = "ESP", modbus = "Modbus TCP", computer = "Computer", phone = "Mobilgeräte", camera = "Kameras", printer = "Drucker", network = "Netzwerk", other = "Sonstige"
}

public enum NameSource: Int, Codable, Sendable, Comparable {
    case own, mdns, dns, upnp, netbios, modbus, web, device, snmp
    /// Rohwerte stehen im gespeicherten Verlauf, deshalb ist die Rangfolge getrennt. Ein selbst vergebener Name im Gerät gilt am meisten.
    private var rank: Int { switch self { case .own: 0; case .device: 1; case .mdns: 2; case .dns: 3; case .snmp: 4; case .upnp: 5; case .netbios: 6; case .modbus: 7; case .web: 8 } }
    public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
    public var label: String {
        switch self { case .own: "Mac"; case .mdns: "Bonjour"; case .dns: "Router (DNS)"; case .upnp: "UPnP"; case .netbios: "NetBIOS"; case .modbus: "Modbus"; case .web: "Weboberfläche"; case .device: "Gerät selbst"; case .snmp: "SNMP" }
    }
}

public struct Device: Identifiable, Hashable, Sendable {
    public var id: IPv4 { ip }
    public let ip: IPv4
    public var mac: String?
    public var vendor: String?
    public var names: [NameSource: String] = [:]
    public var ports: [OpenPort] = []
    public var services: Set<String> = []
    public var evidence: [String] = []
    public var categories: [Category] = [.other]
    public var kind = "Unbekanntes Gerät"
    public var model: String?
    public var firmware: String?
    /// Zeitpunkt, zu dem alle Ports geprüft wurden.
    public var fullPortScan: Date?
    public var latency: Double?
    public var answeredPing = false
    public var inARP = false
    public var adapter = ""
    /// Kennung des Netzes für den Verlauf, z. B. MAC des Routers.
    public var network = ""

    public init(ip: IPv4) { self.ip = ip }

    public var isRandomMAC: Bool { mac.map(Vendors.isRandom) ?? false }
    public var name: String {
        if let best = names.min(by: { $0.key < $1.key })?.value { return best }
        if let vendor { return "\(vendor)-Gerät" }
        return "Unbekanntes Gerät"
    }
    /// Schlüssel für den Verlauf: MAC, sonst IP. Hinter einem Router ist die MAC nur manchmal zu erfahren, dort zählt immer die IP.
    public var key: String { network.hasPrefix("vpn ") ? ip.description : mac ?? ip.description }

    /// Übernimmt Ports einer vollständigen Prüfung, die ein normaler Scan gar nicht abfragt.
    public func keepingPorts(of old: Device, outside scanned: IntervalSet) -> Device {
        guard old.key == key, let date = old.fullPortScan else { return self }
        var x = self
        x.fullPortScan = date
        x.ports = (ports + old.ports.filter { p in !scanned.contains(UInt32(p.number)) && !ports.contains { $0.number == p.number } }).sorted { $0.number < $1.number }
        return x
    }

    /// Trifft auf Dienstnamen („Modbus“) oder Portnummern („502“) zu.
    public func speaks(_ filter: String) -> Bool {
        if let port = UInt16(filter) { return ports.contains { $0.number == port } }
        return ports.contains { $0.service == filter }
    }
    public var primaryPort: OpenPort? { ports.first { $0.openWith.isWeb } ?? ports.first { $0.openWith != .none } }
    public func url(for port: OpenPort) -> URL? {
        guard let scheme = port.openWith.scheme else { return nil }
        let isDefault = (scheme, port.number) == ("http", 80) || (scheme, port.number) == ("https", 443) || (scheme, port.number) == ("ssh", 22) || (scheme, port.number) == ("smb", 445) || (scheme, port.number) == ("vnc", 5900)
        return URL(string: "\(scheme)://\(ip)" + (isDefault ? "" : ":\(port.number)"))
    }
}
