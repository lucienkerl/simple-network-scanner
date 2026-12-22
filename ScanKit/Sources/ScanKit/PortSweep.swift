import Foundation

/// Untersucht, was hinter einem offenen Port steckt.
enum PortInspector {
    /// Übliche Belegung. Nur ein Hinweis, denn auf jedem Port kann alles laufen.
    static let usual: [UInt16: String] = [
        21: "FTP", 23: "Telnet", 25: "SMTP", 110: "POP3", 111: "RPC", 135: "Windows RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 515: "LPD-Druck", 548: "AFP", 587: "SMTP", 873: "rsync", 993: "IMAPS",
        1400: "Sonos", 1880: "Node-RED", 2049: "NFS", 2375: "Docker", 3000: "Grafana", 3306: "MySQL", 3493: "NUT (USV)", 4840: "OPC UA", 5060: "SIP", 5353: "mDNS", 5357: "Windows-Gerätesuche", 5432: "PostgreSQL",
        6379: "Redis", 6668: "Tuya", 7000: "AirPlay", 8086: "InfluxDB", 8291: "MikroTik WinBox", 8554: "RTSP", 8581: "Homebridge", 9090: "Prometheus oder Cockpit", 9443: "Portainer", 32400: "Plex", 44818: "EtherNet/IP",
        47808: "BACnet", 49152: "UPnP", 62078: "iPhone-Sync", 102: "Siemens S7", 20000: "DNP3", 2404: "IEC 60870-5-104", 502: "Modbus"
    ]

    static func inspect(_ port: inout OpenPort, _ ip: IPv4, interface: UInt32?, entry: PortEntry?, _ f: inout Findings) {
        if port.openWith.isWeb {
            let first = port.number == 5000 ? "http" : port.openWith.scheme!
            guard let page = page(ip, port.number, first) else { if entry?.signature != nil { port.service = "Port \(port.number)"; port.openWith = .none }; return }
            f.pages[port.number] = page
            port.openWith = page.scheme == "https" ? .https : .http
            port.detail = page.title ?? page.server
            if let signature = entry?.signature {
                let text = (page.title ?? "") + (page.server ?? "") + page.body.prefix(20_000)
                if page.server?.contains("AirTunes") == true { port.service = "AirPlay"; port.openWith = .none }
                else if text.range(of: signature, options: [.regularExpression, .caseInsensitive]) == nil { port.service = page.scheme.uppercased() }
            }
        } else if port.openWith == .ssh {
            if let text = sshBanner(greeting(ip, port.number, interface)) { f.banner = text; port.detail = text }
        } else if port.service == "Modbus" {
            f.modbus = Modbus.identify(ip, port: port.number, interface: interface)
            port.detail = [f.modbus?.vendor, f.modbus?.product, f.modbus?.revision].compactMap { $0 }.joined(separator: " ")
        } else if port.service == "ESPHome" {
            if let info = Identify.esphome(ip, port: port.number, interface: interface) { f.product = info; port.detail = info.firmware.map { "Version \($0)" } }
        }
    }

    /// Für Ports ohne Eintrag in der Portliste: erst zuhören, dann eine Weboberfläche versuchen.
    static func explore(_ port: inout OpenPort, _ ip: IPv4, interface: UInt32?, _ f: inout Findings) {
        let hint = usual[port.number].map { "Üblich für \($0)" }
        let hello = greeting(ip, port.number, interface)
        if let text = sshBanner(hello) { port.service = "SSH"; port.openWith = port.number == 22 ? .ssh : .none; port.detail = text; return }
        let line = String(decoding: hello.prefix(200), as: UTF8.self).split(whereSeparator: \.isNewline).first.map { $0.filter { $0.isASCII && !($0.asciiValue! < 32) }.trimmingCharacters(in: .whitespaces) } ?? ""
        let isText = !hello.contains { $0 < 9 || $0 > 13 && $0 < 32 || $0 > 126 }
        if isText, line.count >= 4 { port.detail = String(line.prefix(80)); if line.hasPrefix("RFB ") { port.service = "Bildschirmfreigabe"; port.openWith = .vnc }; return }
        // Diese Dienste sprechen kein HTTP und sollen keine fremden Anfragen bekommen.
        if [102, 502, 2404, 4840, 20000, 44818, 47808, 9100, 515].contains(port.number) { port.detail = hint; return }
        guard let page = page(ip, port.number, "http"), page.status != 400 || page.title != nil else { port.detail = hint; return }
        f.pages[port.number] = page
        port.service = page.scheme.uppercased(); port.openWith = page.scheme == "https" ? .https : .http
        port.detail = page.title ?? page.server ?? hint
    }

    private static func page(_ ip: IPv4, _ port: UInt16, _ first: String) -> WebPage? {
        let pages = [first, first == "http" ? "https" : "http"].lazy.compactMap { WebProbe.fetch(URL(string: "\($0)://\(ip):\(port)/")!) }
        guard let page = pages.first else { return nil }
        // „Klartext an HTTPS-Port“ beantworten viele Server mit 400. Dann zählt die verschlüsselte Seite.
        if first == "http", page.status == 400, let secure = WebProbe.fetch(URL(string: "https://\(ip):\(port)/")!) { return secure }
        return page
    }
    private static func greeting(_ ip: IPv4, _ port: UInt16, _ interface: UInt32?) -> [UInt8] {
        TCPSession(ip, port, interface: interface, timeout: 1.5)?.exchange(timeout: 1.5) { $0.contains(10) } ?? []
    }
    private static func sshBanner(_ data: [UInt8]) -> String? {
        let line = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        return line.hasPrefix("SSH-") ? String(String(line.split(separator: "-", maxSplits: 2).last ?? "").prefix(60)) : nil
    }
}

/// Prüft alle 65.535 TCP-Ports eines einzelnen Geräts. `run` blockiert und gehört auf einen eigenen Thread.
public final class PortSweep: @unchecked Sendable {
    public let cancel = CancelFlag()
    private let device: Device, adapter: NetworkAdapter?, entries: [PortEntry]

    public init(_ device: Device, adapters: [NetworkAdapter], entries: [PortEntry]) {
        self.device = device; self.entries = entries
        adapter = adapters.first { $0.name == device.adapter && $0.network.contains(device.ip) } ?? adapters.first { $0.network.contains(device.ip) }
    }

    /// Liefert nil nach einem Abbruch.
    public func run(progress: @escaping @Sendable (Double) -> Void) -> [OpenPort]? {
        let ip = device.ip, index = adapter?.index, isLocal = adapter?.isLocal ?? false
        // Mikrocontroller haben nur wenige Verbindungen frei und starten bei zu vielen sonst neu.
        let isSmall = device.categories.contains(.esp) || device.categories.contains(.modbus) && !device.ports.contains { $0.number == 22 }
        let order = Array(1...1024) + Array(1025...65_535)
        var open: [UInt16] = [], reported = 0.0
        // Manche Geräte schweigen zu geschlossenen Ports. Dann bestimmt die Wartezeit die Dauer, deshalb richtet sie sich nach der gemessenen Antwortzeit.
        let wait = isLocal ? min(0.8, max(0.35, (device.latency ?? 0.1) * 12)) : min(2, max(0.8, (device.latency ?? 0.3) * 6))
        TCPScanner.run(count: order.count, probe: { Probe(ip: ip, port: UInt16(order[$0]), interface: index) }, parallel: isSmall ? 12 : isLocal ? 500 : 200,
                       timeout: wait, cancel: cancel,
                       progress: { let value = Double($0) / 65_535; if value - reported > 0.004 { reported = value; progress(value * 0.95) } }) { p, r, _ in if r == .open { open.append(p.port) } }
        if cancel.isCancelled { return nil }

        let known = Dictionary(device.ports.map { ($0.number, $0) }) { a, _ in a }
        // Vorher offene Ports bleiben stehen, auch wenn ein einzelner Versuch unter Last verloren ging.
        let numbers = Set(open).union(known.keys).sorted(), lock = NSLock(), queue = OperationQueue()
        var result = known, done = 0
        queue.maxConcurrentOperationCount = isSmall ? 1 : 8
        for number in numbers {
            queue.addOperation { [self] in
                defer { let n = lock.withLock { done += 1; return done }; progress(0.95 + 0.05 * Double(n) / Double(numbers.count)) }
                if known[number] != nil || cancel.isCancelled { return }
                let entry = entries.first { $0.parsed?.contains(UInt32(number)) == true }
                var port = OpenPort(number: number, service: entry?.name ?? "Port \(number)", openWith: entry?.openWith ?? .none), f = Findings()
                if let entry { PortInspector.inspect(&port, ip, interface: index, entry: entry, &f) } else { PortInspector.explore(&port, ip, interface: index, &f) }
                lock.withLock { result[number] = port }
            }
        }
        queue.waitUntilAllOperationsAreFinished()
        return cancel.isCancelled ? nil : result.values.sorted { $0.number < $1.number }
    }
}
