import Foundation

/// Was ein Gerät über sich selbst verrät. Alle Abfragen lesen nur und senden keine Zugangsdaten.
struct ProductInfo: Equatable {
    var kind: String
    var name: String?
    var model: String?
    var firmware: String?
    var mac: String?
    var source: String
}

enum Identify {
    // MARK: Antworten auswerten

    static func normalizedMAC(_ text: String?) -> String? {
        guard let hex = text?.filter(\.isHexDigit).uppercased(), hex.count == 12, hex != "000000000000" else { return nil }
        return stride(from: 0, to: 12, by: 2).map { i in String(hex.dropFirst(i).prefix(2)) }.joined(separator: ":")
    }

    private static func object(_ body: String) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: Data(body.utf8))) as? [String: Any] }
    /// Werksnamen sagen nichts aus und verdrängen sonst bessere Namen.
    private static func ownName(_ value: Any?, defaults: String...) -> String? {
        guard let text = (value as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return nil }
        return defaults.contains { text.caseInsensitiveCompare($0) == .orderedSame } ? nil : String(text.prefix(60))
    }

    static func shelly(_ body: String) -> ProductInfo? {
        guard let o = object(body), let mac = normalizedMAC(o["mac"] as? String), o["type"] != nil || o["gen"] != nil || o["app"] != nil else { return nil }
        let model = (o["app"] as? String) ?? (o["type"] as? String)
        let firmware = (o["ver"] as? String) ?? (o["fw"] as? String).map { $0.split(separator: "/").last.map { String($0.split(separator: "-").first(where: { $0.hasPrefix("v") }) ?? $0) } ?? $0 }
        return ProductInfo(kind: model.map { "Shelly \($0)" } ?? "Shelly", name: ownName(o["name"]), model: (o["model"] as? String) ?? model, firmware: firmware, mac: mac, source: "Shelly")
    }

    static func wled(_ body: String) -> ProductInfo? {
        guard let o = object(body), let version = o["ver"] as? String, (o["brand"] as? String) == "WLED" || o["leds"] != nil else { return nil }
        let count = (o["leds"] as? [String: Any])?["count"] as? Int
        return ProductInfo(kind: count.map { "WLED mit \($0) LEDs" } ?? "WLED", name: ownName(o["name"], defaults: "WLED"), model: (o["arch"] as? String)?.uppercased(), firmware: version, mac: normalizedMAC(o["mac"] as? String), source: "WLED")
    }

    static func tasmota(_ body: String) -> ProductInfo? {
        guard let o = object(body), let firmware = o["StatusFWR"] as? [String: Any] else { return nil }
        let status = o["Status"] as? [String: Any], net = o["StatusNET"] as? [String: Any]
        let friendly = (status?["FriendlyName"] as? [String])?.first
        return ProductInfo(kind: "Tasmota", name: ownName(status?["DeviceName"], defaults: "Tasmota") ?? ownName(friendly, defaults: "Tasmota"), model: firmware["Hardware"] as? String,
                           firmware: (firmware["Version"] as? String)?.split(separator: "(").first.map(String.init), mac: normalizedMAC(net?["Mac"] as? String), source: "Tasmota")
    }

    static func loxone(_ body: String) -> ProductInfo? {
        guard body.contains("cfg/api"), let snr = body.firstMatch(of: #/snr['"\\]*\s*:\s*['"\\]*([0-9A-Fa-f:]{12,17})/#) else { return nil }
        let version = body.firstMatch(of: #/version['"\\]*\s*:\s*['"\\]*([0-9.]+)/#).map { String($0.1) }
        return ProductInfo(kind: "Loxone Miniserver", firmware: version, mac: normalizedMAC(String(snr.1)), source: "Loxone")
    }

    /// Antwort auf „Hello“ der ESPHome-Schnittstelle. Verschlüsselte Geräte antworten anders und liefern hier nichts.
    static func esphome(_ d: [UInt8]) -> ProductInfo? {
        var i = 0
        func varint() -> Int? {
            var value = 0, shift = 0
            while i < d.count, shift < 35 { let b = d[i]; i += 1; value |= Int(b & 0x7F) << shift; if b & 0x80 == 0 { return value }; shift += 7 }
            return nil
        }
        guard d.first == 0 else { return nil }
        i = 1
        guard let length = varint(), varint() == 2, i + length <= d.count else { return nil }
        let end = i + length
        var texts: [Int: String] = [:]
        while i < end, let tag = varint() {
            if tag & 7 == 0 { guard varint() != nil else { break } }
            else if tag & 7 == 2 { guard let n = varint(), n <= end - i else { break }; texts[tag >> 3] = String(decoding: d[i..<i + n], as: UTF8.self); i += n }
            else { break }
        }
        guard texts[3] != nil || texts[4] != nil else { return nil }
        return ProductInfo(kind: "ESP mit ESPHome", name: ownName(texts[4]), firmware: texts[3].flatMap { $0.firstMatch(of: #/v?(\d{4}\.[\w.]+)/#).map { String($0.1) } }, source: "ESPHome")
    }

    // MARK: Abfragen

    static func esphome(_ ip: IPv4, port: UInt16, interface: UInt32?) -> ProductInfo? {
        TCPSession(ip, port, interface: interface, timeout: 1.5).flatMap { esphome($0.exchange([0, 0, 1], timeout: 1.5) { $0.count > 2 && $0.count >= 3 + Int($0[1]) }) }
    }

    /// Fragt nur nach, wenn es schon einen Hinweis auf das Produkt gibt.
    static func web(_ ip: IPv4, _ device: Device, _ f: Findings) -> ProductInfo? {
        guard let port = device.ports.filter({ f.pages[$0.number] != nil }).min(by: { $0.number < $1.number }), let page = f.pages[port.number] else { return nil }
        let base = "\(page.scheme)://\(ip):\(port.number)"
        func get(_ path: String) -> String? { URL(string: base + path).flatMap { WebProbe.fetch($0) }.flatMap { $0.status == 200 ? $0.body : nil } }
        let vendor = (device.vendor ?? "").lowercased(), names = device.names.values.joined(separator: " ").lowercased()
        let text = ((page.title ?? "") + " " + (page.server ?? "") + " " + names + " " + page.body.prefix(20_000)).lowercased()
        let services = f.bonjour?.services ?? []
        if text.contains("shelly") || services.contains("_shelly._tcp") { if let r = get("/shelly").flatMap(shelly) { return r } }
        if text.contains("wled") || services.contains("_wled._tcp") { if let r = get("/json/info").flatMap(wled) { return r } }
        if text.contains("tasmota") { if let r = get("/cm?cmnd=Status%200").flatMap(tasmota) { return r } }
        if vendor.contains("loxone") || text.contains("loxone") { if let r = get("/jdev/cfg/api").flatMap(loxone) { return r } }
        if vendor.contains("espressif") || vendor.contains("shelly") || vendor.contains("allterco") { return get("/shelly").flatMap(shelly) }
        return nil
    }

    /// Hikvision verschlüsselt Modell und Seriennummer im Gerätenamen, z. B. „DS-2CD2386G2-ISU-SL20230101AAWR…“.
    static func hikvisionModel(_ name: String) -> String? {
        guard name.uppercased().hasPrefix("DS-"), let cut = name.range(of: #"20\d{6}[A-Z]{2}"#, options: .regularExpression) else { return nil }
        return String(name[..<cut.lowerBound])
    }
}

// MARK: SNMP

enum SNMP {
    struct System: Equatable { var description: String?; var name: String? }
    private static let base: [UInt8] = [0x2B, 6, 1, 2, 1, 1]

    private static func tlv(_ type: UInt8, _ body: [UInt8]) -> [UInt8] { [type, UInt8(body.count)] + body }
    /// Lesende Anfrage nach Beschreibung und Name mit der üblichen Kennung „public“.
    static let request: [UInt8] = {
        let items = [UInt8(1), 5].flatMap { tlv(0x30, tlv(6, base + [$0, 0]) + [5, 0]) }
        let pdu = tlv(0xA0, tlv(2, [0x2A]) + tlv(2, [0]) + tlv(2, [0]) + tlv(0x30, items))
        return tlv(0x30, tlv(2, [1]) + tlv(4, Array("public".utf8)) + pdu)
    }()

    static func parse(_ d: [UInt8]) -> System? {
        var result = System()
        func children(_ range: Range<Int>) -> [(UInt8, Range<Int>)]? {
            var list: [(UInt8, Range<Int>)] = [], i = range.lowerBound
            while i < range.upperBound {
                guard i + 2 <= range.upperBound else { return nil }
                let type = d[i]; var length = Int(d[i + 1]); i += 2
                if length & 0x80 != 0 {
                    let n = length & 0x7F
                    guard n > 0, n <= 2, i + n <= range.upperBound else { return nil }
                    length = d[i..<i + n].reduce(0) { $0 << 8 | Int($1) }; i += n
                }
                guard i + length <= range.upperBound else { return nil }
                list.append((type, i..<i + length)); i += length
            }
            return list
        }
        guard let top = children(0..<d.count)?.first, top.0 == 0x30, let message = children(top.1), message.count == 3, message[2].0 == 0xA2,
              let pdu = children(message[2].1), pdu.count == 4, let bindings = children(pdu[3].1) else { return nil }
        for (_, range) in bindings {
            guard let pair = children(range), pair.count == 2, pair[1].0 == 4 else { continue }
            let text = String(decoding: d[pair[1].1], as: UTF8.self).split(whereSeparator: { $0.isWhitespace || $0.asciiValue.map { $0 < 32 } ?? false }).joined(separator: " ")
            guard !text.isEmpty else { continue }
            if Array(d[pair[0].1]) == base + [1, 0] { result.description = String(text.prefix(120)) } else if Array(d[pair[0].1]) == base + [5, 0] { result.name = String(text.prefix(60)) }
        }
        return result == System() ? nil : result
    }
}

// MARK: Wake-on-LAN

public enum WakeOnLAN {
    public enum Failure: LocalizedError {
        case invalidMAC, notLocal, blocked
        public var errorDescription: String? {
            switch self {
            case .invalidMAC: "Für dieses Gerät ist keine feste MAC-Adresse bekannt."
            case .notLocal: "Wake-on-LAN funktioniert nur in einem Netz, mit dem dieser Mac direkt verbunden ist."
            case .blocked: "Das Weckpaket konnte nicht gesendet werden. Prüfe die Netzwerkverbindung und den Zugriff auf das lokale Netzwerk in den Systemeinstellungen."
            }
        }
    }
    static func packet(_ mac: String) -> [UInt8]? {
        let bytes = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else { return nil }
        return [UInt8](repeating: 0xFF, count: 6) + (0..<16).flatMap { _ in bytes }
    }
    public static func adapter(for ip: IPv4, in adapters: [NetworkAdapter]) -> NetworkAdapter? { adapters.first { $0.isLocal && $0.network.contains(ip) } }

    public static func wake(mac: String, lastIP: IPv4, adapters: [NetworkAdapter]) throws {
        guard let packet = packet(mac) else { throw Failure.invalidMAC }
        guard let adapter = adapter(for: lastIP, in: adapters) else { throw Failure.notLocal }
        let fd = Net.open(SOCK_DGRAM, interface: adapter.index)
        guard fd >= 0 else { throw Failure.blocked }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, 4)
        var sent = false
        for _ in 0..<3 {
            for target in [adapter.network.broadcast, IPv4(raw: .max)] where Net.send(fd, packet, to: target, port: 9) == 0 { sent = true }
            usleep(50_000)
        }
        if !sent { throw Failure.blocked }
    }
}

// MARK: CSV

public enum CSV {
    /// UTF-8 mit BOM, damit Excel Umlaute erkennt. Texte aus dem Netz dürfen keine Formeln auslösen.
    public static func make(_ rows: [[String]], separator: Character) -> Data {
        func field(_ text: String) -> String {
            var t = text
            if let first = t.first, "=+-@\t\r".contains(first) { t = "'" + t }
            return t.contains(where: { $0 == separator || $0 == "\"" || $0.isNewline }) ? "\"" + t.replacingOccurrences(of: "\"", with: "\"\"") + "\"" : t
        }
        return Data(("\u{FEFF}" + rows.map { $0.map(field).joined(separator: String(separator)) + "\r\n" }.joined()).utf8)
    }
}
