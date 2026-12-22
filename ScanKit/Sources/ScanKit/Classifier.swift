import Foundation

/// Alles, was über ein Gerät gesammelt wurde, bevor es eingeordnet wird.
struct Findings {
    var bonjour: BonjourInfo?
    var upnp: UPnP.Description?
    var pages: [UInt16: WebPage] = [:]
    var banner: String?
    var modbus: Modbus.Identity?
    var isRouter = false
    var product: ProductInfo?
    var snmp: SNMP.System?
}

enum Classifier {
    /// Produkte, die sich an Titel, Name oder UPnP-Angaben eindeutig erkennen lassen.
    private static let products: [(pattern: String, kind: String, category: Category?)] = [
        (#"remote console on lan|venus os|\bvenus\b"#, "Victron GX (Venus OS)", nil), (#"fritz!?box"#, "FRITZ!Box", .network), (#"\bopenwrt\b|\bluci\b"#, "OpenWrt-Router", .network),
        (#"\b(opnsense|pfsense)\b"#, "Firewall", .network), (#"\brouteros\b|\bmikrotik\b"#, "MikroTik-Gerät", .network), (#"home ?assistant"#, "Home Assistant", .computer), (#"loxberry"#, "LoxBerry", .computer),
        (#"pi-?hole"#, "Pi-hole", .computer), (#"adguard"#, "AdGuard Home", .computer), (#"homebridge"#, "Homebridge", .computer), (#"iobroker"#, "ioBroker", .computer), (#"node-red"#, "Node-RED", .computer),
        (#"\b(octoprint|mainsail|fluidd|klipper)\b"#, "3D-Drucker-Steuerung", .computer), (#"philips hue|hue bridge"#, "Philips Hue Bridge", nil), (#"homematic|\bccu[23]\b"#, "Homematic-Zentrale", nil),
        (#"\bsonos\b"#, "Sonos", nil), (#"magicmirror"#, "MagicMirror", .computer)
    ]
    private static func appleKind(_ model: String) -> (String, Category)? {
        for (prefix, kind, category) in [("iPhone", "iPhone", Category.phone), ("iPad", "iPad", .phone), ("AppleTV", "Apple TV", .other), ("AudioAccessory", "HomePod", .other), ("Mac", "Mac", .computer), ("iMac", "iMac", .computer)] where model.range(of: "^\(prefix)(Book|mini|Pro|Air)*\\d", options: .regularExpression) != nil { return (kind, category) }
        return nil
    }

    static func vendorFromName(_ name: String) -> String? {
        guard let range = name.range(of: #"[0-9A-Fa-f]{12}(?![0-9A-Za-z])"#, options: .regularExpression) else { return nil }
        let hex = String(name[range])
        // Reine Ziffernfolgen sind eher Seriennummern oder Datumsangaben.
        guard hex.contains(where: \.isLetter), !Vendors.isRandom(hex) else { return nil }
        return Vendors.name(for: hex)
    }

    static func apply(_ f: Findings, to d: inout Device) {
        let services = f.bonjour?.services ?? []
        // Hinter einem Router ist keine MAC sichtbar. Manche Geräte tragen sie aber im Namen, z. B. „ae504F94000002“.
        if d.mac == nil, d.vendor == nil { d.vendor = d.names.values.lazy.compactMap(vendorFromName).first }
        let vendor = d.vendor?.lowercased() ?? ""
        let titles = f.pages.values.compactMap(\.title).joined(separator: " ")
        let names = d.names.values.joined(separator: " ").lowercased()
        let hay = (titles + " " + names + " " + (f.upnp?.model ?? "") + " " + (f.upnp?.maker ?? "") + " " + (f.snmp?.description ?? "")).lowercased()
        func has(_ port: UInt16) -> Bool { d.ports.contains { $0.number == port } }
        func vendorIs(_ list: String...) -> Bool { list.contains { vendor.contains($0) } }
        func matches(_ pattern: String) -> Bool { hay.range(of: pattern, options: .regularExpression) != nil }
        d.services = services

        var why: [String] = [], kinds: [Category] = [], kind: String?
        if d.isRandomMAC { why.append("Zufällige MAC-Adresse, Hersteller verborgen") }
        else if let v = d.vendor { why.append(d.mac == nil ? "Hersteller laut MAC im Namen: \(v)" : "Hersteller laut MAC: \(v)") }

        let txt = f.bonjour?.txt ?? [:]
        let bonjourText = txt["_device-info._tcp"]?["model"] ?? txt["_airplay._tcp"]?["model"] ?? txt["_googlecast._tcp"]?["md"] ?? txt["_ipp._tcp"]?["ty"] ?? txt["_hap._tcp"]?["md"]
        // Samba meldet Platzhalter, damit der Finder ein Symbol zeigt.
        let bonjourModel = bonjourText.flatMap { ["MacSamba", "Xserve", "RackMac", "TimeCapsule"].contains(where: $0.hasPrefix) ? nil : $0 }
        let hikvision = d.names.values.lazy.compactMap(Identify.hikvisionModel).first
        d.model = f.product?.model ?? hikvision ?? f.modbus?.product ?? f.upnp?.model ?? bonjourModel
        d.firmware = f.product?.firmware ?? txt["_esphomelib._tcp"]?["version"] ?? f.modbus?.revision
        // AirPlay-Empfänger anderer Hersteller geben sich als Apple TV aus.
        let apple = vendor.isEmpty || vendor.contains("apple") ? bonjourModel.flatMap(appleKind) : nil
        let product = products.first { matches($0.pattern) }

        // ESP
        let firmware: String? = services.contains("_esphomelib._tcp") || has(6053) ? "ESPHome"
            : services.contains("_wled._tcp") || matches(#"\bwled\b"#) ? "WLED"
            : services.contains("_shelly._tcp") || matches(#"\bshelly"#) ? "Shelly"
            : matches("tasmota") ? "Tasmota" : nil
        if vendor.contains("espressif") || firmware != nil || matches(#"\besp[-_]?(32|8266|[0-9a-f]{6})"#) {
            kinds.append(.esp)
            kind = f.product.flatMap { ["Shelly", "WLED", "Tasmota", "ESPHome"].contains($0.source) ? $0.kind : nil } ?? firmware.map { $0 == "Shelly" ? "Shelly" : "ESP mit \($0)" } ?? "ESP, Firmware unbekannt"
            if services.contains("_esphomelib._tcp") { why.append("Bonjour meldet ESPHome") } else if has(6053) { why.append("Port 6053 (ESPHome) ist offen") }
            if services.contains("_wled._tcp") { why.append("Bonjour meldet WLED") }
            if let board = f.bonjour?.txt["_esphomelib._tcp"]?["board"] { why.append("Board: \(board)") }
        }
        // Modbus
        if let modbus = f.modbus {
            kinds.append(.modbus)
            let label = [modbus.vendor, modbus.product].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " ")
            kind = kind ?? (!label.isEmpty ? label : product?.kind ?? "Modbus-TCP-Gerät")
            why.append(label.isEmpty ? "Antwortet auf Modbus-Anfragen" : "Modbus-Kennung: \(label)")
        } else if has(502) {
            kinds.append(.modbus); kind = kind ?? product?.kind ?? "Vermutlich Modbus TCP"
            why.append("Port 502 (Modbus) ist offen")
        }
        // Router und Netzwerktechnik
        let isUniFi = titles.localizedCaseInsensitiveContains("UniFi OS") || matches(#"\b(usw|uap|udm|uxg|ucg)-|\bu[67][ -]?(pro|lr|lite|plus|mesh|iw|enterprise|outdoor)"#)
        if f.isRouter { kinds.append(.network); kind = kind ?? (product?.category == .network ? product?.kind : nil) ?? (isUniFi ? "UniFi-Router" : "Router"); why.append("Ist der Router dieses Netzes") }
        else if vendorIs("ubiquiti", "avm ", "mikrotik", "tp-link", "netgear", "zyxel", "cisco", "aruba", "d-link", "lancom", "ruckus", "juniper") {
            kinds.append(.network); kind = kind ?? "Netzwerkgerät"
        } else if isUniFi {
            kinds.append(.network); kind = kind ?? (titles.localizedCaseInsensitiveContains("UniFi OS") ? "UniFi-Konsole" : "UniFi-Gerät")
            why.append("Name oder Weboberfläche von UniFi")
        }
        if let product, product.category == .network, !kinds.contains(.network) { kinds.append(.network); kind = kind ?? product.kind }
        if let text = f.snmp?.description, !kinds.contains(.network), text.range(of: #"\b(switch|router|access point|firewall|gateway)\b"#, options: [.regularExpression, .caseInsensitive]) != nil { kinds.append(.network); kind = kind ?? "Netzwerkgerät" }
        // Kameras
        // Ein NAS mit Videoaufzeichnung bietet ebenfalls einen Videostream an.
        let isServer = d.ports.contains { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") }
        if has(554) && !isServer || services.contains("_axis-video._tcp") || vendorIs("reolink", "hikvision", "dahua", "axis comm", "amcrest") {
            kinds.append(.camera); kind = kind ?? (hikvision != nil ? "Hikvision-Kamera" : "Kamera")
            if has(554) { why.append("Port 554 (Videostream) ist offen") }
        }
        if hikvision != nil, !kinds.contains(.camera), !isServer { kinds.append(.camera); kind = kind ?? "Hikvision-Gerät" }
        // Mobilgeräte
        let isPhone = apple?.1 == .phone || services.contains("_apple-mobdev2._tcp") || names.range(of: #"\b(iphone|ipad|android|galaxy|pixel)"#, options: .regularExpression) != nil
        if isPhone { kinds.append(.phone); kind = kind ?? apple?.0 ?? "Mobilgerät"; why.append("Name oder Bonjour-Dienst eines Mobilgeräts") }
        // Computer und Server
        let isLoxone = vendorIs("loxone")
        if isLoxone { kind = kind ?? (f.product?.source == "Loxone" ? f.product?.kind : nil) ?? f.upnp?.model ?? "Loxone-Gerät" }
        let isMac = d.names[.own] != nil || apple?.1 == .computer || names.range(of: #"(macbook|imac|mac-?mini|mac-?studio|\bmbp\b)"#, options: .regularExpression) != nil
        if d.names[.own] != nil { kind = "Dieser Mac" } else if isMac { kind = kind ?? "Mac" }
        let isVM = vendorIs("proxmox", "vmware", "parallels", "qemu", "xensource")
        let isComputer = !isLoxone && (product?.category == .computer || isMac || isVM || has(445) || has(3389) || has(5900) || services.contains("_workstation._tcp") || vendorIs("synology", "qnap", "raspberry", "proxmox")
            || d.ports.contains { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") } || (has(22) && kinds.isEmpty))
        // Drucker. Computer geben Drucker frei und zählen deshalb nicht.
        // Port 9100 nutzt auch die Serverüberwachung „node_exporter“, mit SSH ist es daher kein Drucker.
        let offersPrinting = has(9100) || has(631) || services.contains("_pdl-datastream._tcp") || services.contains("_ipp._tcp")
        if offersPrinting, !isMac, !has(22), !has(5000), !has(5001) {
            kinds.append(.printer); kind = kind ?? "Drucker"; why.append("Bietet einen Druckdienst an")
        } else if isComputer, !isPhone, !kinds.contains(.esp), !kinds.contains(.camera), !kinds.contains(.network) || !f.isRouter && (has(445) || has(3389)) {
            kinds.append(.computer)
            let server = d.ports.first { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") }?.service
            kind = server ?? product?.kind ?? kind ?? (vendorIs("raspberry") ? "Raspberry Pi" : isVM ? "Virtuelle Maschine" : "Computer oder Server")
        }
        if kinds.isEmpty, kind == nil { kind = product?.kind ?? apple?.0 ?? f.product?.kind }
        if let info = f.product { why.append("\(info.source) meldet: " + [info.kind, info.firmware.map { "Version \($0)" }].compactMap { $0 }.joined(separator: ", ")) }
        if let hikvision { why.append("Modell laut Name: \(hikvision)") }
        if f.product == nil, let bonjourModel { why.append("Bonjour meldet Modell: \(bonjourModel)") }
        if let text = f.snmp?.description { why.append("SNMP meldet: \(text)") }
        if let name = f.pages.sorted(by: { $0.key < $1.key }).lazy.compactMap({ $0.value.certificate }).first { why.append("Zertifikat ausgestellt für: \(name)") }
        if let model = f.upnp?.model {
            why.append("UPnP meldet: \([f.upnp?.maker, model].compactMap { $0 }.joined(separator: " "))")
            if kinds.isEmpty, kind == nil { kind = model }
        }
        for (port, page) in f.pages.sorted(by: { $0.key < $1.key }) { if let title = page.title { why.append("Weboberfläche auf Port \(port): „\(title)“"); break } }
        if let banner = f.banner { why.append("SSH meldet: \(banner)") }
        if let source = d.names.keys.min(), source != .own { why.append("Name von: \(source.label)") }
        if d.answeredPing { why.append("Antwortet auf Ping") }
        else if !d.ports.isEmpty { why.append("Kein Ping, aber offene Ports") }
        else if d.inARP { why.append("Kein Ping, nur über ARP gefunden") }
        else { why.append("Kein Ping, lehnt aber Verbindungen ab") }

        d.evidence = why
        d.categories = kinds.isEmpty ? [.other] : kinds
        d.kind = kind ?? (d.isRandomMAC ? "Gerät mit privater Adresse" : "Unbekannter Gerätetyp")
    }
}
