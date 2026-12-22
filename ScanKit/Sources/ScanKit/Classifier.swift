import Foundation

/// Everything collected about a device before it is classified.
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
    /// Products that can be identified reliably by title, name or UPnP details.
    private static let products: [(pattern: String, kind: String, category: Category?)] = [
        (#"remote console on lan|venus os|\bvenus\b"#, "Victron GX (Venus OS)", nil), (#"fritz!?box"#, "FRITZ!Box", .network), (#"\bopenwrt\b|\bluci\b"#, L("OpenWrt router"), .network),
        (#"\b(opnsense|pfsense)\b"#, "Firewall", .network), (#"\brouteros\b|\bmikrotik\b"#, L("MikroTik device"), .network), (#"home ?assistant"#, "Home Assistant", .computer), (#"loxberry"#, "LoxBerry", .computer),
        (#"pi-?hole"#, "Pi-hole", .computer), (#"adguard"#, "AdGuard Home", .computer), (#"homebridge"#, "Homebridge", .computer), (#"iobroker"#, "ioBroker", .computer), (#"node-red"#, "Node-RED", .computer),
        (#"\b(octoprint|mainsail|fluidd|klipper)\b"#, "3D-Drucker-Steuerung", .computer), (#"philips hue|hue bridge"#, "Philips Hue Bridge", nil), (#"homematic|\bccu[23]\b"#, L("Homematic hub"), nil),
        (#"\bsonos\b"#, "Sonos", nil), (#"magicmirror"#, "MagicMirror", .computer)
    ]
    private static func appleKind(_ model: String) -> (String, Category)? {
        for (prefix, kind, category) in [("iPhone", "iPhone", Category.phone), ("iPad", "iPad", .phone), ("AppleTV", "Apple TV", .other), ("AudioAccessory", "HomePod", .other), ("Mac", "Mac", .computer), ("iMac", "iMac", .computer)] where model.range(of: "^\(prefix)(Book|mini|Pro|Air)*\\d", options: .regularExpression) != nil { return (kind, category) }
        return nil
    }

    static func vendorFromName(_ name: String) -> String? {
        guard let range = name.range(of: #"[0-9A-Fa-f]{12}(?![0-9A-Za-z])"#, options: .regularExpression) else { return nil }
        let hex = String(name[range])
        // Digits only are more likely serial numbers or dates.
        guard hex.contains(where: \.isLetter), !Vendors.isRandom(hex) else { return nil }
        return Vendors.name(for: hex)
    }

    static func apply(_ f: Findings, to d: inout Device) {
        let services = f.bonjour?.services ?? []
        // No MAC is visible behind a router. Some devices carry it in their name, though, e.g. "ae504F94000002".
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
        if d.isRandomMAC { why.append(L("Random MAC address, vendor hidden")) }
        else if let v = d.vendor { why.append(d.mac == nil ? L("Vendor from MAC in name: \(v)") : L("Vendor from MAC: \(v)")) }

        let txt = f.bonjour?.txt ?? [:]
        let bonjourText = txt["_device-info._tcp"]?["model"] ?? txt["_airplay._tcp"]?["model"] ?? txt["_googlecast._tcp"]?["md"] ?? txt["_ipp._tcp"]?["ty"] ?? txt["_hap._tcp"]?["md"]
        // Samba reports placeholders so that Finder shows an icon.
        let bonjourModel = bonjourText.flatMap { ["MacSamba", "Xserve", "RackMac", "TimeCapsule"].contains(where: $0.hasPrefix) ? nil : $0 }
        let hikvision = d.names.values.lazy.compactMap(Identify.hikvisionModel).first
        d.model = f.product?.model ?? hikvision ?? f.modbus?.product ?? f.upnp?.model ?? bonjourModel
        d.firmware = f.product?.firmware ?? txt["_esphomelib._tcp"]?["version"] ?? f.modbus?.revision
        // AirPlay receivers from other vendors pretend to be an Apple TV.
        let apple = vendor.isEmpty || vendor.contains("apple") ? bonjourModel.flatMap(appleKind) : nil
        let product = products.first { matches($0.pattern) }

        // ESP
        let firmware: String? = services.contains("_esphomelib._tcp") || has(6053) ? "ESPHome"
            : services.contains("_wled._tcp") || matches(#"\bwled\b"#) ? "WLED"
            : services.contains("_shelly._tcp") || matches(#"\bshelly"#) ? "Shelly"
            : matches("tasmota") ? "Tasmota" : nil
        if vendor.contains("espressif") || firmware != nil || matches(#"\besp[-_]?(32|8266|[0-9a-f]{6})"#) {
            kinds.append(.esp)
            kind = f.product.flatMap { ["Shelly", "WLED", "Tasmota", "ESPHome"].contains($0.source) ? $0.kind : nil } ?? firmware.map { $0 == "Shelly" ? "Shelly" : L("ESP running \($0)") } ?? L("ESP, unknown firmware")
            if services.contains("_esphomelib._tcp") { why.append(L("Bonjour reports ESPHome")) } else if has(6053) { why.append(L("Port 6053 (ESPHome) is open")) }
            if services.contains("_wled._tcp") { why.append(L("Bonjour reports WLED")) }
            if let board = f.bonjour?.txt["_esphomelib._tcp"]?["board"] { why.append("Board: \(board)") }
        }
        // Modbus
        if let modbus = f.modbus {
            kinds.append(.modbus)
            let label = [modbus.vendor, modbus.product].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " ")
            kind = kind ?? (!label.isEmpty ? label : product?.kind ?? L("Modbus TCP device"))
            why.append(label.isEmpty ? L("Responds to Modbus requests") : L("Modbus ID: \(label)"))
        } else if has(502) {
            kinds.append(.modbus); kind = kind ?? product?.kind ?? L("Probably Modbus TCP")
            why.append(L("Port 502 (Modbus) is open"))
        }
        // Routers and network equipment
        let isUniFi = titles.localizedCaseInsensitiveContains("UniFi OS") || matches(#"\b(usw|uap|udm|uxg|ucg)-|\bu[67][ -]?(pro|lr|lite|plus|mesh|iw|enterprise|outdoor)"#)
        if f.isRouter { kinds.append(.network); kind = kind ?? (product?.category == .network ? product?.kind : nil) ?? (isUniFi ? L("UniFi router") : "Router"); why.append(L("Is the router of this network")) }
        else if vendorIs("ubiquiti", "avm ", "mikrotik", "tp-link", "netgear", "zyxel", "cisco", "aruba", "d-link", "lancom", "ruckus", "juniper") {
            kinds.append(.network); kind = kind ?? L("Network device")
        } else if isUniFi {
            kinds.append(.network); kind = kind ?? (titles.localizedCaseInsensitiveContains("UniFi OS") ? L("UniFi console") : L("UniFi device"))
            why.append(L("UniFi name or web interface"))
        }
        if let product, product.category == .network, !kinds.contains(.network) { kinds.append(.network); kind = kind ?? product.kind }
        if let text = f.snmp?.description, !kinds.contains(.network), text.range(of: #"\b(switch|router|access point|firewall|gateway)\b"#, options: [.regularExpression, .caseInsensitive]) != nil { kinds.append(.network); kind = kind ?? L("Network device") }
        // Cameras
        // A NAS with video recording also offers a video stream.
        let isServer = d.ports.contains { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") }
        if has(554) && !isServer || services.contains("_axis-video._tcp") || vendorIs("reolink", "hikvision", "dahua", "axis comm", "amcrest") {
            kinds.append(.camera); kind = kind ?? (hikvision != nil ? L("Hikvision camera") : L("Camera"))
            if has(554) { why.append(L("Port 554 (video stream) is open")) }
        }
        if hikvision != nil, !kinds.contains(.camera), !isServer { kinds.append(.camera); kind = kind ?? L("Hikvision device") }
        // Mobile devices
        let isPhone = apple?.1 == .phone || services.contains("_apple-mobdev2._tcp") || names.range(of: #"\b(iphone|ipad|android|galaxy|pixel)"#, options: .regularExpression) != nil
        if isPhone { kinds.append(.phone); kind = kind ?? apple?.0 ?? L("Mobile device"); why.append(L("Name or Bonjour service of a mobile device")) }
        // Computers and servers
        let isLoxone = vendorIs("loxone")
        if isLoxone { kind = kind ?? (f.product?.source == "Loxone" ? f.product?.kind : nil) ?? f.upnp?.model ?? L("Loxone device") }
        let isMac = d.names[.own] != nil || apple?.1 == .computer || names.range(of: #"(macbook|imac|mac-?mini|mac-?studio|\bmbp\b)"#, options: .regularExpression) != nil
        if d.names[.own] != nil { kind = L("This Mac") } else if isMac { kind = kind ?? "Mac" }
        let isVM = vendorIs("proxmox", "vmware", "parallels", "qemu", "xensource")
        let isComputer = !isLoxone && (product?.category == .computer || isMac || isVM || has(445) || has(3389) || has(5900) || services.contains("_workstation._tcp") || vendorIs("synology", "qnap", "raspberry", "proxmox")
            || d.ports.contains { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") } || (has(22) && kinds.isEmpty))
        // Printers. Computers share printers and therefore do not count.
        // Port 9100 is also used by the server monitor "node_exporter", so with SSH it is not a printer.
        let offersPrinting = has(9100) || has(631) || services.contains("_pdl-datastream._tcp") || services.contains("_ipp._tcp")
        if offersPrinting, !isMac, !has(22), !has(5000), !has(5001) {
            kinds.append(.printer); kind = kind ?? L("Printer"); why.append(L("Offers a print service"))
        } else if isComputer, !isPhone, !kinds.contains(.esp), !kinds.contains(.camera), !kinds.contains(.network) || !f.isRouter && (has(445) || has(3389)) {
            kinds.append(.computer)
            let server = d.ports.first { $0.service.hasPrefix("Proxmox") || $0.service.hasPrefix("Synology") }?.service
            kind = server ?? product?.kind ?? kind ?? (vendorIs("raspberry") ? "Raspberry Pi" : isVM ? L("Virtual machine") : L("Computer or server"))
        }
        if kinds.isEmpty, kind == nil { kind = product?.kind ?? apple?.0 ?? f.product?.kind }
        if let info = f.product { let details = [info.kind, info.firmware.map { "Version \($0)" }].compactMap { $0 }.joined(separator: ", "); why.append(L("\(info.source) reports: \(details)")) }
        if let hikvision { why.append(L("Model from name: \(hikvision)")) }
        if f.product == nil, let bonjourModel { why.append(L("Bonjour reports model: \(bonjourModel)")) }
        if let text = f.snmp?.description { why.append(L("SNMP reports: \(text)")) }
        if let name = f.pages.sorted(by: { $0.key < $1.key }).lazy.compactMap({ $0.value.certificate }).first { why.append(L("Certificate issued for: \(name)")) }
        if let model = f.upnp?.model {
            why.append(L("UPnP reports: \([f.upnp?.maker, model].compactMap { $0 }.joined(separator: " "))"))
            if kinds.isEmpty, kind == nil { kind = model }
        }
        for (port, page) in f.pages.sorted(by: { $0.key < $1.key }) { if let title = page.title { why.append(L("Web interface on port \(port): “\(title)”")); break } }
        if let banner = f.banner { why.append(L("SSH reports: \(banner)")) }
        if let source = d.names.keys.min(), source != .own { why.append(L("Name from: \(source.label)")) }
        if d.answeredPing { why.append(L("Responds to ping")) }
        else if !d.ports.isEmpty { why.append(L("No ping, but open ports")) }
        else if d.inARP { why.append(L("No ping, found only via ARP")) }
        else { why.append(L("No ping, but refuses connections")) }

        d.evidence = why
        d.categories = kinds.isEmpty ? [.other] : kinds
        d.kind = kind ?? (d.isRandomMAC ? L("Device with private address") : L("Unknown device type"))
    }
}
