import Testing
import Foundation
@testable import ScanKit

@Suite struct ParserTests {
    @Test func addresses() throws {
        #expect(try InputParser.addresses("10.0.0.0/23").count == 510)
        #expect(try InputParser.addresses("10.0.1.77/23").ranges == [IPv4("10.0.0.1")!.raw...IPv4("10.0.1.254")!.raw])
        #expect(try InputParser.addresses("10.0.1.50-120").count == 71)
        #expect(try InputParser.addresses("10.0.1.50 - 10.0.2.1, 10.0.1.60").count == 208)
        #expect(try InputParser.addresses("192.168.1.5/32").count == 1)
        for bad in ["", "abc", "10.0.0", "10.0.0.256", "10.0.0.0/33", "10.0.0.0/8", "10.0.0.9-3", "10.0.0.0/24/1", "10.0.0.1-", "+1.2.3.4"] {
            #expect(throws: InputError.self, "\(bad)") { try InputParser.addresses(bad) }
        }
    }
    @Test func ports() throws {
        #expect(try InputParser.ports("80, 443,9000-9010").count == 13)
        #expect(try InputParser.ports("").isEmpty)
        for bad in ["0", "65536", "20-10", "a", "80-"] { #expect(throws: InputError.self, "\(bad)") { try InputParser.ports(bad) } }
    }
    @Test func defaultsAreValid() { #expect(PortEntry.defaults.allSatisfy { $0.parsed?.isEmpty == false }) }
}

@Suite struct ProtocolTests {
    @Test func dnsPointerWithCompression() {
        var d = DNSMessage.query([(DNSMessage.reverseName(IPv4("10.0.1.87")!), DNSMessage.ptr)], id: 7)
        d[2] = 0x81; d[7] = 1
        d += [0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, 9, 3] + Array("esp".utf8) + [3] + Array("lan".utf8) + [0]
        guard case .ptr(let name)? = DNSMessage.parse(d).first?.value else { Issue.record("kein PTR"); return }
        #expect(name.description == "esp.lan")
    }
    @Test func brokenDNSDoesNotCrash() {
        #expect(DNSMessage.parse([0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12]).isEmpty) // Schleife
        var seed = SystemRandomNumberGenerator()
        for _ in 0..<5000 { var d = (0..<Int.random(in: 0...80)).map { _ in UInt8.random(in: 0...255, using: &seed) }; if d.count > 7 { d[2] |= 0x80; d[4] = 0; d[5] = 1; d[6] = 0 }
            _ = DNSMessage.parse(d); _ = NetBIOS.parse(d); _ = Modbus.parse(d) }
    }
    @Test func modbus() {
        let reply: [UInt8] = [0, 1, 0, 0, 0, 18, 1, 0x2B, 0x0E, 1, 1, 0, 0, 2, 0, 4] + Array("WAGO".utf8) + [1, 3] + Array("750".utf8)
        #expect(Modbus.parse(reply) == .init(vendor: "WAGO", product: "750"))
        #expect(Modbus.parse([0, 1, 0, 0, 0, 3, 1, 0xAB, 1]) == .init())
        #expect(Modbus.parse(Array("HTTP/1.1 400".utf8)) == nil)
    }
    @Test func htmlTitle() { #expect(WebProbe.title("<html><TITLE lang=de>\n A &amp; B </TITLE>") == "A & B") }
    @Test func vendors() {
        #expect(Vendors.name(for: "24:6F:28:A1:B2:0C") == "Espressif")
        #expect(Vendors.isRandom("7A:1C:E9:40:D3:58")); #expect(!Vendors.isRandom("24:6F:28:A1:B2:0C"))
    }
}

@Suite struct ClassifierTests {
    private func device(_ mac: String, ports: [(UInt16, String)] = []) -> Device {
        var d = Device(ip: IPv4("10.0.0.5")!); d.mac = mac; d.vendor = Vendors.name(for: mac)
        d.ports = ports.map { OpenPort(number: $0.0, service: $0.1, openWith: .none) }
        return d
    }
    @Test func esp() { var d = device("24:6F:28:A1:B2:0C", ports: [(6053, "ESPHome")]); Classifier.apply(Findings(), to: &d); #expect(d.categories == [.esp]); #expect(d.kind == "ESP mit ESPHome") }
    @Test func modbus() { var d = device("00:30:DE:42:0B:6A", ports: [(502, "Modbus")]); Classifier.apply(Findings(modbus: .init()), to: &d); #expect(d.categories == [.modbus]) }
    @Test func nas() { var d = device("00:11:32:7B:90:2D", ports: [(445, "SMB"), (631, "Drucken"), (5001, "Synology DSM")]); Classifier.apply(Findings(), to: &d); #expect(d.categories == [.computer]); #expect(d.kind == "Synology DSM") }
    @Test func nodeExporterIsNoPrinter() { var d = device("BC:24:11:00:00:01", ports: [(22, "SSH"), (9100, "Port 9100")]); Classifier.apply(Findings(), to: &d); #expect(d.categories == [.computer]); #expect(d.kind == "Virtuelle Maschine") }
    @Test func printer() { var d = device("9C:AE:D3:00:00:01", ports: [(445, "SMB"), (631, "Drucken"), (9100, "Drucken")]); Classifier.apply(Findings(), to: &d); #expect(d.categories == [.printer]) }
    @Test func routedDevices() {
        func routed(_ name: String, _ ports: [(UInt16, String)], title: String? = nil) -> Device {
            var d = Device(ip: IPv4("172.20.30.9")!); d.names = [.dns: name]
            d.ports = ports.map { OpenPort(number: $0.0, service: $0.1, openWith: .none) }
            var f = Findings(); if let title { f.pages[443] = WebPage(scheme: "https", status: 200, title: title, server: nil, body: "") }
            Classifier.apply(f, to: &d); Classifier.apply(f, to: &d); return d
        }
        #expect(routed("USW-48-PoE", [(22, "SSH")]).categories == [.network])
        #expect(routed("U7ProMeeting", [(22, "SSH")]).categories == [.network])
        #expect(routed("unifi", [(53, "DNS")], title: "UniFi OS").kind == "UniFi-Konsole")
        #expect(routed("NVR", [(554, "RTSP"), (5000, "Synology DSM")]).categories == [.computer])
        #expect(routed("cam", [(554, "RTSP")]).categories == [.camera])
        let loxone = routed("ae504F94000002", [(22, "SSH")])
        #expect(loxone.vendor == "Loxone Electronics" && loxone.categories == [.other] && loxone.kind == "Loxone-Gerät")
        #expect(routed("DS-2CD2386G2-ISU-SL20230101AAWRFA1234567", [(554, "RTSP")]).vendor == nil)
        #expect(routed("signal-lamp-18", [(22, "SSH")]).categories == [.computer])
    }
    @Test func bonjourModels() {
        func kind(_ model: String, _ vendor: String?) -> Device {
            var d = Device(ip: IPv4("10.0.0.5")!); d.vendor = vendor; d.mac = "00:00:00:00:00:01"
            var f = Findings(); f.bonjour = BonjourInfo(txt: ["_airplay._tcp": ["model": model]]); Classifier.apply(f, to: &d); return d
        }
        #expect(kind("AppleTV14,1", "Apple").kind == "Apple TV" && kind("Mac16,6", nil).categories == [.computer] && kind("MacBookPro18,1", "Apple").categories == [.computer])
        #expect(kind("AppleTV3,2", "Amazon Technologies").kind != "Apple TV" && kind("MacSamba", "Loxone Electronics").model == nil)
    }
    @Test func webName() {
        func page(_ t: String) -> WebPage { WebPage(scheme: "https", status: 200, title: t, server: nil, body: "") }
        #expect(ScanEngine.webName([8006: page("pve1 - Proxmox Virtual Environment")]) == "pve1")
        #expect(ScanEngine.webName([80: page("Webinterface")]) == nil)
    }
    @Test func filter() { let d = device("00:30:DE:42:0B:6A", ports: [(502, "Modbus")]); #expect(d.speaks("502") && d.speaks("Modbus") && !d.speaks("50")) }
}

@Suite struct HistoryTests {
    private func device(_ mac: String, _ ip: String) -> Device { var d = Device(ip: IPv4(ip)!); d.mac = mac; d.network = "n"; return d }
    @Test func onlyNewAfterBaseline() throws {
        let net = try InputParser.addresses("10.0.0.0/24")
        let a = device("AA", "10.0.0.2"), b = device("BB", "10.0.0.3"), c = device("CC", "10.0.1.9")
        var h = ScanHistory()
        h.record([a], addresses: net, completed: true)
        #expect(!h.isNew(a)) // erster Scan: kein Vergleich
        h.record([a, b, c], addresses: net, completed: true)
        #expect(h.isNew(b)); #expect(!h.isNew(a)); #expect(!h.isNew(c)) // c liegt außerhalb des bisherigen Bereichs
        h.record([a, b], addresses: net, completed: true)
        #expect(h.isNew(b)) // bleibt in dieser Sitzung neu
        var next = try JSONDecoder().decode(ScanHistory.self, from: JSONEncoder().encode(h))
        next.record([a, b, device("AA", "10.0.0.77")], addresses: net, completed: true)
        #expect(!next.isNew(b)); #expect(next.baseline("n") != nil)
        #expect(!next.isNew(device("AA", "10.0.0.77"))) // neue IP, gleiches Gerät
    }
    @Test func missingMACIsNotNew() throws {
        let net = try InputParser.addresses("10.0.0.0/24"); var h = ScanHistory()
        h.record([device("AA", "10.0.0.2")], addresses: net, completed: true)
        var bare = Device(ip: IPv4("10.0.0.2")!); bare.network = "n"
        h.record([bare], addresses: net, completed: false)
        #expect(!h.isNew(bare)); #expect(h.known(bare) == nil)
        bare.network = "vpn 10.0.0.0/24" // geroutet: dort zählt die IP
        h.record([], addresses: net, completed: true); h.record([bare], addresses: net, completed: true)
        #expect(h.known(bare) != nil)
    }
    @Test func remembersFoundNames() throws {
        let net = try InputParser.addresses("10.0.0.0/24"); var h = ScanHistory()
        var full = device("AA", "10.0.0.2"); full.names = [.mdns: "wled-livingroom", .web: "WLED"]
        h.record([full], addresses: net, completed: true)
        var weak = device("AA", "10.0.0.2"); weak.names = [.web: "WLED"]
        h = try JSONDecoder().decode(ScanHistory.self, from: JSONEncoder().encode(h))
        h.record([weak], addresses: net, completed: true)
        #expect(h.completed(weak).name == "wled-livingroom")
        weak.names[.dns] = "neu"
        #expect(h.completed(weak).name == "neu") // aktueller Name aus dem Netz gewinnt
        #expect(h.completed(device("BB", "10.0.0.3")).names.isEmpty)
    }
    @Test func cancelledScanSetsNoBaseline() throws {
        let net = try InputParser.addresses("10.0.0.0/24"); var h = ScanHistory()
        h.record([device("AA", "10.0.0.2")], addresses: net, completed: false)
        h.record([device("BB", "10.0.0.3")], addresses: net, completed: true)
        #expect(!h.isNew(device("BB", "10.0.0.3")))
    }
}

@Suite struct IdentifyTests {
    @Test func shelly() {
        let two = Identify.shelly(#"{"name":"Wärmepumpe","id":"shellypro3em-a0dd6c000001","mac":"A0DD6C000001","model":"SPEM-003CEBEU","gen":2,"ver":"1.4.4","app":"Pro3EM"}"#)
        #expect(two == ProductInfo(kind: "Shelly Pro3EM", name: "Wärmepumpe", model: "SPEM-003CEBEU", firmware: "1.4.4", mac: "A0:DD:6C:00:00:01", source: "Shelly"))
        let one = Identify.shelly(#"{"type":"SHSW-25","mac":"E8DB84AABBCC","auth":true,"fw":"20230913-112234/v1.14.0-gcb84623"}"#)
        #expect(one?.kind == "Shelly SHSW-25" && one?.firmware == "v1.14.0" && one?.name == nil)
        #expect(Identify.shelly("<html>") == nil && Identify.shelly(#"{"mac":"E8DB84AABBCC"}"#) == nil)
    }
    @Test func wledTasmotaLoxone() {
        #expect(Identify.wled(#"{"ver":"0.15.0","leds":{"count":60},"name":"WLED","arch":"esp32","mac":"c8c9a3000001","brand":"WLED"}"#) == ProductInfo(kind: "WLED mit 60 LEDs", model: "ESP32", firmware: "0.15.0", mac: "C8:C9:A3:00:00:01", source: "WLED"))
        let t = Identify.tasmota(#"{"Status":{"DeviceName":"Pumpe","FriendlyName":["Tasmota"]},"StatusFWR":{"Version":"14.2.0(tasmota)","Hardware":"ESP8266EX"},"StatusNET":{"Mac":"FC:B4:67:00:00:01"}}"#)
        #expect(t?.name == "Pumpe" && t?.firmware == "14.2.0" && t?.mac == "FC:B4:67:00:00:01")
        let l = Identify.loxone(#"{"LL": { "control": "dev/cfg/api", "value": "{'snr': '50:4F:94:00:00:01', 'version':'14.5.12.7'}", "Code": "200"}}"#)
        #expect(l?.mac == "50:4F:94:00:00:01" && l?.firmware == "14.5.12.7")
    }
    @Test func esphomeHello() {
        func field(_ n: UInt8, _ t: String) -> [UInt8] { [n << 3 | 2, UInt8(t.utf8.count)] + Array(t.utf8) }
        let body: [UInt8] = [8, 1, 16, 10] + field(3, "esphome v2024.12.1") + field(4, "garage")
        let info = Identify.esphome([0, UInt8(body.count), 2] + body)
        #expect(info?.name == "garage" && info?.firmware == "2024.12.1")
        #expect(Identify.esphome([1, 0, 5]) == nil && Identify.esphome([0, 200, 2, 26]) == nil)
    }
    @Test func snmp() {
        func tlv(_ t: UInt8, _ b: [UInt8]) -> [UInt8] { [t, UInt8(b.count)] + b }
        func item(_ n: UInt8, _ v: String) -> [UInt8] { tlv(0x30, tlv(6, [0x2B, 6, 1, 2, 1, 1, n, 0]) + tlv(4, Array(v.utf8))) }
        let pdu = tlv(0xA2, tlv(2, [42]) + tlv(2, [0]) + tlv(2, [0]) + tlv(0x30, item(1, "USW-48, Switch") + item(5, "keller")))
        let reply = tlv(0x30, tlv(2, [1]) + tlv(4, Array("public".utf8)) + pdu)
        #expect(SNMP.parse(reply) == SNMP.System(description: "USW-48, Switch", name: "keller"))
        for n in 0..<reply.count { _ = SNMP.parse(Array(reply.prefix(n))) } // abgeschnittene Antworten dürfen nicht abstürzen
        #expect(SNMP.parse(SNMP.request) == nil)
    }
    @Test func sunSpec() {
        func pad(_ t: String, _ n: Int) -> [UInt8] { Array(t.utf8) + [UInt8](repeating: 0, count: n - t.utf8.count) }
        let data = Array("SunS".utf8) + [0, 1, 0, 66] + pad("Fronius", 32) + pad("Symo 10.0-3-M", 32) + pad("", 16) + pad("3.2", 16)
        #expect(Modbus.sunSpec([0, 1, 0, 0, 0, 107, 1, 3, 104] + data) == Modbus.Identity(vendor: "Fronius", product: "Symo 10.0-3-M", revision: "3.2"))
        #expect(Modbus.sunSpec([0, 1, 0, 0, 0, 3, 1, 0x83, 2]) == nil)
    }
    @Test func wakePacket() {
        let p = WakeOnLAN.packet("AA:BB:CC:DD:EE:0F")!
        #expect(p.count == 102 && p.prefix(6).allSatisfy { $0 == 255 } && Array(p.suffix(6)) == [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x0F] && WakeOnLAN.packet("10.0.0.1") == nil)
        #expect(CIDR(IPv4("10.0.1.9")!, prefix: 23).broadcast.description == "10.0.1.255")
    }
    @Test func csv() {
        let text = String(decoding: CSV.make([["Name", "Notiz"], ["=1+1", "a;b \"c\"\nd"]], separator: ";"), as: UTF8.self)
        #expect(text == "\u{FEFF}Name;Notiz\r\n'=1+1;\"a;b \"\"c\"\"\nd\"\r\n")
    }
    @Test func hikvision() { #expect(Identify.hikvisionModel("DS-2CD2386G2-ISU-SL20230101AAWRAC1234567") == "DS-2CD2386G2-ISU-SL"); #expect(Identify.hikvisionModel("DS-1") == nil) }
}

@Suite struct StageTwoHistoryTests {
    @Test func missingNotesAndRoutedKeys() throws {
        let net = try InputParser.addresses("10.0.0.0/24"); var h = ScanHistory()
        func device(_ mac: String?, _ ip: String, _ network: String = "n") -> Device { var d = Device(ip: IPv4(ip)!); d.mac = mac; d.network = network; return d }
        let a = device("AA:00:00:00:00:01", "10.0.0.2"), b = device("AA:00:00:00:00:02", "10.0.0.3")
        h.record([a, b], addresses: net, completed: true); h.setNote(b, to: "Keller")
        #expect(h.missing(from: [a], in: net).map(\.note) == ["Keller"])
        let other = try InputParser.addresses("10.0.0.50")
        #expect(h.missing(from: [a, b], in: net).isEmpty && h.missing(from: [a], in: other).isEmpty)
        // Geroutet: Eine nur manchmal lesbare MAC darf das Gerät nicht neu erscheinen lassen.
        h.record([device(nil, "10.0.0.9", "vpn x")], addresses: net, completed: true)
        let known = device("AA:00:00:00:00:09", "10.0.0.9", "vpn x"); h.record([known], addresses: net, completed: true)
        #expect(!h.isNew(known))
    }
    @Test func fullPortScanSurvivesRescan() throws {
        var old = Device(ip: IPv4("10.0.0.2")!); old.mac = "AA"; old.fullPortScan = Date()
        old.ports = [22, 80, 1880].map { OpenPort(number: $0, service: "x", openWith: .none) }
        var new = Device(ip: IPv4("10.0.0.7")!); new.mac = "AA"; new.ports = [OpenPort(number: 80, service: "HTTP", openWith: .http)]
        #expect(new.keepingPorts(of: old, outside: try InputParser.ports("22, 80")).ports.map(\.number) == [80, 1880]) // 22 wurde geprüft und ist zu
    }
}
