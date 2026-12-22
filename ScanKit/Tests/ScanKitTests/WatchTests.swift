import Testing
import Foundation
@testable import ScanKit

@Suite struct WatchTests {
    let net = CIDR(IPv4("10.0.0.0")!, prefix: 24)
    let a = "24:6F:28:00:00:01", b = "24:6F:28:00:00:02", router = "24:6F:28:00:00:FF"
    func ip(_ t: String) -> IPv4 { IPv4(t)! }
    func state(_ mode: WatchMode = .plugIn) -> WatchState { WatchState(mode: mode, networks: [net], ignored: [router]) }

    @Test func reportsOnlyNewDevices() {
        var s = state()
        s.observe(Frame(mac: a, ip: ip("10.0.0.5"))); s.endRound(answered: [a: ip("10.0.0.5")]); s.ready()
        s.observe(Frame(mac: a, ip: ip("10.0.0.5"))); s.observe(Frame(mac: router, ip: ip("192.168.1.1")))
        #expect(s.items.isEmpty)
        s.observe(Frame(mac: b, ip: ip("10.0.0.9")))
        #expect(s.items[b]?.ip == ip("10.0.0.9") && s.items[b]?.reason == .new && s.items[b]?.isForeign == false && s.items.count == 1)
        s.observe(Frame(mac: a, ip: ip("10.0.0.6")))
        #expect(s.items[a]?.reason == .moved)
    }
    @Test func returningDevices() {
        var s = state(), quick = state()
        for _ in 0..<1 { s.observe(Frame(mac: a, ip: ip("10.0.0.5"))); s.endRound(answered: [a: ip("10.0.0.5")]); quick = s }
        s.ready(); quick.ready()
        for _ in 0..<2 { s.endRound(answered: [:]) }
        s.endRound(answered: [a: ip("10.0.0.5")])
        #expect(s.items.isEmpty) // short dropouts do not count
        for _ in 0..<5 { s.endRound(answered: [:]) }
        s.endRound(answered: [a: ip("10.0.0.5")])
        #expect(s.items[a]?.reason == .returned)
        quick.observe(Frame(mac: a, isJoining: true))
        #expect(quick.items.isEmpty) // only renewed Wi-Fi
        quick.endRound(answered: [:]); quick.observe(Frame(mac: a, isJoining: true))
        #expect(quick.items[a]?.reason == .returned && quick.items[a]?.ip == ip("10.0.0.5"))
    }
    @Test func addressArrivesLater() {
        var s = state(); s.ready()
        s.observe(Frame(mac: a))
        #expect(s.items.isEmpty) // inconspicuous traffic without an address
        s.observe(Frame(mac: a, hostName: "esp-1", isJoining: true))
        #expect(s.items[a] != nil && s.items[a]?.ip == nil)
        s.observe(Frame(mac: a, ip: ip("169.254.3.4"))); #expect(s.items[a]?.isLinkLocal == true && s.items[a]?.isForeign == true)
        s.observe(Frame(mac: a, ip: ip("10.0.0.7"))); s.observe(Frame(mac: a, ip: ip("192.168.1.7")))
        #expect(s.items[a]?.ip == ip("10.0.0.7") && s.items[a]?.isForeign == false && s.items[a]?.hostName == "esp-1")
    }
    @Test func secondAddressAndSilentDevices() {
        var s = state(.foreign), p = state()
        s.observe(Frame(mac: a, ip: ip("10.0.0.5"))); s.observe(Frame(mac: a, ip: ip("10.10.10.97"))); s.observe(Frame(mac: b, ip: ip("10.10.10.98")))
        #expect(s.items[a]?.localIP == ip("10.0.0.5") && s.items[a]?.ip == ip("10.10.10.97") && s.items[b]?.localIP == nil)
        s.observe(Frame(mac: b, ip: ip("10.0.0.6")))
        #expect(s.items[b]?.localIP == ip("10.0.0.6"))
        p.observe(Frame(mac: a, ip: ip("10.0.0.5"))); p.observe(Frame(mac: b, ip: ip("10.0.0.6"))); p.endRound(answered: [a: ip("10.0.0.5")])
        #expect(p.silent == [ip("10.0.0.6")])
        p.endRound(answered: [b: ip("10.0.0.6")]); p.ready(); p.endRound(answered: [b: ip("10.0.0.6")])
        #expect(p.silent.isEmpty && p.items.isEmpty)
    }
    @Test func earlierForeignDevices() {
        var s = WatchState(mode: .plugIn, networks: [net], ignored: [], seen: [a]); s.ready()
        s.observe(Frame(mac: a, ip: ip("169.254.7.217"))); s.observe(Frame(mac: b, ip: ip("192.168.1.10")))
        #expect(s.items[a] == nil && s.items[b]?.hasAnnounced == false)
        s.observe(Frame(mac: a, ip: ip("169.254.7.217"), isAnnouncing: true)); s.observe(Frame(mac: b, ip: ip("192.168.1.10"), isAnnouncing: true))
        #expect(s.items[a]?.reason == .returned && s.items[b]?.hasAnnounced == true && s.items[b]?.reason == .new)
    }
    @Test func foreignMode() {
        var s = state(.foreign)
        s.observe(Frame(mac: a, ip: ip("10.0.0.5"))); s.observe(Frame(mac: b, ip: ip("192.168.1.10")))
        #expect(Array(s.items.keys) == [b] && s.items[b]?.isForeign == true)
        for i in 1...20 { s.observe(Frame(mac: a, ip: ip("192.168.2.\(i)"))) }
        #expect(Array(s.items.keys) == [b]) // Proxy-ARP
    }

    let source: [UInt8] = [0x24, 0x6F, 0x28, 0, 0, 1]
    @Test func arpFrames() {
        var d = Frame.arpProbe(from: source, for: ip("192.168.1.10"))
        #expect(d.count == 60 && Array(d[38..<42]) == [192, 168, 1, 10])
        #expect(Frame.parse(d) == Frame(mac: a, isJoining: true))
        d.replaceSubrange(28..<32, with: [192, 168, 1, 10])
        #expect(Frame.parse(d) == Frame(mac: a, ip: ip("192.168.1.10"), isAnnouncing: true))
        var other = d; other[41] = 1
        #expect(Frame.parse(other)?.isAnnouncing == false)
        d.insert(contentsOf: [0x81, 0, 0, 5], at: 12)
        #expect(Frame.parse(d)?.ip == ip("192.168.1.10"))
        for n in 0..<d.count { _ = Frame.parse(Array(d.prefix(n))) }
    }
    @Test func dhcpDiscover() {
        let head: [UInt8] = [UInt8](repeating: 255, count: 6) + source + [8, 0, 0x45, 0, 1, 44, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 0, 68, 0, 67, 1, 24, 0, 0]
        let bootp: [UInt8] = [1, 1, 6, 0] + [UInt8](repeating: 0, count: 232) + [0x63, 0x82, 0x53, 0x63]
        let d = head + bootp + [53, 1, 1, 0, 12, 5] + Array("esp-1".utf8) + [255]
        #expect(Frame.parse(d) == Frame(mac: a, hostName: "esp-1", isJoining: true))
        for n in 0..<d.count { _ = Frame.parse(Array(d.prefix(n))) }
    }
    @Test func bufferSplitting() {
        func record(_ n: Int) -> [UInt8] {
            var h = [UInt8](repeating: 0, count: 18); h[8] = UInt8(n); h[12] = UInt8(n); h[16] = 18
            let r = h + [UInt8](repeating: UInt8(n), count: n); return r + [UInt8](repeating: 0, count: (4 - r.count % 4) % 4)
        }
        #expect(PacketAccess.split(record(61) + record(42)).map(\.count) == [61, 42])
        #expect(PacketAccess.split(Array(record(61).prefix(40))).isEmpty)
    }
    @Test func temporaryAddress() {
        let t = TemporaryAddress(for: ip("192.168.1.10"), interface: "en7", taken: [ip("192.168.1.239")])
        #expect(t.add == "sudo ifconfig en7 alias 192.168.1.238 255.255.255.0" && t.remove == "sudo ifconfig en7 -alias 192.168.1.238")
    }
}
