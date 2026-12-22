import Testing
import Foundation
@testable import ScanKit

@Suite struct RemoteTests {
    let site = RemoteSite(network: CIDR(IPv4("10.9.0.0")!, prefix: 24), target: "root@router")

    @Test func targets() {
        for good in ["router", "root@router", "pi@100.65.1.2", "root@router.example.ts.net:2222"] { #expect(RemoteSite.isValid(good), "\(good)") }
        for bad in ["", "-oProxyCommand=x", "root@-x", "a b", "a;b", "$(x)", "router:", "a@b@c", "a'b"] { #expect(!RemoteSite.isValid(bad), "\(bad)") }
    }
    @Test func lines() {
        #expect(RemoteRouter.parse("A 10.9.0.1/24 02:42:ac:11:00:02") == .address(IPv4("10.9.0.1")!, 24, mac: "02:42:AC:11:00:02"))
        #expect(RemoteRouter.parse("N 10.9.0.5 24:6f:28:00:00:01 REACHABLE") == .neighbor(.init(ip: IPv4("10.9.0.5")!, mac: "24:6F:28:00:00:01", isReachable: true)))
        #expect(RemoteRouter.parse("N 10.9.0.5 24:6f:28:00:00:01 STALE") == .neighbor(.init(ip: IPv4("10.9.0.5")!, mac: "24:6F:28:00:00:01", isReachable: false)))
        #expect(RemoteRouter.parse("D 1 10.9.0.5 AQI=") == .datagram(1, IPv4("10.9.0.5")!, [1, 2]))
        for bad in ["", "N", "N x y z", "D 1 2 3", "Willkommen auf dem Server", "A kaputt"] { #expect(RemoteRouter.parse(bad) == nil) }
    }
    @Test func failures() {
        #expect(RemoteFailure.explain("Host key verification failed.\r\n", "r").message.contains("Schlüssel des Routers"))
        #expect(RemoteFailure.explain("root@r: Permission denied (publickey).", "r").message.contains("abgelehnt"))
        #expect(RemoteFailure.explain("", "r").message.contains("antwortet nicht"))
    }
    @Test func shellSyntax() throws {
        for ranges in [[], [IPv4("10.9.0.1")!.raw...IPv4("10.9.0.20")!.raw]] {
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/sh"); p.arguments = ["-n", "-c", RemoteRouter.command(site.network, ranges: ranges)]
            try p.run(); p.waitUntilExit()
            #expect(p.terminationStatus == 0)
        }
    }
    /// Läuft nur, wenn ein Testrouter bereitsteht: SCANKIT_SSH="user@host:port|netz|schlüssel|known_hosts"
    @Test(.enabled(if: ProcessInfo.processInfo.environment["SCANKIT_SSH"] != nil)) func liveRouter() throws {
        let p = ProcessInfo.processInfo.environment["SCANKIT_SSH"]!.split(separator: "|").map(String.init), n = p[1].split(separator: "/")
        let net = CIDR(IPv4(String(n[0]))!, prefix: Int(n[1])!), options = ["-F", "/dev/null", "-i", p[2], "-o", "UserKnownHostsFile=\(p[3])"]
        let begin = Date(), router = try RemoteRouter(RemoteSite(network: net, target: p[0]), ranges: [net.hosts.lowerBound...(net.hosts.lowerBound + 40)], options: options)
        let relay = try router.connect(CancelFlag())
        print("verbunden nach", Date().timeIntervalSince(begin), "Bonjour:", relay, router.hostName ?? "-", router.ownAddresses)
        let found = relay ? Multicast.bonjour(router.link(0), seconds: 5, cancel: CancelFlag()) : [:], upnp = relay ? Multicast.ssdp(router.link(1), seconds: 2, cancel: CancelFlag()) : [:]
        let table = router.neighborTable(CancelFlag(), timeout: 20)
        print("Bonjour", found, "UPnP", upnp, "Nachbarn", table ?? [], Date().timeIntervalSince(begin))
        #expect(table != nil)
        router.close()
        #expect(throws: RemoteFailure.self) { try RemoteRouter(RemoteSite(network: net, target: p[0]), ranges: [], options: ["-F", "/dev/null", "-i", p[2], "-o", "UserKnownHostsFile=/dev/null"]).connect(CancelFlag()) }
    }
    /// Ganzer Scan über den Testrouter, einmal mit funktionierender und einmal mit abgelehnter Anmeldung.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["SCANKIT_SSH"] != nil), arguments: [true, false]) func liveScan(works: Bool) throws {
        let p = ProcessInfo.processInfo.environment["SCANKIT_SSH"]!.split(separator: "|").map(String.init), n = p[1].split(separator: "/")
        let net = CIDR(IPv4(String(n[0]))!, prefix: Int(n[1])!)
        let a = NetworkAdapter(id: "vpn", interface: "utun", index: 0, name: "Test", note: "", group: .vpn, network: net, address: nil, mac: nil, router: nil, isPrimary: false, isWireless: false)
        var c = ScanConfiguration(addresses: IntervalSet([net.hosts.lowerBound...(net.hosts.lowerBound + 30)]), adapters: [a], ports: [], sites: [RemoteSite(network: net, target: p[0])])
        c.sshOptions = ["-F", "/dev/null", "-i", works ? p[2] : "/dev/null", "-o", "IdentityAgent=none", "-o", "UserKnownHostsFile=\(p[3])"]
        let failures = Failures(), begin = Date()
        let found = ScanEngine(c, cancel: CancelFlag()) { if case .siteFailed(let t) = $0 { failures.add(t) } }.run()
        print("Scan", works, Date().timeIntervalSince(begin), found.map { "\($0.ip) \($0.mac ?? "-") \($0.name) [\($0.kind)] \($0.key)" }, failures.list)
        #expect(works ? found.count == 4 && failures.list.isEmpty && found.allSatisfy { $0.mac != nil && $0.key == $0.ip.description } : found.isEmpty && failures.list.count == 1)
    }
    final class Failures: @unchecked Sendable { let lock = NSLock(); var list: [String] = []; func add(_ t: String) { lock.withLock { list.append(t) } } }
}
