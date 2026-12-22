import Foundation
import Darwin

public struct ScanConfiguration: Sendable {
    public var addresses: IntervalSet
    public var adapters: [NetworkAdapter]
    public var ports: [PortEntry]
    public var extraPorts: IntervalSet
    /// Networks whose subnet router should be queried over SSH.
    public var sites: [RemoteSite]
    var sshOptions: [String] = []
    public init(addresses: IntervalSet, adapters: [NetworkAdapter], ports: [PortEntry], extraPorts: IntervalSet = IntervalSet(), sites: [RemoteSite] = []) {
        self.sites = sites; self.addresses = addresses; self.adapters = adapters; self.ports = ports; self.extraPorts = extraPorts
    }
    public var allPorts: IntervalSet { ports.filter(\.enabled).compactMap(\.parsed).reduce(extraPorts) { $0.union($1) } }
}

public enum ScanEvent: Sendable {
    case progress(Double, String)
    case device(Device)
    /// macOS blocks access to the local network.
    case localNetworkDenied
    /// The scan continues, but a router could not be queried.
    case siteFailed(String)
}

/// Performs exactly one scan. `run` blocks and belongs on its own thread.
public final class ScanEngine: @unchecked Sendable {
    private let config: ScanConfiguration
    public let cancel: CancelFlag
    private let emit: @Sendable (ScanEvent) -> Void
    private let lock = NSLock()
    private var devices: [IPv4: Device] = [:]
    private var findings: [IPv4: Findings] = [:]
    private let initialARP = SystemNetwork.arpTable()

    public init(_ config: ScanConfiguration, cancel: CancelFlag, emit: @escaping @Sendable (ScanEvent) -> Void) {
        self.config = config; self.cancel = cancel; self.emit = emit
        // Apps start with only 256 open files. That is not enough for parallel connections.
        var limit = rlimit()
        if getrlimit(RLIMIT_NOFILE, &limit) == 0, limit.rlim_cur < 4096 { limit.rlim_cur = min(4096, limit.rlim_max); setrlimit(RLIMIT_NOFILE, &limit) }
    }

    private func adapter(for ip: IPv4) -> NetworkAdapter? { config.adapters.first { $0.network.contains(ip) } }

    private func update(_ ip: IPv4, _ change: (inout Device) -> Void) {
        let device = lock.withLock { () -> Device in
            var d = devices[ip] ?? {
                var fresh = Device(ip: ip)
                let a = adapter(for: ip)
                fresh.adapter = a?.name ?? L("Automatic")
                // Preliminary, so that custom names appear during the scan. finish() sets the final value.
                fresh.network = Self.network(ip, a, initialARP)
                return fresh
            }()
            change(&d)
            devices[ip] = d
            return d
        }
        emit(.device(device))
    }

    private func setMAC(_ mac: String, _ d: inout Device) {
        d.mac = mac
        d.vendor = Vendors.isRandom(mac) ? nil : Vendors.name(for: mac)
    }

    @discardableResult
    public func run() -> [Device] {
        let targets = config.addresses.values.map { IPv4(raw: $0) }
        let local = Set(targets.filter { adapter(for: $0)?.isLocal ?? false })
        let used = Set(targets.compactMap { adapter(for: $0)?.id })
        let localAdapters = config.adapters.filter { $0.isLocal && used.contains($0.id) }
        for a in config.adapters { if let ip = a.address, config.addresses.contains(ip.raw) { update(ip) { d in if let mac = a.mac { self.setMAC(mac, &d) }; d.names[.own] = Host.current().localizedName ?? L("This Mac") } } }

        // 1. Bonjour and UPnP run in parallel with ping.
        let multicast = DispatchGroup()
        var bonjour: [IPv4: BonjourInfo] = [:], upnp: [IPv4: URL] = [:]
        func startMulticast() { for a in localAdapters {
            DispatchQueue.global().async(group: multicast) { guard let link = LocalLink(a) else { return }; let r = Multicast.bonjour(link, seconds: 4.5, cancel: self.cancel); self.lock.withLock { bonjour.merge(r) { x, _ in x } } }
            DispatchQueue.global().async(group: multicast) { guard let link = LocalLink(a) else { return }; let r = Multicast.ssdp(link, seconds: 3.5, cancel: self.cancel); self.lock.withLock { upnp.merge(r) { x, _ in x } } }
        } }
        startMulticast()
        // Subnet routers see MAC addresses and Bonjour, which do not get through the VPN.
        var complete: [CIDR] = [], neighbors: [RemoteRouter.Neighbor] = [], routerNames: [IPv4: String] = [:]
        for site in config.sites where used.contains(where: { id in config.adapters.contains { $0.id == id && !$0.isLocal && $0.network == site.network } }) {
            DispatchQueue.global().async(group: multicast) {
                let hosts = site.network.hosts
                let ranges = self.config.addresses.ranges.filter { $0.overlaps(hosts) }.map { $0.clamped(to: hosts) }, count = ranges.reduce(0) { $0 + $1.count }
                do {
                    guard count <= 1024 else { throw RemoteFailure(message: L("At most 1,024 addresses at a time are possible via the router.")) }
                    let router = try RemoteRouter(site, ranges: ranges, options: self.config.sshOptions)
                    defer { router.close() }
                    let relay = try router.connect(self.cancel), inner = DispatchGroup()
                    if relay {
                        DispatchQueue.global().async(group: inner) { let r = Multicast.bonjour(router.link(0), seconds: 5, cancel: self.cancel); self.lock.withLock { bonjour.merge(r) { x, _ in x } } }
                        DispatchQueue.global().async(group: inner) { let r = Multicast.ssdp(router.link(1), seconds: 4, cancel: self.cancel); self.lock.withLock { upnp.merge(r) { x, _ in x } } }
                    }
                    let table = router.neighborTable(self.cancel, timeout: 15 + Double(count) / 32)
                    inner.wait()
                    if self.cancel.isCancelled { return }
                    guard let table else { throw RemoteFailure(message: L("The connection to the router was lost.")) }
                    self.lock.withLock {
                        neighbors += table; complete.append(site.network)
                        if let name = router.hostName { for ip in router.ownAddresses { routerNames[ip] = name } }
                    }
                } catch is CancellationError {} catch { self.emit(.siteFailed("\(site.network): \(error.localizedDescription)")) }
            }
        }
        emit(.progress(0, L("Looking for devices")))
        var denied = ping(targets, local: local)
        if !denied, !cancel.isCancelled, local.count > 4, !lock.withLock({ devices.values.contains { $0.answeredPing && $0.names[.own] == nil } }) {
            // Nobody answers: either permission for the local network is (still) missing, or it was granted only during the ping.
            switch routerState(localAdapters) {
            case .unreachable: denied = true
            case .open, .refused: multicast.wait(); startMulticast(); denied = ping(targets, local: local)
            case .silent: break
            }
        }
        if denied { cancel.cancel(); multicast.wait(); emit(.localNetworkDenied); return [] }
        if cancel.isCancelled { multicast.wait(); readARP(local); return finish() }

        // 2. ARP also finds devices that block ping.
        readARP(local)
        // 3. Routed networks have no ARP, TCP attempts help there.
        if !config.sites.isEmpty {
            emit(.progress(0.3, L("Querying subnet routers")))
            multicast.wait()
            for n in neighbors where config.addresses.contains(n.ip.raw) && (n.isReachable || has(n.ip)) { update(n.ip) { self.setMAC(n.mac, &$0) } }
            for (ip, name) in routerNames where config.addresses.contains(ip.raw) { update(ip) { $0.names[.device] = name } }
        }
        // Where the router answered, the device list is already complete.
        let remote = targets.filter { ip in !local.contains(ip) && !has(ip) && !complete.contains { $0.contains(ip) } }
        if !remote.isEmpty, !cancel.isCancelled { discoverRemote(remote) }
        multicast.wait()
        for (ip, info) in bonjour where config.addresses.contains(ip.raw) {
            update(ip) { d in if let host = info.host, !Self.isOpaque(host) { d.names[.mdns] = host } }
            findings[ip, default: Findings()].bonjour = info
        }
        for ip in upnp.keys where config.addresses.contains(ip.raw) { update(ip) { _ in } }
        readARP(local)
        if cancel.isCancelled { return finish() }

        // 4. Ports of all devices found.
        scanPorts()
        if cancel.isCancelled { return finish() }

        // 5. Names and device type.
        enrich(upnp)
        readARP(local)
        return finish()
    }

    private func has(_ ip: IPv4) -> Bool { lock.withLock { devices[ip] != nil } }

    private func finish() -> [Device] {
        let arp = SystemNetwork.arpTable()
        let all = lock.withLock { devices.values.sorted { $0.ip < $1.ip } }
        for d in all { update(d.ip) { x in
            let a = adapter(for: d.ip)
            x.network = Self.network(d.ip, a, arp)
            Classifier.apply(findings[d.ip] ?? Findings(), to: &x)
        } }
        return lock.withLock { devices.values.sorted { $0.ip < $1.ip } }
    }

    private static func network(_ ip: IPv4, _ a: NetworkAdapter?, _ arp: [IPv4: ARPEntry]) -> String {
        guard let a, a.isLocal else { return "vpn \(a?.network ?? CIDR(ip, prefix: 24))" }
        return a.router.flatMap { arp[$0]?.mac }.map { "\($0) \(a.network)" } ?? a.network.description
    }

    // MARK: Steps

    /// Returns true if macOS rejects every local transmission.
    private func ping(_ targets: [IPv4], local: Set<IPv4>) -> Bool {
        var sockets: [UInt32: Int32] = [:]
        func socket(_ index: UInt32) -> Int32 {
            if let fd = sockets[index] { return fd }
            let fd = Net.open(SOCK_DGRAM, IPPROTO_ICMP, interface: index == 0 ? nil : index)
            var size: Int32 = 1 << 20
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, 4)
            sockets[index] = fd
            return fd
        }
        defer { sockets.values.forEach { if $0 >= 0 { close($0) } } }
        let id = UInt16.random(in: 1...UInt16.max)
        var sentAt: [UInt64: Double] = [:], answered = Set<IPv4>(), localSent = 0, localRefused = 0
        let wanted = Set(targets)

        func drain() {
            for fd in sockets.values where fd >= 0 {
                while let (d, from) = Net.receive(fd) {
                    guard let reply = Net.echoReply(d, id: id), wanted.contains(from), answered.insert(from).inserted else { continue }
                    let sequence = UInt64(reply)
                    let latency = sentAt[UInt64(from.raw) << 16 | sequence].map { now() - $0 }
                    update(from) { $0.answeredPing = true; $0.latency = latency }
                }
            }
        }
        let rounds: UInt16 = 3, total = Double(targets.count * Int(rounds))
        var sent = 0
        for round in 0..<rounds {
            for (i, ip) in targets.enumerated() where !answered.contains(ip) {
                if cancel.isCancelled { return false }
                let index = adapter(for: ip)?.index ?? 0
                let packet = Net.echoRequest(id: id, sequence: round)
                sentAt[UInt64(ip.raw) << 16 | UInt64(round)] = now()
                let error = Net.send(socket(index), packet, to: ip, port: 0)
                if round == 0, local.contains(ip) { localSent += 1; if error == EHOSTUNREACH || error == EPERM { localRefused += 1 } }
                if i % 8 == 7 { usleep(6_000); drain() }
                sent += 1
                if sent % 64 == 0 { emit(.progress(0.3 * Double(sent) / total, L("Looking for devices"))) }
            }
            if round == 0, localSent > 4, localSent == targets.count, localRefused == localSent, answered.isEmpty { return true }
            let end = now() + (round == rounds - 1 ? (local.count == targets.count ? 1.0 : 2.0) : 0.4)
            while now() < end, !cancel.isCancelled { usleep(20_000); drain() }
        }
        return false
    }

    /// macOS rejects blocked local connections immediately, even though the router is in the ARP table.
    private func routerState(_ adapters: [NetworkAdapter]) -> ProbeResult {
        let arp = SystemNetwork.arpTable()
        guard let a = adapters.first(where: { $0.router != nil }), let router = a.router, arp[router] != nil else { return .silent }
        let ports: [UInt16] = [80, 443, 53]
        var results: [ProbeResult] = []
        TCPScanner.run(count: ports.count, probe: { Probe(ip: router, port: ports[$0], interface: a.index) }, parallel: 3, timeout: 1, cancel: cancel, progress: { _ in }) { _, r, _ in results.append(r) }
        if results.contains(.open) { return .open }
        if results.contains(.refused) { return .refused }
        return results.allSatisfy { $0 == .unreachable } ? .unreachable : .silent
    }

    private func readARP(_ local: Set<IPv4>) {
        for (ip, entry) in SystemNetwork.arpTable() where local.contains(ip) {
            // Broadcast and multicast entries are not devices.
            guard (UInt8(entry.mac.prefix(2), radix: 16) ?? 1) & 1 == 0 else { continue }
            let known = lock.withLock { devices[ip]?.mac == entry.mac && devices[ip]?.inARP == true }
            if !known { update(ip) { self.setMAC(entry.mac, &$0); $0.inARP = true } }
        }
    }

    private func discoverRemote(_ targets: [IPv4]) {
        let ports: [UInt16] = [443, 80, 22, 502, 445, 53, 8006, 3389]
        var refused = Set<IPv4>(), open = Set<IPv4>()
        let total = targets.count * ports.count
        TCPScanner.run(count: total, probe: { i in let ip = targets[i % targets.count]; return Probe(ip: ip, port: ports[i / targets.count], interface: self.adapter(for: ip)?.index) },
                       parallel: 128, timeout: 1.5, cancel: cancel,
                       progress: { self.emit(.progress(0.3 + 0.2 * Double($0) / Double(total), L("Looking for devices that ignore ping"))) }) { p, r, time in
            if r == .open, open.insert(p.ip).inserted { self.update(p.ip) { $0.latency = $0.latency ?? time } }
            else if r == .refused { refused.insert(p.ip) }
        }
        // If almost every address refuses, a router is answering on their behalf. That is not a sign of life.
        if targets.count < 16 || Double(refused.count) < Double(targets.count) * 0.6 { refused.subtracting(open).forEach { update($0) { _ in } } }
    }

    private func scanPorts() {
        let ips = lock.withLock { devices.keys.sorted() }
        let ports = config.allPorts.values.map { UInt16($0) }
        guard !ips.isEmpty, !ports.isEmpty else { return }
        let isLocal = ips.allSatisfy { adapter(for: $0)?.isLocal ?? false }
        let total = ips.count * ports.count
        // Port by port across all devices, so that each device gets only a few requests at a time.
        TCPScanner.run(count: total, probe: { i in let ip = ips[i % ips.count]; return Probe(ip: ip, port: ports[i / ips.count], interface: self.adapter(for: ip)?.index) },
                       parallel: isLocal ? min(400, ips.count * 8) : 128, timeout: isLocal ? 1.2 : 2.5, cancel: cancel,
                       progress: { self.emit(.progress(0.5 + 0.25 * Double($0) / Double(total), L("Checking \(ports.count) ports on \(ips.count) devices"))) }) { p, r, _ in
            guard r == .open else { return }
            let entry = self.config.ports.first { $0.enabled && $0.parsed?.contains(UInt32(p.port)) == true }
            self.update(p.ip) { d in
                d.ports.append(OpenPort(number: p.port, service: entry?.name ?? "Port \(p.port)", openWith: entry?.openWith ?? .none))
                d.ports.sort { $0.number < $1.number }
            }
        }
    }

    private func enrich(_ upnp: [IPv4: URL]) {
        let list = lock.withLock { devices.values.sorted { $0.ip < $1.ip } }
        let routers = Set(config.adapters.compactMap(\.router))
        let withDNS = list.filter { $0.ports.contains { $0.number == 53 } }.map(\.ip)
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 48
        var done = 0
        for device in list {
            queue.addOperation { [self] in
                if cancel.isCancelled { return }
                let ip = device.ip, adapter = adapter(for: ip), index = adapter?.index
                var f = lock.withLock { findings[ip] ?? Findings() }
                f.isRouter = routers.contains(ip)

                // Responsible DNS server: first the router, then devices in the same network with port 53 open.
                let net = adapter?.network ?? CIDR(ip, prefix: 24)
                let servers = ([adapter?.router].compactMap { $0 } + withDNS.filter(net.contains)).reduce(into: [IPv4]()) { if !$0.contains($1) { $0.append($1) } }.prefix(3)
                var dnsName: String?
                for server in servers where dnsName == nil {
                    let query = DNSMessage.query([(DNSMessage.reverseName(ip), DNSMessage.ptr)], id: .random(in: 1...65_535), recursion: true)
                    if let reply = Net.query(server, port: 53, interface: index, query, timeout: 1.5), reply.prefix(2) == query.prefix(2) {
                        for case .ptr(let name) in DNSMessage.parse(reply).map(\.value) { dnsName = name.labels.first }
                    }
                }
                var mdnsName: String?
                if device.names[.mdns] == nil {
                    let query = DNSMessage.query([(DNSMessage.reverseName(ip), DNSMessage.ptr)])
                    if let reply = Net.query(ip, port: 5353, interface: index, query, timeout: 0.8) {
                        for case .ptr(let name) in DNSMessage.parse(reply).map(\.value) { mdnsName = name.labels.first }
                    }
                }
                let netbios = Net.query(ip, port: 137, interface: index, NetBIOS.request, timeout: 0.8).flatMap(NetBIOS.parse)
                if let url = upnp[ip], let page = WebProbe.fetch(url) { f.upnp = UPnP.parse(page.body) }

                var ports = device.ports
                for i in ports.indices where !cancel.isCancelled {
                    PortInspector.inspect(&ports[i], ip, interface: index, entry: config.ports.first { $0.name == ports[i].service }, &f)
                }
                f.snmp = Net.query(ip, port: 161, interface: index, SNMP.request, timeout: 0.8).flatMap(SNMP.parse)
                if !cancel.isCancelled, f.product == nil {
                    var hinted = device
                    hinted.ports = ports
                    if let dnsName { hinted.names[.dns] = dnsName }
                    if let mdnsName { hinted.names[.mdns] = mdnsName }
                    f.product = Identify.web(ip, hinted, f)
                }
                if ports.contains(where: { $0.number == 22 }), let i = ports.firstIndex(where: { $0.number == 9100 && ["Printing", "Drucken"].contains($0.service) }) { ports[i].service = "Port 9100" }
                let result = f, finalPorts = ports
                let webName = Self.webName(f.pages)
                lock.withLock { findings[ip] = result }
                update(ip) { d in
                    d.ports = finalPorts
                    if let dnsName, !Self.isOpaque(dnsName) { d.names[.dns] = dnsName }
                    if let mdnsName, !Self.isOpaque(mdnsName) { d.names[.mdns] = mdnsName }
                    if let name = result.upnp?.name { d.names[.upnp] = name }
                    if let netbios { d.names[.netbios] = netbios.name; if d.mac == nil, let mac = netbios.mac { self.setMAC(mac, &d) } }
                    if let product = result.modbus?.product, !product.isEmpty { d.names[.modbus] = product }
                    if let webName { d.names[.web] = webName }
                    if let name = result.product?.name { d.names[.device] = name }
                    if let name = result.snmp?.name, !Self.isOpaque(name) { d.names[.snmp] = name }
                    if d.mac == nil, let mac = result.product?.mac { self.setMAC(mac, &d) }
                    Classifier.apply(result, to: &d)
                }
                let n = lock.withLock { done += 1; return done }
                emit(.progress(0.75 + 0.25 * Double(n) / Double(list.count), L("Identifying devices")))
            }
        }
        queue.waitUntilAllOperationsAreFinished()
    }

    /// Last resort for a name: the web page title. Proxmox puts the host name there.
    static func webName(_ pages: [UInt16: WebPage]) -> String? {
        for (_, page) in pages.sorted(by: { ($0.key == 8006 ? 0 : $0.key) < ($1.key == 8006 ? 0 : $1.key) }) where page.status < 400 {
            guard let title = page.title else { continue }
            if let range = title.range(of: #"^\S+(?= - Proxmox)"#, options: .regularExpression) { return String(title[range]) }
            let generic = #"^(web ?interface|welcome.*|index.*|home|login|log in|sign in|anmeld.*|dashboard|status|document|untitled.*|.*nginx.*|apache.*|it works.*|\d+ .*)$"#
            if title.count <= 40, title.range(of: generic, options: [.regularExpression, .caseInsensitive]) == nil { return title }
        }
        return nil
    }

    /// UUIDs and long hex strings are useless as names.
    static func isOpaque(_ name: String) -> Bool {
        name.isEmpty || name.range(of: #"^[0-9a-fA-F-]{20,}$"#, options: .regularExpression) != nil || IPv4(name) != nil
            || name.range(of: #"^(ip-)?\d+-\d+-\d+-\d+$"#, options: .regularExpression) != nil
    }
}
