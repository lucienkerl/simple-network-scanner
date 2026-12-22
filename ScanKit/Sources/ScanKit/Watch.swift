import Foundation
import Darwin

public enum WatchMode: Sendable { case plugIn, foreign }

public struct WatchItem: Identifiable, Hashable, Sendable {
    public enum Reason: Sendable { case new, returned, moved }
    public var id: String { mac }
    public let mac: String
    public var ip: IPv4?
    public var hostName: String?
    public var reason: Reason
    /// Adresse liegt außerhalb des eigenen Netzes.
    public var isForeign = false
    /// Dasselbe Gerät ist auch unter dieser Adresse im eigenen Netz erreichbar.
    public var localIP: IPv4?
    /// Das Gerät hat sich gerade im Netz angemeldet. Sonst könnte es schon länger da sein und nur geschwiegen haben.
    public var hasAnnounced = false
    public let firstSeen: Date
    public var vendor: String? { Vendors.isRandom(mac) ? nil : Vendors.name(for: mac) }
    /// Selbst vergebene Adresse, weil kein DHCP-Server geantwortet hat.
    public var isLinkLocal: Bool { ip.map { $0.raw >> 16 == 0xA9FE } ?? false }
}

/// Entscheidet, welches Gerät gemeldet wird. Ohne Netzwerkzugriff, damit es sich testen lässt.
struct WatchState {
    static let silentRounds = 5, proxyLimit = 8
    let mode: WatchMode
    let networks: [CIDR]
    let ignored: Set<String>
    private(set) var isReady = false
    private(set) var items: [String: WatchItem] = [:]
    private var baseline: [String: Set<IPv4>] = [:]
    private var misses: [String: Int] = [:]
    private var foreign: [String: Set<IPv4>] = [:]
    /// Bei einer früheren Suche schon unter fremder Adresse gesehen.
    private let earlier: Set<String>
    private var local: [String: IPv4] = [:]

    init(mode: WatchMode, networks: [CIDR], ignored: Set<String>, seen: Set<String> = []) {
        self.mode = mode; self.networks = networks; self.ignored = ignored
        earlier = seen
    }
    var baselineCount: Int { baseline.count }

    mutating func observe(_ f: Frame, at date: Date = Date()) {
        guard !ignored.contains(f.mac), f.mac != "00:00:00:00:00:00", (UInt8(f.mac.prefix(2), radix: 16) ?? 1) & 1 == 0 else { return }
        let isForeign = f.ip.map { ip in !networks.contains { $0.contains(ip) } } ?? false
        if !isForeign, let ip = f.ip { local[f.mac] = ip; if items[f.mac]?.isForeign == true { items[f.mac]?.localIP = ip } }
        if isForeign, let ip = f.ip {
            foreign[f.mac, default: []].insert(ip)
            // Wer für viele Adressen antwortet, ist ein Router mit Proxy-ARP.
            if foreign[f.mac]!.count > Self.proxyLimit { if items[f.mac]?.isForeign == true { items[f.mac] = nil }; return }
        }
        switch mode {
        case .foreign:
            guard isForeign else { if let host = f.hostName { items[f.mac]?.hostName = host }; return }
        case .plugIn:
            guard isReady else {
                baseline[f.mac, default: []].formUnion([f.ip].compactMap { $0 })
                return
            }
        }
        if var item = items[f.mac] {
            if let host = f.hostName { item.hostName = host }
            if f.isJoining || f.isAnnouncing { item.hasAnnounced = true }
            // Eine Adresse im eigenen Netz zählt mehr als eine fremde.
            if let ip = f.ip, item.ip == nil || item.isForeign && (!isForeign || item.isLinkLocal) { item.ip = ip; item.isForeign = isForeign; item.localIP = isForeign ? local[f.mac] : nil }
            items[f.mac] = item
            return
        }
        var reason = WatchItem.Reason.new
        if mode == .plugIn, let old = baseline[f.mac] {
            // Manche Geräte melden sich beim Erneuern des WLANs neu an. Als neu gestartet gilt nur, wer auch einen Ping verpasst hat.
            if f.isJoining, misses[f.mac, default: Self.silentRounds] > 0 { reason = .returned }
            else if let ip = f.ip, !old.contains(ip), !isForeign { reason = .moved }
            else { return }
        } else if f.ip == nil, !f.isJoining { return }
        else if mode == .plugIn, isForeign, earlier.contains(f.mac) {
            guard f.isJoining || f.isAnnouncing else { return }
            reason = .returned
        }
        let ip = f.ip ?? baseline[f.mac]?.first { ip in networks.contains { $0.contains(ip) } }
        items[f.mac] = WatchItem(mac: f.mac, ip: ip, hostName: f.hostName, reason: reason, isForeign: isForeign, localIP: isForeign ? local[f.mac] : nil, hasAnnounced: f.isJoining || f.isAnnouncing, firstSeen: date)
    }

    /// Nach jeder Ping-Runde: Bekannte Geräte, die länger geschwiegen haben und nun antworten, waren vermutlich getrennt.
    mutating func endRound(answered: [String: IPv4], at date: Date = Date()) {
        guard isReady else { for mac in answered.keys { misses[mac] = 0 }; return }
        for mac in baseline.keys where !ignored.contains(mac) {
            if let ip = answered[mac] {
                if misses[mac, default: Self.silentRounds] >= Self.silentRounds, items[mac] == nil { items[mac] = WatchItem(mac: mac, ip: ip, reason: .returned, firstSeen: date) }
                misses[mac] = 0
            } else { misses[mac, default: Self.silentRounds] += 1 }
        }
    }
    /// Geräte aus der ARP-Tabelle, die noch auf keinen Ping geantwortet haben.
    var silent: [IPv4] { baseline.filter { misses[$0.key] == nil }.values.flatMap { $0 }.filter { ip in networks.contains { $0.contains(ip) } } }
    mutating func ready() { isReady = true }
}

public enum WatchEvent: Sendable {
    case items([WatchItem])
    /// Vergleichsstand steht, jetzt kann das Gerät angeschlossen werden.
    case ready(known: Int)
    /// Fortschritt der aktiven Suche nach fremden Adressen, nil = beendet.
    case probing(Double?)
    case failed(String)
}

/// Beobachtet das Netz, bis `cancel` gesetzt wird. `run` blockiert und gehört auf einen eigenen Thread.
public final class Watcher: @unchecked Sendable {
    /// Übliche Werksnetze von Routern, Kameras, Steuerungen und Wechselrichtern, jeweils /24.
    public static let factoryNetworks: [CIDR] = [
        "192.168.0", "192.168.1", "192.168.2", "192.168.178", "192.168.3", "192.168.4", "192.168.5", "192.168.8", "192.168.10", "192.168.11", "192.168.12", "192.168.15", "192.168.16",
        "192.168.20", "192.168.30", "192.168.33", "192.168.49", "192.168.50", "192.168.88", "192.168.100", "192.168.123", "192.168.127", "192.168.200", "192.168.250", "192.168.254",
        "192.0.0", "10.0.0", "10.0.1", "10.1.1", "10.10.10", "10.10.100", "172.16.0", "172.16.1"
    ].map { CIDR(IPv4($0 + ".0")!, prefix: 24) }

    private let adapters: [NetworkAdapter]
    private let access: PacketAccess?
    private let extra: IntervalSet
    private let mode: WatchMode
    public let cancel: CancelFlag
    private let emit: @Sendable (WatchEvent) -> Void
    private let lock = NSLock()
    private var state: WatchState
    private var shown: [WatchItem] = []

    /// Mit `access` werden Rohpakete gelesen, und zwar auf dem ersten Adapter.
    public init(mode: WatchMode, adapters: [NetworkAdapter], access: PacketAccess?, extra: IntervalSet = IntervalSet(), seen: Set<String> = [], cancel: CancelFlag, emit: @escaping @Sendable (WatchEvent) -> Void) {
        self.mode = mode; self.adapters = adapters; self.access = access; self.extra = extra; self.cancel = cancel; self.emit = emit
        let arp = SystemNetwork.arpTable()
        state = WatchState(mode: mode, networks: adapters.map(\.network), ignored: SystemNetwork.ownMACs().union(adapters.compactMap { $0.router.flatMap { arp[$0]?.mac } }), seen: seen)
    }

    private func change(_ body: (inout WatchState) -> Void) {
        let fresh = lock.withLock { () -> [WatchItem]? in
            body(&state)
            let list = state.items.values.sorted { ($0.firstSeen, $0.mac) < ($1.firstSeen, $1.mac) }
            guard list != shown else { return nil }
            shown = list
            return list
        }
        if let fresh { emit(.items(fresh)) }
    }

    public func run() {
        let group = DispatchGroup()
        if let access, let adapter = adapters.first {
            do {
                let size = try access.start(on: adapter)
                DispatchQueue.global(qos: .userInitiated).async(group: group) { self.capture(access, adapter, size) }
            } catch { emit(.failed(error.localizedDescription)); return }
        }
        sweep()
        if mode == .foreign { emit(.ready(known: 0)); while !cancel.isCancelled { usleep(100_000) } }
        group.wait()
        access?.stop()
    }

    // MARK: Ping und ARP

    private func sweep() {
        let targets = adapters.filter { $0.network.hosts.count <= 4096 }.flatMap { a in IntervalSet([a.network.hosts]).values.map { (IPv4(raw: $0), a) } }
        var sockets: [UInt32: Int32] = [:]
        for a in adapters where sockets[a.index] == nil {
            sockets[a.index] = Net.open(SOCK_DGRAM, IPPROTO_ICMP, interface: a.index)
            var size: Int32 = 1 << 20
            setsockopt(sockets[a.index]!, SOL_SOCKET, SO_RCVBUF, &size, 4)
        }
        defer { sockets.values.forEach { if $0 >= 0 { close($0) } } }
        let id = UInt16.random(in: 1...UInt16.max)
        var round: UInt16 = 0
        while !cancel.isCancelled {
            let start = now()
            var answered = Set<IPv4>(), refused = 0
            func drain() { for fd in sockets.values where fd >= 0 { while let (d, from) = Net.receive(fd) { if Net.echoReply(d, id: id) != nil { answered.insert(from) } } } }
            let packet = Net.echoRequest(id: id, sequence: round)
            for (i, (ip, a)) in targets.enumerated() {
                if cancel.isCancelled { return }
                let error = Net.send(sockets[a.index]!, packet, to: ip, port: 0)
                if error == EHOSTUNREACH || error == EPERM { refused += 1 }
                if i % 8 == 7 { usleep(6_000); drain() }
            }
            let end = now() + 0.8
            while now() < end, !cancel.isCancelled { usleep(20_000); drain() }
            if round == 0, targets.count > 4, refused == targets.count, answered.isEmpty {
                emit(.failed("macOS blockiert den Zugriff auf das lokale Netzwerk. Erlaube ihn in den Systemeinstellungen unter „Datenschutz & Sicherheit“ > „Lokales Netzwerk“."))
                cancel.cancel()
                return
            }
            if round == 2, mode == .plugIn {
                // Im Schwall der Runden gehen einzelne Antworten verloren. Wer jetzt noch fehlt, wird gezielt gefragt, sonst gälte er später als „wieder da“.
                for _ in 0..<8 where !cancel.isCancelled {
                    let open = lock.withLock { state.silent }.filter { !answered.contains($0) }
                    if open.isEmpty { break }
                    for ip in open { if let a = adapters.first(where: { $0.network.contains(ip) }) { _ = Net.send(sockets[a.index]!, packet, to: ip, port: 0) } }
                    let end = now() + 0.3
                    while now() < end { usleep(20_000); drain() }
                }
            }
            let arp = SystemNetwork.arpTable().filter { entry in adapters.contains { $0.index == entry.value.interface && $0.network.contains(entry.key) } }
            change { s in
                for (ip, entry) in arp { s.observe(Frame(mac: entry.mac, ip: ip)) }
                s.endRound(answered: Dictionary(answered.compactMap { ip in arp[ip].map { ($0.mac, ip) } }) { a, _ in a })
                if round == 2 { s.ready() }
            }
            // Die Suche nach fremden Adressen braucht den Ping nur, um Zweitadressen zu erkennen.
            if round == 1, mode == .foreign { return }
            if round == 2 { emit(.ready(known: lock.withLock { state.baselineCount })) }
            round &+= 1
            // Drei schnelle Runden für den Vergleichsstand, danach schonend.
            let pause = round < 3 ? 0 : max(3, Double(targets.count) / 250)
            while now() < start + pause, !cancel.isCancelled { usleep(50_000) }
        }
    }

    // MARK: Rohpakete

    private func capture(_ access: PacketAccess, _ adapter: NetworkAdapter, _ size: Int) {
        let mac = (adapter.mac ?? "").split(separator: ":").compactMap { UInt8($0, radix: 16) }
        let nets = Self.factoryNetworks.map(\.hosts) + extra.ranges
        let targets = IntervalSet(nets).values.map { IPv4(raw: $0) }.filter { ip in !adapters.contains { $0.network.contains(ip) } }
        // Rundsendungen belegen im WLAN viel Sendezeit, deshalb dort langsamer.
        let rate = adapter.isWireless ? 250.0 : 600.0
        var position = targets.count, started = 0.0, handled = Set<String>()
        func begin() { guard mac.count == 6, !targets.isEmpty else { return }; position = 0; started = now() }
        if mode == .foreign { begin() }
        var lastReport = 0.0
        while !cancel.isCancelled {
            _ = Net.wait(access.fd, POLLIN, position < targets.count ? 0.01 : 0.2)
            let frames = access.read(size: size).compactMap(Frame.parse)
            if !frames.isEmpty { change { s in frames.forEach { s.observe($0) } } }
            if position < targets.count {
                let due = min(targets.count, Int((now() - started) * rate))
                while position < due {
                    let frame = Frame.arpProbe(from: mac, for: targets[position])
                    if write(access.fd, frame, frame.count) < 0, errno == ENOBUFS { break }
                    position += 1
                }
                if position == targets.count { emit(.probing(nil)) }
                else if now() - lastReport > 0.2 { lastReport = now(); emit(.probing(Double(position) / Double(targets.count))) }
            } else {
                // Neues Gerät ohne Adresse: nachsehen, ob es in einem der Werksnetze antwortet.
                let waiting = lock.withLock { state.items.values.filter { $0.ip == nil && !handled.contains($0.mac) && Date().timeIntervalSince($0.firstSeen) > 4 }.map(\.mac) }
                if !waiting.isEmpty { handled.formUnion(waiting); begin() }
            }
        }
    }
}

/// Vorschlag, wie der Mac ein Gerät mit fremder Adresse vorübergehend erreicht.
public struct TemporaryAddress: Sendable {
    public let address: IPv4, network: CIDR, interface: String
    public init(for ip: IPv4, interface: String, taken: Set<IPv4>) {
        network = CIDR(ip, prefix: ip.raw >> 16 == 0xA9FE ? 16 : 24)
        let base = ip.raw & 0xFFFF_FF00
        address = (1...253).reversed().lazy.map { IPv4(raw: base | UInt32($0)) }.first { $0 != ip && !taken.contains($0) && $0.raw & 255 < 240 } ?? IPv4(raw: base | 239)
        self.interface = interface
    }
    private var mask: IPv4 { IPv4(raw: CIDR.mask(network.prefix)) }
    public var add: String { "sudo ifconfig \(interface) alias \(address) \(mask)" }
    public var remove: String { "sudo ifconfig \(interface) -alias \(address)" }
}
