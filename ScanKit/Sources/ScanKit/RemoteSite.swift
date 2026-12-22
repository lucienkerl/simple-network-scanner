import Foundation
import Darwin

/// Ein Netz hinter einem Subnet-Router, der per SSH gefragt werden darf.
public struct RemoteSite: Hashable, Sendable {
    public let network: CIDR, target: String
    public init(network: CIDR, target: String) { self.network = network; self.target = target }
    /// „name“, „benutzer@name“, wahlweise mit „:port“. Nichts, was ssh als Option lesen könnte.
    public static func isValid(_ target: String) -> Bool { target.wholeMatch(of: #/([A-Za-z0-9_][A-Za-z0-9_.\-]*@)?[A-Za-z0-9_][A-Za-z0-9_.\-]*(:\d{1,5})?/#) != nil }
}

public struct RemoteFailure: LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }

    static func explain(_ stderr: String, _ target: String) -> RemoteFailure {
        let text = stderr.lowercased()
        let reason = if text.contains("host key verification failed") || text.contains("host key is known") { "Der Schlüssel des Routers ist noch nicht bestätigt oder hat sich geändert. Verbinde dich einmal im Terminal mit „ssh \(target)“." }
            else if text.contains("permission denied") || text.contains("too many authentication") { "Die Anmeldung wurde abgelehnt. Prüfe Benutzer und SSH-Schlüssel, ein Passwort kann die App nicht eingeben." }
            else if text.contains("could not resolve") { "Der Name „\(target)“ ist nicht bekannt." }
            else if text.contains("refused") { "Der Router nimmt keine SSH-Verbindung an." }
            else if text.contains("additional check") { "Tailscale SSH verlangt eine Bestätigung im Browser. Verbinde dich einmal im Terminal mit „ssh \(target)“." }
            else if text.contains("timed out") || text.isEmpty { "Der Router antwortet nicht per SSH." }
            else { "SSH meldet: \(stderr.split(whereSeparator: \.isNewline).last.map(String.init) ?? "Fehler")" }
        return RemoteFailure(message: reason)
    }
}

/// Weg für Multicast-Pakete: direkt über einen Adapter oder durch SSH über den Router.
protocol MulticastLink: AnyObject {
    func send(_ bytes: [UInt8], to group: IPv4, port: UInt16)
    func receive(timeout: Double) -> [(data: [UInt8], from: IPv4)]
}

final class LocalLink: MulticastLink {
    private let fd: Int32
    init?(_ adapter: NetworkAdapter) {
        fd = Net.open(SOCK_DGRAM, interface: adapter.index)
        guard fd >= 0, let own = adapter.address else { return nil }
        var source = in_addr(s_addr: own.raw.bigEndian), ttl: UInt8 = 255
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &source, socklen_t(MemoryLayout<in_addr>.size))
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, 1)
    }
    deinit { if fd >= 0 { close(fd) } }
    func send(_ bytes: [UInt8], to group: IPv4, port: UInt16) { _ = Net.send(fd, bytes, to: group, port: port) }
    func receive(timeout: Double) -> [(data: [UInt8], from: IPv4)] {
        guard Net.wait(fd, POLLIN, timeout) else { return [] }
        var result: [(data: [UInt8], from: IPv4)] = []
        while let next = Net.receive(fd) { result.append(next) }
        return result
    }
}

/// Eine SSH-Sitzung auf dem Subnet-Router. Dort wird nichts installiert oder gespeichert:
/// Der Router pingt sein Netz, liest seine Nachbartabelle und reicht Bonjour-Anfragen weiter.
public final class RemoteRouter: @unchecked Sendable {
    struct Neighbor: Equatable { let ip: IPv4, mac: String, isReachable: Bool }
    enum Line: Equatable { case address(IPv4, Int, mac: String?), hostName(String), neighbor(Neighbor), sweepDone, relayReady, noPython, noIP, datagram(Int, IPv4, [UInt8]) }

    private let process = Process(), input = Pipe(), output = Pipe(), errors = Pipe()
    private let condition = NSCondition()
    private var buffer = Data(), errorText = Data(), ended = false
    private var datagrams: [Int: [(data: [UInt8], from: IPv4)]] = [:]
    private var addresses: [(ip: IPv4, prefix: Int, mac: String?)] = []
    private var neighbors: [Neighbor] = [], sweepDone = false, hasIP = true
    private(set) var hostName: String?
    /// nil, solange der Router noch nichts dazu gemeldet hat.
    private var relay: Bool?
    let site: RemoteSite

    // Kein einfaches Anführungszeichen verwenden, das Programm steht selbst in einfachen.
    private static let python = """
    import sys,os,socket,select,base64,time,ipaddress
    net=ipaddress.ip_network(sys.argv[1])
    own=[a for a in sys.argv[2:] if ipaddress.ip_address(a) in net]
    if not own: sys.exit(0)
    s=[]
    for i in (0,1):
        x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        x.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(own[0]))
        x.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,255)
        x.bind((own[0],0))
        s.append(x)
    os.write(1,b"P\\n")
    end=time.time()+60
    b=b""
    while time.time()<end:
        r=select.select([0]+s,[],[],1)[0]
        if 0 in r:
            d=os.read(0,65536)
            if not d: break
            b+=d
            while b"\\n" in b:
                l,b=b.split(b"\\n",1)
                p=l.decode().split()
                try: s[int(p[0])].sendto(base64.b64decode(p[3]),(p[1],int(p[2])))
                except Exception: pass
        for i in (0,1):
            if s[i] in r:
                try: d,a=s[i].recvfrom(9000)
                except OSError: continue
                if len(d)<2900: os.write(1,("D %d %s %s\\n"%(i,a[0],base64.b64encode(d).decode())).encode())
    """

    /// `ranges` leer = nur die Verbindung prüfen.
    static func script(_ network: CIDR, ranges: [ClosedRange<UInt32>]) -> String {
        let loops = ranges.map { r in """
              i=\(r.lowerBound); while [ $i -le \(r.upperBound) ]; do
                ping -c 1 -W 1 $((i/16777216)).$((i/65536%256)).$((i/256%256)).$((i%256)) >/dev/null 2>&1 &
                n=$((n+1)); [ $((n%64)) -eq 0 ] && wait
                i=$((i+1))
              done
            """ }.joined(separator: "\n")
        let sweep = ranges.isEmpty ? "" : """
            ( n=0
            \(loops)
              wait; sleep 6
              ip -4 neigh show | while read -r a d e l m s; do [ "$l" = lladdr ] && echo "N $a $m $s"; done
              echo E ) </dev/null &
            """
        return """
            LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin; export PATH
            command -v ip >/dev/null || { echo I; exit 0; }
            echo "H $(hostname)"
            own=$(ip -4 -o addr show | while read -r n d f a r; do echo "${a%/*}"; done)
            ip -4 -o addr show | while read -r n d f a r; do echo "A $a $(cat /sys/class/net/$d/address 2>/dev/null)"; done
            \(sweep)
            if command -v python3 >/dev/null; then python3 -u -c "$PROGRAM" \(network) $own; else echo X; fi
            wait
            """
    }

    static func command(_ network: CIDR, ranges: [ClosedRange<UInt32>]) -> String {
        func quoted(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: #"'\''"#) + "'" }
        return "env PROGRAM=\(quoted(python)) sh -c \(quoted(script(network, ranges: ranges)))"
    }

    static func parse(_ line: String) -> Line? {
        let p = line.split(separator: " ").map(String.init)
        switch (p.first, p.count) {
        case ("A", 2...):
            let parts = p[1].split(separator: "/")
            guard let ip = IPv4(String(parts[0])) else { return nil }
            return .address(ip, parts.count > 1 ? Int(parts[1]) ?? 32 : 32, mac: p.count > 2 ? mac(p[2]) : nil)
        case ("H", 2): return .hostName(p[1])
        case ("N", 4...):
            guard let ip = IPv4(p[1]), let mac = mac(p[2]) else { return nil }
            return .neighbor(Neighbor(ip: ip, mac: mac, isReachable: p.last == "REACHABLE"))
        case ("E", 1): return .sweepDone
        case ("P", 1): return .relayReady
        case ("X", 1): return .noPython
        case ("I", 1): return .noIP
        case ("D", 4):
            guard let channel = Int(p[1]), let ip = IPv4(p[2]), let data = Data(base64Encoded: p[3]) else { return nil }
            return .datagram(channel, ip, Array(data))
        default: return nil
        }
    }
    private static func mac(_ text: String) -> String? {
        let t = text.uppercased()
        return t.wholeMatch(of: #/([0-9A-F]{2}:){5}[0-9A-F]{2}/#) != nil && t != "00:00:00:00:00:00" ? t : nil
    }

    /// `options` nur für Tests, sonst gilt die SSH-Konfiguration des Benutzers.
    init(_ site: RemoteSite, ranges: [ClosedRange<UInt32>], options: [String] = []) throws {
        self.site = site
        guard RemoteSite.isValid(site.target) else { throw RemoteFailure(message: "„\(site.target)“ ist kein gültiges SSH-Ziel. Beispiel: root@router") }
        var host = site.target, port: [String] = []
        if let colon = host.lastIndex(of: ":") { port = ["-p", String(host[host.index(after: colon)...])]; host = String(host[..<colon]) }
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        // BatchMode: keine Rückfragen. Unbekannte Host-Schlüssel lehnt ssh dann ab, das soll so bleiben.
        process.arguments = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
                             "-o", "ClearAllForwardings=yes", "-o", "RemoteCommand=none", "-o", "PermitLocalCommand=no", "-o", "LogLevel=ERROR"] + options + port + ["--", host, Self.command(site.network, ranges: ranges)]
        var environment = ProcessInfo.processInfo.environment
        environment["PATH"] = (environment["PATH"] ?? "/usr/bin:/bin") + ":/usr/local/bin:/opt/homebrew/bin"
        process.environment = environment
        process.standardInput = input; process.standardOutput = output; process.standardError = errors
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            self?.receive(data)
        }
        errors.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            self?.condition.withLock { if self!.errorText.count < 8192 { self!.errorText.append(data) } }
        }
        do { try process.run() } catch { throw RemoteFailure(message: "SSH lässt sich nicht starten.") }
    }
    deinit { close() }

    func close() {
        try? input.fileHandleForWriting.close()
        if process.isRunning { process.terminate() }
        condition.withLock { ended = true; condition.broadcast() }
    }

    private func receive(_ data: Data) {
        condition.withLock {
            if data.isEmpty { ended = true }
            buffer.append(data)
            while let end = buffer.firstIndex(of: 10) {
                let line = Self.parse(String(decoding: buffer[buffer.startIndex..<end], as: UTF8.self))
                buffer = Data(buffer[buffer.index(after: end)...])
                switch line {
                case .address(let ip, let prefix, let mac): addresses.append((ip, prefix, mac))
                case .hostName(let name): hostName = name
                case .neighbor(let n): neighbors.append(n)
                case .sweepDone: sweepDone = true
                case .relayReady: relay = true
                case .noPython: relay = false
                case .noIP: hasIP = false; ended = true
                case .datagram(let channel, let ip, let bytes): datagrams[channel, default: []].append((bytes, ip))
                case nil: break
                }
            }
            condition.broadcast()
        }
    }

    private func wait(_ seconds: Double, _ cancel: CancelFlag, until done: () -> Bool) {
        let end = Date().addingTimeInterval(seconds)
        condition.withLock { while !done(), !ended, !cancel.isCancelled, Date() < end { condition.wait(until: min(end, Date().addingTimeInterval(0.1))) } }
    }

    /// Wartet auf die Anmeldung und prüft, ob der Router selbst in dem Netz steht. Gibt zurück, ob Bonjour möglich ist.
    func connect(_ cancel: CancelFlag) throws -> Bool {
        wait(12, cancel) { relay != nil }
        if cancel.isCancelled { throw CancellationError() }
        // Fehlertext und Ende kommen über getrennte Leitungen.
        if condition.withLock({ ended && addresses.isEmpty }) { usleep(200_000) }
        return try condition.withLock {
            guard hasIP else { throw RemoteFailure(message: "Auf dem Router fehlt der Befehl „ip“. Unterstützt werden Linux-Router.") }
            guard !addresses.isEmpty else { throw RemoteFailure.explain(String(decoding: errorText, as: UTF8.self), site.target) }
            guard addresses.contains(where: { $0.prefix < 32 && CIDR($0.ip, prefix: $0.prefix).contains(site.network.base) || site.network.contains($0.ip) }) else { throw RemoteFailure(message: "Der Router steht selbst nicht im Netz \(site.network).") }
            return relay ?? false
        }
    }

    /// MAC-Adressen aus Sicht des Routers, nil bei Abbruch oder Verbindungsverlust.
    func neighborTable(_ cancel: CancelFlag, timeout: Double) -> [Neighbor]? {
        wait(timeout, cancel) { sweepDone }
        return condition.withLock {
            guard sweepDone else { return nil }
            return neighbors.filter { site.network.contains($0.ip) } + addresses.compactMap { a in site.network.contains(a.ip) ? a.mac.map { Neighbor(ip: a.ip, mac: $0, isReachable: true) } : nil }
        }
    }
    var ownAddresses: [IPv4] { condition.withLock { addresses.map(\.ip).filter(site.network.contains) } }

    /// Kanal 0 und 1 sind getrennte Sockets, damit sich Bonjour und UPnP nicht vermischen.
    func link(_ channel: Int) -> MulticastLink { Link(self, channel) }
    private final class Link: MulticastLink {
        let router: RemoteRouter, channel: Int
        init(_ router: RemoteRouter, _ channel: Int) { self.router = router; self.channel = channel }
        func send(_ bytes: [UInt8], to group: IPv4, port: UInt16) {
            try? router.input.fileHandleForWriting.write(contentsOf: Data("\(channel) \(group) \(port) \(Data(bytes).base64EncodedString())\n".utf8))
        }
        func receive(timeout: Double) -> [(data: [UInt8], from: IPv4)] {
            router.condition.withLock {
                let end = Date().addingTimeInterval(timeout)
                while router.datagrams[channel, default: []].isEmpty, Date() < end { if !router.condition.wait(until: end) { break } }
                defer { router.datagrams[channel] = [] }
                return router.datagrams[channel] ?? []
            }
        }
    }

    /// Für die Einstellungen: nur anmelden und nachsehen, ohne das Netz abzufragen.
    public static func check(_ site: RemoteSite) throws -> String {
        let router = try RemoteRouter(site, ranges: [])
        defer { router.close() }
        let relay = try router.connect(CancelFlag())
        return relay ? "Verbindung steht. MAC-Adressen und Bonjour-Namen sind verfügbar." : "Verbindung steht. MAC-Adressen sind verfügbar, für Bonjour-Namen fehlt Python 3 auf dem Router."
    }
}
