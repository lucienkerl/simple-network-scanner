import Foundation
import Darwin

public final class CancelFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    public init() {}
    public var isCancelled: Bool { lock.withLock { value } }
    public func cancel() { lock.withLock { value = true } }
}

func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e9 }

enum Net {
    static func address(_ ip: IPv4, _ port: UInt16) -> sockaddr_in {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = ip.raw.bigEndian
        return a
    }

    static func open(_ type: Int32, _ proto: Int32 = 0, interface: UInt32?) -> Int32 {
        let fd = socket(AF_INET, type, proto)
        guard fd >= 0 else { return -1 }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, 4)
        if var index = interface { setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, 4) }
        return fd
    }

    static func send(_ fd: Int32, _ bytes: [UInt8], to ip: IPv4, port: UInt16) -> Int32 {
        var a = address(ip, port)
        let sent = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, bytes, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        return sent < 0 ? errno : 0
    }

    static func receive(_ fd: Int32) -> (data: [UInt8], from: IPv4)? {
        var buffer = [UInt8](repeating: 0, count: 9216), a = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) } }
        guard n > 0 else { return nil }
        return (Array(buffer.prefix(n)), IPv4(raw: UInt32(bigEndian: a.sin_addr.s_addr)))
    }

    static func wait(_ fd: Int32, _ events: Int32, _ seconds: Double) -> Bool {
        var p = pollfd(fd: fd, events: Int16(events), revents: 0)
        return poll(&p, 1, Int32(max(0, seconds) * 1000)) > 0
    }

    /// 0 = verbindet noch oder verbunden, sonst errno.
    static func connect(_ fd: Int32, _ ip: IPv4, _ port: UInt16) -> Int32 {
        var a = address(ip, port)
        let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        return r == 0 || errno == EINPROGRESS ? 0 : errno
    }

    static func socketError(_ fd: Int32) -> Int32 {
        var error: Int32 = 0, length = socklen_t(4)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
        return error
    }

    static func echoRequest(id: UInt16, sequence: UInt16) -> [UInt8] {
        var packet: [UInt8] = [8, 0, 0, 0, UInt8(id >> 8), UInt8(id & 255), UInt8(sequence >> 8), UInt8(sequence & 255)] + [UInt8](repeating: 0x20, count: 24)
        let sum = stride(from: 0, to: packet.count, by: 2).reduce(UInt32(0)) { $0 + (UInt32(packet[$1]) << 8 | UInt32(packet[$1 + 1])) }
        let check = ~UInt16(truncatingIfNeeded: (sum & 0xFFFF) + (sum >> 16))
        packet[2] = UInt8(check >> 8); packet[3] = UInt8(check & 255)
        return packet
    }
    /// Laufnummer der Antwort, sofern sie zu `id` gehört.
    static func echoReply(_ d: [UInt8], id: UInt16) -> UInt16? {
        let h = d.first.map { $0 >> 4 == 4 ? Int($0 & 15) * 4 : 0 } ?? 0
        guard d.count >= h + 8, d[h] == 0, UInt16(d[h + 4]) << 8 | UInt16(d[h + 5]) == id else { return nil }
        return UInt16(d[h + 6]) << 8 | UInt16(d[h + 7])
    }

    static func query(_ ip: IPv4, port: UInt16, interface: UInt32?, _ bytes: [UInt8], timeout: Double) -> [UInt8]? {
        let fd = open(SOCK_DGRAM, interface: interface)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        guard send(fd, bytes, to: ip, port: port) == 0 else { return nil }
        let end = now() + timeout
        while now() < end, wait(fd, POLLIN, end - now()) {
            if let reply = receive(fd) { if reply.from == ip { return reply.data } } else { return nil }
        }
        return nil
    }
}

/// Kurze TCP-Unterhaltung für Banner und Modbus.
final class TCPSession {
    private let fd: Int32
    init?(_ ip: IPv4, _ port: UInt16, interface: UInt32?, timeout: Double) {
        fd = Net.open(SOCK_STREAM, interface: interface)
        guard fd >= 0 else { return nil }
        guard Net.connect(fd, ip, port) == 0, Net.wait(fd, POLLOUT, timeout), Net.socketError(fd) == 0 else { return nil }
    }
    deinit { if fd >= 0 { close(fd) } }

    func exchange(_ bytes: [UInt8] = [], timeout: Double, until done: ([UInt8]) -> Bool) -> [UInt8] {
        if !bytes.isEmpty, Darwin.send(fd, bytes, bytes.count, 0) != bytes.count { return [] }
        var data: [UInt8] = [], buffer = [UInt8](repeating: 0, count: 2048)
        let end = now() + timeout
        while !done(data), data.count < 8192, now() < end, Net.wait(fd, POLLIN, end - now()) {
            let n = recv(fd, &buffer, buffer.count, 0)
            guard n > 0 else { break }
            data += buffer.prefix(n)
        }
        return data
    }
}

struct Probe { let ip: IPv4; let port: UInt16; let interface: UInt32? }
enum ProbeResult { case open, refused, silent, unreachable }

enum TCPScanner {
    /// Viele Verbindungsversuche parallel in einem Thread. Jede Verbindung wird sofort wieder geschlossen.
    static func run(count: Int, probe: (Int) -> Probe, parallel: Int, timeout: Double, cancel: CancelFlag,
                    progress: (Int) -> Void, result: (Probe, ProbeResult, Double) -> Void) {
        var polls: [pollfd] = [], jobs: [(Probe, Double)] = [], next = 0, finished = 0
        func finish(_ i: Int, _ outcome: ProbeResult) {
            let (p, start) = jobs[i]
            close(polls[i].fd)
            polls.swapAt(i, polls.count - 1); polls.removeLast()
            jobs.swapAt(i, jobs.count - 1); jobs.removeLast()
            finished += 1
            result(p, outcome, now() - start)
        }
        func outcome(_ error: Int32) -> ProbeResult {
            switch error { case 0: .open; case ECONNREFUSED, ECONNRESET: .refused; case ETIMEDOUT: .silent; default: .unreachable }
        }
        while (next < count || !polls.isEmpty) && !cancel.isCancelled {
            while next < count, polls.count < parallel {
                let p = probe(next)
                let fd = Net.open(SOCK_STREAM, interface: p.interface)
                if fd < 0 { if polls.isEmpty { usleep(20_000) }; break } // Dateilimit: warten, bis Plätze frei sind
                next += 1
                let error = Net.connect(fd, p.ip, p.port)
                if error != 0 { close(fd); finished += 1; result(p, outcome(error), 0); continue }
                polls.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                jobs.append((p, now()))
            }
            poll(&polls, nfds_t(polls.count), 20)
            let time = now()
            for i in stride(from: polls.count - 1, through: 0, by: -1) {
                if polls[i].revents != 0 { finish(i, outcome(Net.socketError(polls[i].fd))) }
                else if time - jobs[i].1 > timeout { finish(i, .silent) }
            }
            progress(finished)
        }
        for p in polls { close(p.fd) }
    }
}
