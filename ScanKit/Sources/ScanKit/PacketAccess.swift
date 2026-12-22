import Foundation
import Darwin
import Security
import CPacket

/// Access to raw packets. macOS asks for an administrator password, the app itself never sees it.
/// Access lasts until the app quits. Outside a search the filter lets no packet through.
public final class PacketAccess: @unchecked Sendable {
    public enum Failure: LocalizedError {
        case cancelled, denied, adapter(String)
        public var errorDescription: String? {
            switch self {
            case .cancelled: nil
            case .denied: L("macOS did not grant access to raw packets.")
            case .adapter(let name): L("Raw packets cannot be read on “\(name)”.")
            }
        }
    }
    let fd: Int32
    private init(fd: Int32) { self.fd = fd }
    deinit { close(fd) }

    /// Blocks until the password dialog is answered.
    public static func request() throws -> PacketAccess {
        // macOS creates another device when the last one is opened, so the one with the highest number is free.
        let numbers = ((try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []).compactMap { $0.hasPrefix("bpf") ? Int($0.dropFirst(3)) : nil }
        guard let number = numbers.max() else { throw Failure.denied }
        let path = "/dev/bpf\(number)"

        var reference: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess, let reference else { throw Failure.denied }
        defer { AuthorizationFree(reference, [.destroyRights]) }
        let status = "sys.openfile.readwrite.\(path)".withCString { right in
            kAuthorizationEnvironmentPrompt.withCString { key in
                L("Simple Network Scanner wants to look for devices with a foreign IP address and needs to read network packets to do so.\n\n").withCString { text in
                    var item = AuthorizationItem(name: right, valueLength: 0, value: nil, flags: 0)
                    var prompt = AuthorizationItem(name: key, valueLength: strlen(text), value: UnsafeMutableRawPointer(mutating: text), flags: 0)
                    return withUnsafeMutablePointer(to: &item) { i in withUnsafeMutablePointer(to: &prompt) { p in
                        var rights = AuthorizationRights(count: 1, items: i), environment = AuthorizationEnvironment(count: 1, items: p)
                        return AuthorizationCopyRights(reference, &rights, &environment, [.interactionAllowed, .extendRights, .preAuthorize], nil)
                    } }
                }
            }
        }
        if status == errAuthorizationCanceled { throw Failure.cancelled }
        guard status == errAuthorizationSuccess else { throw Failure.denied }
        var external = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(reference, &external) == errAuthorizationSuccess else { throw Failure.denied }

        var pair: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw Failure.denied }
        defer { close(pair[0]) }
        _ = fcntl(pair[0], F_SETFD, FD_CLOEXEC)
        let process = Process(), input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/libexec/authopen")
        process.arguments = ["-stdoutpipe", "-extauth", "-o", String(O_RDWR), path]
        process.standardInput = input
        process.standardOutput = FileHandle(fileDescriptor: pair[1], closeOnDealloc: false)
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { close(pair[1]); throw Failure.denied }
        close(pair[1])
        try? input.fileHandleForWriting.write(contentsOf: withUnsafeBytes(of: external) { Data($0) })
        try? input.fileHandleForWriting.close()
        let fd = cp_receive_fd(pair[0])
        process.waitUntilExit()
        guard fd >= 0 else { throw Failure.denied }
        return PacketAccess(fd: fd)
    }

    func start(on adapter: NetworkAdapter) throws -> Int {
        _ = cp_bpf_listen(fd, 0)
        let size = cp_bpf_attach(fd, adapter.interface)
        guard size > 0, cp_bpf_listen(fd, 1) == 0 else { throw Failure.adapter(adapter.name) }
        return Int(size)
    }
    func stop() { _ = cp_bpf_listen(fd, 0) }

    func read(size: Int) -> [[UInt8]] {
        var buffer = [UInt8](repeating: 0, count: size)
        let n = Darwin.read(fd, &buffer, size)
        return n > 0 ? Self.split(Array(buffer.prefix(n))) : []
    }

    /// One read returns several packets, each preceded by a bpf_hdr.
    static func split(_ b: [UInt8]) -> [[UInt8]] {
        var result: [[UInt8]] = [], offset = 0
        while offset + 18 <= b.count {
            let (captured, header) = b.withUnsafeBytes { (Int($0.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self)), Int($0.loadUnaligned(fromByteOffset: offset + 16, as: UInt16.self))) }
            guard header >= 18, offset + header + captured <= b.count else { break }
            result.append(Array(b[(offset + header)..<(offset + header + captured)]))
            offset += (header + captured + 3) & ~3
        }
        return result
    }
}

/// What a single packet reveals about its sender.
struct Frame: Equatable {
    var mac: String
    var ip: IPv4?
    var hostName: String?
    /// The device is joining the network right now.
    var isJoining = false
    /// Device announces its own address, common right after startup.
    var isAnnouncing = false

    static func text(_ b: ArraySlice<UInt8>) -> String { b.map { String(format: "%02X", $0) }.joined(separator: ":") }

    static func parse(_ d: [UInt8]) -> Frame? {
        // LLDP and spanning tree come from switch ports, not from devices.
        guard d.count >= 34, d[6] & 1 == 0, d[0...2] != [0x01, 0x80, 0xC2] else { return nil }
        var frame = Frame(mac: text(d[6..<12])), at = 14
        var type = Int(d[12]) << 8 | Int(d[13])
        if type == 0x8100 { type = Int(d[16]) << 8 | Int(d[17]); at = 18 }
        func ip(_ i: Int) -> IPv4? { let raw = d[i..<i + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }; return raw == 0 || raw == .max ? nil : IPv4(raw: raw) }
        switch type {
        case 0x0806 where d.count >= at + 28:
            frame.mac = text(d[(at + 8)..<(at + 14)])
            frame.ip = ip(at + 14)
            frame.isAnnouncing = frame.ip != nil && frame.ip == ip(at + 24)
            frame.isJoining = frame.ip == nil // Checks whether the desired address is free
        case 0x0800 where d.count >= at + 20:
            guard d[0] & 1 == 1 else { return nil }
            frame.ip = ip(at + 12)
            let udp = at + Int(d[at] & 15) * 4, options = udp + 8 + 240
            guard d[at + 9] == 17, d.count > options, d[udp + 2] == 0, d[udp + 3] == 67, d[udp + 8] == 1 else { break }
            var i = options
            while i + 1 < d.count, d[i] != 255 {
                if d[i] == 0 { i += 1; continue }
                let length = Int(d[i + 1]), end = i + 2 + length
                guard end <= d.count else { break }
                if d[i] == 53, length == 1 { frame.isJoining = d[i + 2] == 1 }
                if d[i] == 12 { frame.hostName = String(bytes: d[(i + 2)..<end], encoding: .utf8)?.trimmingCharacters(in: .controlCharacters) }
                i = end
            }
        case 0x86DD where d.count >= at + 40:
            frame.isJoining = d[(at + 8)..<(at + 24)].allSatisfy { $0 == 0 } // IPv6 address check
        default: break
        }
        return frame
    }

    /// ARP request without a sender address (RFC 5227). It disturbs neither tables nor addresses on the network.
    static func arpProbe(from mac: [UInt8], for ip: IPv4) -> [UInt8] {
        let target = (0..<4).map { UInt8(truncatingIfNeeded: ip.raw >> UInt32(24 - $0 * 8)) }
        return [UInt8](repeating: 255, count: 6) + mac + [8, 6, 0, 1, 8, 0, 6, 4, 0, 1] + mac + [0, 0, 0, 0] + [UInt8](repeating: 0, count: 6) + target + [UInt8](repeating: 0, count: 18)
    }
}
