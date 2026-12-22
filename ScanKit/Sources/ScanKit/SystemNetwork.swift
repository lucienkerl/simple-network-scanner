import Foundation
import Darwin
import SystemConfiguration

public struct NetworkAdapter: Identifiable, Hashable, Sendable {
    public enum Group: Sendable, CaseIterable {
        case mac, virtual, vpn
        public var title: String { switch self { case .mac: L("This Mac"); case .virtual: L("Virtual Machines"); case .vpn: L("Tailscale and VPN") } }
    }
    public let id: String
    public let interface: String
    public let index: UInt32
    public let name: String
    public let note: String
    public let group: Group
    public let network: CIDR
    public let address: IPv4?
    public let mac: String?
    public let router: IPv4?
    public let isPrimary: Bool
    public let isWireless: Bool
    /// Name of the subnet router in the tailnet, suggested for SSH.
    public var routerName: String? = nil
    /// Directly connected, ARP and multicast work.
    public var isLocal: Bool { group != .vpn }
}

struct ARPEntry { let mac: String; let interface: UInt32 }
struct Route { let destination: CIDR; let gateway: IPv4?; let interface: UInt32 }

public enum SystemNetwork {
    // MARK: Adapters

    public static func adapters() -> [NetworkAdapter] {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let first = pointer else { return [] }
        defer { freeifaddrs(pointer) }

        struct Raw { let name: String; let ip: IPv4; let mask: UInt32; let isPointToPoint: Bool }
        var raws: [Raw] = [], macs: [String: String] = [:]
        for item in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = item.pointee
            guard let addr = entry.ifa_addr else { continue }
            let name = String(cString: entry.ifa_name), flags = Int32(entry.ifa_flags)
            if addr.pointee.sa_family == UInt8(AF_LINK) {
                macs[name] = linkMAC(UnsafeRawPointer(addr), limit: Int(addr.pointee.sa_len))
            } else if addr.pointee.sa_family == UInt8(AF_INET), flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let mask = entry.ifa_netmask {
                raws.append(Raw(name: name, ip: ipv4(UnsafeRawPointer(addr)), mask: ipv4(UnsafeRawPointer(mask)).raw, isPointToPoint: flags & IFF_POINTOPOINT != 0))
            }
        }

        var labels: [String: (String, Bool)] = [:]
        for case let interface as SCNetworkInterface in SCNetworkInterfaceCopyAll() as NSArray {
            guard let bsd = SCNetworkInterfaceGetBSDName(interface) as String? else { continue }
            let label = SCNetworkInterfaceGetLocalizedDisplayName(interface) as String? ?? bsd
            labels[bsd] = (label, SCNetworkInterfaceGetInterfaceType(interface) == kSCNetworkInterfaceTypeIEEE80211)
        }
        let global = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        let primary = global?["PrimaryInterface"] as? String
        let routes = routingTable()
        var routerNames: [CIDR: String]?

        var result: [NetworkAdapter] = []
        for raw in raws {
            let index = if_nametoindex(raw.name)
            if raw.isPointToPoint {
                let isTailscale = CIDR(IPv4("100.64.0.0")!, prefix: 10).contains(raw.ip)
                if isTailscale, routerNames == nil { routerNames = tailscaleRouters() }
                let nets = Set(routes.filter { $0.interface == index && (16...30).contains($0.destination.prefix) && $0.destination.base.isPrivate }.map(\.destination))
                for net in nets.sorted(by: { $0.base < $1.base }) {
                    let via = isTailscale ? (routerNames?[net]).map { L("Via \($0)") } ?? L("Via Tailscale") : L("Via VPN (\(raw.name))")
                    result.append(NetworkAdapter(id: "\(raw.name)/\(net)", interface: raw.name, index: index, name: net.description, note: via, group: .vpn,
                                                 network: net, address: nil, mac: nil, router: nil, isPrimary: false, isWireless: false, routerName: isTailscale ? routerNames?[net] : nil))
                }
                continue
            }
            let net = CIDR(raw.ip, prefix: raw.mask.nonzeroBitCount)
            guard net.prefix < 31 else { continue }
            let isVirtual = raw.name.hasPrefix("bridge") && raw.name != "bridge0" || raw.name.hasPrefix("vmnet") || raw.name.hasPrefix("vnic")
            var label = labels[raw.name]?.0 ?? raw.name
            if isVirtual {
                switch net.description {
                case "10.211.55.0/24": label = L("Parallels (shared)")
                case "10.37.129.0/24": label = L("Parallels (host only)")
                default: label = L("Virtual network (\(raw.name))")
                }
            }
            let router = routes.first { $0.interface == index && $0.destination.prefix == 0 && $0.gateway != nil }?.gateway
            let linkLocal = raw.ip.raw >> 16 == 0xA9FE
            result.append(NetworkAdapter(id: "\(raw.name)/\(net)", interface: raw.name, index: index, name: label,
                                         note: linkLocal ? L("\(raw.ip), no DHCP") : raw.ip.description, group: isVirtual ? .virtual : .mac,
                                         network: net, address: raw.ip, mac: macs[raw.name], router: router,
                                         isPrimary: raw.name == primary, isWireless: labels[raw.name]?.1 ?? false))
        }
        // Active adapter first, link-local last.
        func rank(_ a: NetworkAdapter) -> Int { a.isPrimary ? 0 : a.network.base.raw >> 16 == 0xA9FE ? 2 : 1 }
        return result.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element)
    }

    /// MAC addresses of all interfaces of this Mac, including inactive ones.
    static func ownMACs() -> Set<String> {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let first = pointer else { return [] }
        defer { freeifaddrs(pointer) }
        return Set(sequence(first: first, next: { $0.pointee.ifa_next }).compactMap { item in
            guard let a = item.pointee.ifa_addr, a.pointee.sa_family == UInt8(AF_LINK) else { return nil }
            return linkMAC(UnsafeRawPointer(a), limit: Int(a.pointee.sa_len))
        })
    }

    /// Names of the subnet routers from the Tailscale app, if installed.
    static func tailscaleRouters() -> [CIDR: String] {
        let paths = ["/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
        guard let path = paths.first(where: FileManager.default.isExecutableFile) else { return [:] }
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["status", "--json"]
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return [:] }
        DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if process.isRunning { process.terminate() } }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let peers = json["Peer"] as? [String: [String: Any]] else { return [:] }
        var result: [CIDR: String] = [:]
        for peer in peers.values {
            guard let host = peer["HostName"] as? String, let routes = peer["PrimaryRoutes"] as? [String] else { continue }
            for route in routes {
                let parts = route.split(separator: "/")
                if parts.count == 2, let ip = IPv4(String(parts[0])), let prefix = Int(parts[1]) { result[CIDR(ip, prefix: prefix)] = host }
            }
        }
        return result
    }

    // MARK: Routing and ARP table

    private static func sysctlTable(_ type: Int32, _ flags: Int32) -> [UInt8] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, type, flags]
        for _ in 0..<4 {
            var size = 0
            guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return [] }
            size += size / 4 + 4096
            var buffer = [UInt8](repeating: 0, count: size)
            if sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 { return Array(buffer.prefix(size)) }
            if errno != ENOMEM { return [] }
        }
        return []
    }

    private static func messages(_ buffer: [UInt8], _ body: (rt_msghdr, [Int32: Range<Int>]) -> Void) {
        let header = MemoryLayout<rt_msghdr>.size
        var offset = 0
        while offset + header <= buffer.count {
            let message = buffer.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self) }
            let end = offset + Int(message.rtm_msglen)
            guard message.rtm_msglen >= header, end <= buffer.count else { return }
            var addresses: [Int32: Range<Int>] = [:], position = offset + header
            for bit in 0..<Int32(8) where message.rtm_addrs & (1 << bit) != 0 {
                guard position < end else { break }
                let length = Int(buffer[position])
                addresses[1 << bit] = position..<min(end, position + max(length, 1))
                position += length == 0 ? 4 : (length + 3) & ~3
            }
            body(message, addresses)
            offset = end
        }
    }

    private static func ip(_ buffer: [UInt8], _ range: Range<Int>?) -> IPv4? {
        guard let range else { return nil }
        // Netmasks are truncated, missing bytes count as 0.
        let bytes = (4..<8).map { range.lowerBound + $0 < range.upperBound ? UInt32(buffer[range.lowerBound + $0]) : 0 }
        return IPv4(raw: bytes.reduce(0) { $0 << 8 | $1 })
    }

    static func arpTable() -> [IPv4: ARPEntry] {
        let buffer = sysctlTable(NET_RT_FLAGS, 0x400) // RTF_LLINFO
        var result: [IPv4: ARPEntry] = [:]
        messages(buffer) { message, addresses in
            guard let address = ip(buffer, addresses[RTA_DST]), let link = addresses[RTA_GATEWAY], link.count >= 8, buffer[link.lowerBound + 1] == UInt8(AF_LINK) else { return }
            let mac = buffer.withUnsafeBytes { linkMAC($0.baseAddress! + link.lowerBound, limit: link.count) }
            if let mac, mac != "FF:FF:FF:FF:FF:FF", mac != "00:00:00:00:00:00" { result[address] = ARPEntry(mac: mac, interface: UInt32(message.rtm_index)) }
        }
        return result
    }

    static func routingTable() -> [Route] {
        let buffer = sysctlTable(NET_RT_DUMP, 0)
        var result: [Route] = []
        messages(buffer) { message, addresses in
            guard message.rtm_flags & RTF_UP != 0, let destination = ip(buffer, addresses[RTA_DST]) else { return }
            let isHost = message.rtm_flags & RTF_HOST != 0
            let prefix = isHost ? 32 : (ip(buffer, addresses[RTA_NETMASK])?.raw.nonzeroBitCount ?? 0)
            var gateway: IPv4?
            if let range = addresses[RTA_GATEWAY], range.count >= 8, buffer[range.lowerBound + 1] == UInt8(AF_INET) { gateway = ip(buffer, range) }
            result.append(Route(destination: CIDR(destination, prefix: prefix), gateway: gateway, interface: UInt32(message.rtm_index)))
        }
        return result
    }

    private static func ipv4(_ pointer: UnsafeRawPointer) -> IPv4 {
        IPv4(raw: UInt32(bigEndian: pointer.loadUnaligned(fromByteOffset: 4, as: UInt32.self)))
    }

    private static func linkMAC(_ pointer: UnsafeRawPointer, limit: Int) -> String? {
        guard limit >= 8 else { return nil }
        let bytes = UnsafeRawBufferPointer(start: pointer, count: limit)
        let start = 8 + Int(bytes[5])
        guard bytes[6] == 6, start + 6 <= limit else { return nil }
        return bytes[start..<start + 6].map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}

public enum Vendors {
    private static let table: [Substring: Substring] = {
        guard let url = Bundle.module.url(forResource: "oui", withExtension: "tsv"), let text = try? String(contentsOf: url, encoding: .utf8) else { return [:] }
        var result: [Substring: Substring] = [:]
        result.reserveCapacity(41_000)
        for line in text.split(separator: "\n") {
            guard let tab = line.firstIndex(of: "\t") else { continue }
            result[line[..<tab]] = line[line.index(after: tab)...]
        }
        return result
    }()

    /// Random MAC assigned by the device itself (e.g. "Private Wi-Fi Address").
    public static func isRandom(_ mac: String) -> Bool { (UInt8(mac.prefix(2), radix: 16) ?? 0) & 2 != 0 }
    public static func name(for mac: String) -> String? {
        table[Substring(mac.replacingOccurrences(of: ":", with: "").prefix(6).uppercased())].map(String.init).flatMap { $0.hasPrefix("IEEE Registration") || $0 == "Private" ? nil : $0 }
    }
}
