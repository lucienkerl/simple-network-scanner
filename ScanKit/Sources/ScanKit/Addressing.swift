import Foundation

public struct IPv4: Hashable, Comparable, Codable, Sendable, CustomStringConvertible {
    public var raw: UInt32
    public init(raw: UInt32) { self.raw = raw }

    public init?(_ text: String) {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard (1...3).contains(part.count), part.allSatisfy({ $0.isASCII && $0.isNumber }), let octet = UInt8(part) else { return nil }
            value = value << 8 | UInt32(octet)
        }
        raw = value
    }

    public var description: String { "\(raw >> 24).\(raw >> 16 & 255).\(raw >> 8 & 255).\(raw & 255)" }
    public static func < (a: IPv4, b: IPv4) -> Bool { a.raw < b.raw }

    /// RFC 1918, Link-Local und der Tailscale-Bereich 100.64/10.
    public var isPrivate: Bool {
        raw >> 24 == 10 || raw >> 20 == 0xAC1 || raw >> 16 == 0xC0A8 || raw >> 16 == 0xA9FE || raw >> 22 == 0x191
    }
}

public struct CIDR: Hashable, Codable, Sendable, CustomStringConvertible {
    public let base: IPv4
    public let prefix: Int

    public init(_ address: IPv4, prefix: Int) {
        self.prefix = min(32, max(0, prefix))
        base = IPv4(raw: address.raw & CIDR.mask(self.prefix))
    }

    static func mask(_ prefix: Int) -> UInt32 { prefix == 0 ? 0 : UInt32.max << UInt32(32 - prefix) }
    public var description: String { "\(base)/\(prefix)" }
    public func contains(_ ip: IPv4) -> Bool { ip.raw & CIDR.mask(prefix) == base.raw }

    public var broadcast: IPv4 { IPv4(raw: base.raw | ~CIDR.mask(prefix)) }

    /// Nutzbare Adressen, ohne Netz- und Broadcast-Adresse.
    public var hosts: ClosedRange<UInt32> {
        let last = base.raw | ~CIDR.mask(prefix)
        return prefix >= 31 ? base.raw...last : (base.raw + 1)...(last - 1)
    }
}

/// Sortierte, zusammengefasste Zahlenbereiche. Dient für IP-Adressen und Ports.
public struct IntervalSet: Hashable, Codable, Sendable {
    public private(set) var ranges: [ClosedRange<UInt32>] = []
    public init(_ input: [ClosedRange<UInt32>] = []) {
        for range in input.sorted(by: { $0.lowerBound < $1.lowerBound }) {
            if let last = ranges.last, UInt64(range.lowerBound) <= UInt64(last.upperBound) + 1 {
                ranges[ranges.count - 1] = last.lowerBound...max(last.upperBound, range.upperBound)
            } else {
                ranges.append(range)
            }
        }
    }
    public var isEmpty: Bool { ranges.isEmpty }
    public var count: Int { ranges.reduce(0) { $0 + Int($1.upperBound - $1.lowerBound) + 1 } }
    public var values: [UInt32] { ranges.flatMap { Array($0) } }
    public func contains(_ value: UInt32) -> Bool { ranges.contains { $0.contains(value) } }
    public func union(_ other: IntervalSet) -> IntervalSet { IntervalSet(ranges + other.ranges) }
}

public struct InputError: LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

public enum InputParser {
    public static let maxAddresses = 65_536

    private static func tokens(_ text: String) -> [String] {
        // Leerzeichen rund um den Bindestrich erlauben: "10.0.0.1 - 10.0.0.9"
        text.replacingOccurrences(of: #"\s*[-–]\s*"#, with: "-", options: .regularExpression)
            .split(whereSeparator: { ",; \n\t".contains($0) }).map(String.init)
    }

    public static func addresses(_ text: String) throws -> IntervalSet {
        var ranges: [ClosedRange<UInt32>] = []
        for token in tokens(text) {
            let bad = InputError(message: "„\(token)“ ist kein gültiger Bereich. Beispiele: 10.0.0.0/24 oder 10.0.1.50-120")
            if token.contains("/") {
                let parts = token.split(separator: "/", omittingEmptySubsequences: false)
                guard parts.count == 2, let ip = IPv4(String(parts[0])), let prefix = Int(parts[1]), (0...32).contains(prefix) else { throw bad }
                guard prefix >= 16 else { throw InputError(message: "Der Bereich ist zu groß. Möglich ist höchstens ein /16.") }
                ranges.append(CIDR(ip, prefix: prefix).hosts)
            } else if token.contains("-") {
                let parts = token.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard parts.count == 2, let start = IPv4(parts[0]) else { throw bad }
                let end: IPv4
                if let full = IPv4(parts[1]) { end = full }
                else if let octet = UInt8(parts[1]) { end = IPv4(raw: start.raw & 0xFFFF_FF00 | UInt32(octet)) }
                else { throw bad }
                guard start <= end else { throw bad }
                ranges.append(start.raw...end.raw)
            } else {
                guard let ip = IPv4(token) else { throw bad }
                ranges.append(ip.raw...ip.raw)
            }
        }
        guard !ranges.isEmpty else { throw InputError(message: "Gib einen Bereich ein, z. B. 10.0.0.0/24.") }
        let set = IntervalSet(ranges)
        guard set.count <= maxAddresses else { throw InputError(message: "Der Bereich ist zu groß. Möglich sind höchstens 65.536 Adressen.") }
        return set
    }

    public static func ports(_ text: String) throws -> IntervalSet {
        var ranges: [ClosedRange<UInt32>] = []
        for token in tokens(text) {
            let parts = token.split(separator: "-", omittingEmptySubsequences: false).map { UInt32($0) }
            guard (1...2).contains(parts.count), let low = parts[0], let high = parts.last ?? nil,
                  low >= 1, high <= 65_535, low <= high else {
                throw InputError(message: "„\(token)“ ist kein gültiger Port. Beispiele: 8006 oder 9000-9010")
            }
            ranges.append(low...high)
        }
        return IntervalSet(ranges)
    }
}
