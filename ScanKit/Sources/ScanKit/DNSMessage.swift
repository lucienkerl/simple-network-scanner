import Foundation

struct DNSName: Hashable, CustomStringConvertible {
    let labels: [String]
    init(_ labels: [String]) { self.labels = labels }
    init(_ text: String) { labels = text.split(separator: ".").map(String.init) }
    var description: String { labels.joined(separator: ".") }
    static func == (a: DNSName, b: DNSName) -> Bool { a.labels.count == b.labels.count && zip(a.labels, b.labels).allSatisfy { $0.lowercased() == $1.lowercased() } }
    func hash(into h: inout Hasher) { for l in labels { h.combine(l.lowercased()) } }
    /// "_wled._tcp" from "Shelf._wled._tcp.local"
    var service: String? {
        guard let i = labels.lastIndex(where: { $0 == "_tcp" || $0 == "_udp" }), i > 0 else { return nil }
        return labels[i - 1] + "." + labels[i]
    }
}

struct DNSRecord {
    enum Value { case a(IPv4), ptr(DNSName), srv(DNSName, UInt16), txt([String: String]), other }
    let name: DNSName
    let value: Value
}

enum DNSMessage {
    static let a: UInt16 = 1, ptr: UInt16 = 12, txt: UInt16 = 16, srv: UInt16 = 33

    static func query(_ questions: [(DNSName, UInt16)], id: UInt16 = 0, recursion: Bool = false, unicastReply: Bool = false) -> [UInt8] {
        var out: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), recursion ? 1 : 0, 0, 0, UInt8(questions.count), 0, 0, 0, 0, 0, 0]
        for (name, type) in questions {
            for label in name.labels { let bytes = Array(label.utf8.prefix(63)); out.append(UInt8(bytes.count)); out += bytes }
            out += [0, UInt8(type >> 8), UInt8(type & 255), unicastReply ? 0x80 : 0, 1]
        }
        return out
    }

    static func reverseName(_ ip: IPv4) -> DNSName { DNSName(ip.description.split(separator: ".").reversed().map(String.init) + ["in-addr", "arpa"]) }

    static func parse(_ d: [UInt8]) -> [DNSRecord] {
        guard d.count >= 12, d[2] & 0x80 != 0 else { return [] }
        func u16(_ i: Int) -> Int { Int(d[i]) << 8 | Int(d[i + 1]) }
        func name(_ start: Int) -> (DNSName, Int)? {
            var labels: [String] = [], i = start, next: Int?, jumps = 0
            while i < d.count {
                let n = Int(d[i])
                if n == 0 { return (DNSName(labels), next ?? i + 1) }
                if n & 0xC0 == 0xC0 {
                    guard i + 1 < d.count, jumps < 32 else { return nil }
                    if next == nil { next = i + 2 }
                    i = (n & 0x3F) << 8 | Int(d[i + 1]); jumps += 1
                } else {
                    guard n < 64, i + 1 + n <= d.count, labels.count < 64 else { return nil }
                    labels.append(String(decoding: d[(i + 1)..<(i + 1 + n)], as: UTF8.self)); i += 1 + n
                }
            }
            return nil
        }
        var i = 12
        for _ in 0..<u16(4) { guard let (_, end) = name(i), end + 4 <= d.count else { return [] }; i = end + 4 }
        var records: [DNSRecord] = []
        for _ in 0..<(u16(6) + u16(8) + u16(10)) {
            guard let (owner, end) = name(i), end + 10 <= d.count else { break }
            let type = UInt16(u16(end)), length = u16(end + 8), start = end + 10
            guard start + length <= d.count else { break }
            var value = DNSRecord.Value.other
            switch type {
            case a where length == 4: value = .a(IPv4(raw: d[start..<start + 4].reduce(0) { $0 << 8 | UInt32($1) }))
            case ptr: if let (target, _) = name(start) { value = .ptr(target) }
            case srv where length > 6: if let (target, _) = name(start + 6) { value = .srv(target, UInt16(u16(start + 4))) }
            case txt:
                var pairs: [String: String] = [:], j = start
                while j < start + length {
                    let n = Int(d[j]); guard j + 1 + n <= start + length else { break }
                    let text = String(decoding: d[(j + 1)..<(j + 1 + n)], as: UTF8.self)
                    if let eq = text.firstIndex(of: "=") { pairs[text[..<eq].lowercased()] = String(text[text.index(after: eq)...]) }
                    j += 1 + n
                }
                value = .txt(pairs)
            default: break
            }
            records.append(DNSRecord(name: owner, value: value))
            i = start + length
        }
        return records
    }
}
