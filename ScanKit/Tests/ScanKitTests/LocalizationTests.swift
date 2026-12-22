import Foundation
import Testing
@testable import ScanKit

@Suite struct LocalizationTests {
    @Test func german() {
        #expect(!Localization.german.isEmpty)
        #expect(Localization.text("Open \("SSH") (Port \(22))", "de") == "SSH öffnen (Port 22)")
        #expect(Localization.text("Open \("SSH") (Port \(22))", "en") == "Open SSH (Port 22)")
        #expect(Localization.text("SNMP reports: \("100 %@ load")", "de") == "SNMP meldet: 100 %@ load")
    }
    /// Port lists saved by the German-only version must stay readable.
    @Test func oldPortList() throws {
        let old = #"[{"id":"6F1C1B1E-0B0A-4C0E-9B3B-0A5A5B0C7D11","name":"Drucken","ports":"9100","openWith":"Nichts","enabled":true}]"#
        #expect(try JSONDecoder().decode([PortEntry].self, from: Data(old.utf8)).first?.openWith == OpenWith.none)
    }
    /// Every text in the source code needs a German translation with the same number of values.
    @Test func complete() throws {
        for (key, value) in Localization.german { #expect(key.components(separatedBy: "%@").count == value.components(separatedBy: "%@").count, "\(key)") }
        let root = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../..").standardized
        let files = try ["App", "ScanKit/Sources/ScanKit"].flatMap { try FileManager.default.contentsOfDirectory(at: root.appending(path: $0), includingPropertiesForKeys: nil) }.filter { $0.pathExtension == "swift" }
        var used = Set<String>()
        for file in files { used.formUnion(Self.keys(try String(contentsOf: file, encoding: .utf8))) }
        #expect(used.count > 200)
        #expect(used.filter { Localization.german[$0] == nil }.sorted() == [])
        #expect(Localization.german.keys.filter { !used.contains($0) }.sorted() == [])
    }
    /// Reads the keys of all L("…") calls, including nested ones.
    static func keys(_ source: String) -> [String] {
        source.components(separatedBy: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.flatMap { line in
            line.ranges(of: "L(\"").compactMap { start -> String? in
                if start.lowerBound > line.startIndex, line[line.index(before: start.lowerBound)].isLetter { return nil }
                var key = "", rest = line[start.upperBound...]
                while let c = rest.first, c != "\"" {
                    if rest.hasPrefix("\\(") {
                        var depth = 0
                        repeat { let x = rest.removeFirst(); if x == "(" { depth += 1 }; if x == ")" { depth -= 1; if depth == 0 { break } } } while !rest.isEmpty
                        key += "%@"
                    } else if c == "\\" { rest.removeFirst(); key += rest.removeFirst() == "n" ? "\n" : "" } else { key.append(rest.removeFirst()) }
                }
                return key
            }
        }
    }
}
