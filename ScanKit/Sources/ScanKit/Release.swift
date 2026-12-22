import Foundation
import CryptoKit

/// The latest version published on GitHub.
public struct Release: Equatable, Sendable {
    public struct File: Equatable, Sendable { public let url: URL, sha256: String, size: Int }
    public let version: String
    public let files: [String: File]
    public static let latest = URL(string: "https://api.github.com/repos/lucienkerl/simple-network-scanner/releases/latest")!
    public static let page = URL(string: "https://github.com/lucienkerl/simple-network-scanner/releases/latest")!

    /// Reads GitHub's response. Files without a checksum are left out, because they could not be verified.
    public init?(_ data: Data) {
        struct Response: Decodable { struct Asset: Decodable { let name: String, browser_download_url: URL, digest: String?, size: Int }; let tag_name: String, assets: [Asset] }
        guard let r = try? JSONDecoder().decode(Response.self, from: data) else { return nil }
        version = r.tag_name.hasPrefix("v") ? String(r.tag_name.dropFirst()) : r.tag_name
        guard Self.numbers(version) != nil else { return nil }
        var files: [String: File] = [:]
        for a in r.assets { if let digest = a.digest, digest.hasPrefix("sha256:") { files[a.name] = File(url: a.browser_download_url, sha256: String(digest.dropFirst(7)).lowercased(), size: a.size) } }
        self.files = files
    }

    public func isNewer(than current: String) -> Bool {
        guard var new = Self.numbers(version), var old = Self.numbers(current) else { return false }
        while new.count < old.count { new.append(0) }
        while old.count < new.count { old.append(0) }
        return old.lexicographicallyPrecedes(new)
    }
    private static func numbers(_ text: String) -> [Int]? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false).map { $0.allSatisfy(\.isASCII) && !$0.hasPrefix("+") && !$0.hasPrefix("-") ? Int($0) : nil }
        return parts.contains(nil) ? nil : parts.compactMap { $0 }
    }

    public static func sha256(of file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file); defer { try? handle.close() }
        var hash = SHA256()
        while let part = try handle.read(upToCount: 1 << 20), !part.isEmpty { hash.update(data: part) }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
