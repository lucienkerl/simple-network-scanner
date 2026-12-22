import Foundation
import Testing
@testable import ScanKit

@Suite struct ReleaseTests {
    private func release(_ tag: String) -> Release? {
        Release(Data(#"{"tag_name":"\#(tag)","assets":[{"name":"a.zip","browser_download_url":"https://example.com/a.zip","digest":"sha256:AB12","size":5},{"name":"b.zip","browser_download_url":"https://example.com/b.zip","digest":null,"size":5}]}"#.utf8))
    }
    @Test func parse() throws {
        let r = try #require(release("v0.5.0"))
        #expect(r.version == "0.5.0")
        #expect(r.files == ["a.zip": .init(url: URL(string: "https://example.com/a.zip")!, sha256: "ab12", size: 5)])
        #expect(release("nightly") == nil); #expect(release("v1.-2") == nil); #expect(Release(Data("{}".utf8)) == nil)
    }
    @Test func order() throws {
        let r = try #require(release("v0.10"))
        #expect(r.isNewer(than: "0.9.9")); #expect(r.isNewer(than: "0.4"))
        #expect(!r.isNewer(than: "0.10.0")); #expect(!r.isNewer(than: "0.10.1")); #expect(!r.isNewer(than: "1.0")); #expect(!r.isNewer(than: "?"))
    }
    @Test func checksum() throws {
        let file = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString); defer { try? FileManager.default.removeItem(at: file) }
        try Data("abc".utf8).write(to: file)
        #expect(try Release.sha256(of: file) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }
}
