import SwiftUI
import AppKit
import Security
import ScanKit

/// Looks for a new version when the app starts, downloads it and puts it in place when the app quits.
/// Nothing runs while the app is closed.
@MainActor @Observable
final class Updater {
    enum State: Equatable { case idle, checking, current, loading(String), ready(String), available(String), failed(String) }
    private(set) var state = State.idle
    var isAutomatic = UserDefaults.standard.object(forKey: "UpdatesAutomatically") as? Bool ?? true { didSet { UserDefaults.standard.set(isAutomatic, forKey: "UpdatesAutomatically"); if isAutomatic { check() } } }
    var isNoticeHidden = false
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
    @ObservationIgnored private var update: URL?
    @ObservationIgnored private var folder: URL?

    private static let asset = "SimpleNetworkScanner-mac.zip"
    private static let app = Bundle.main.bundleURL
    /// macOS runs apps opened straight from the download folder from a read-only copy. Those cannot be replaced.
    private static var canInstall: Bool { !app.path.contains("/AppTranslocation/") && FileManager.default.isWritableFile(atPath: app.deletingLastPathComponent().path) && FileManager.default.isWritableFile(atPath: app.path) }
    private static var feed: URL {
        #if DEBUG
        if let text = ProcessInfo.processInfo.environment["NETWORKSCANNER_FEED"], let url = URL(string: text) { return url }
        #endif
        return Release.latest
    }

    func start() { if isAutomatic { check() } }

    var isBusy: Bool { switch state { case .checking, .loading: true; default: false } }

    func check(byUser: Bool = false) {
        if case .ready = state { isNoticeHidden = false; return }
        guard !isBusy else { return }
        state = .checking
        Task {
            do {
                var request = URLRequest(url: Self.feed, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
                request.setValue("NetworkScanner", forHTTPHeaderField: "User-Agent")
                let (data, response) = try await URLSession.shared.data(for: request)
                guard (response as? HTTPURLResponse)?.statusCode == 200, let release = Release(data) else { throw UpdateError.noAnswer }
                guard release.isNewer(than: version) else { state = .current; return }
                guard let file = release.files[Self.asset], Self.canInstall else { state = .available(release.version); isNoticeHidden = false; return }
                state = .loading(release.version)
                update = try await Self.fetch(file, version: release.version, into: try newFolder())
                state = .ready(release.version); isNoticeHidden = false
            } catch {
                discard()
                // Being offline is normal for this app, so only a check by the user reports it.
                state = byUser ? .failed(error.localizedDescription) : .idle
            }
        }
    }

    /// On the same volume as the app, so that replacing it is a single step.
    private func newFolder() throws -> URL {
        discard()
        let url = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: Self.app, create: true)
        folder = url
        return url
    }
    private func discard() { if let folder { try? FileManager.default.removeItem(at: folder) }; folder = nil; update = nil }

    nonisolated private static func fetch(_ file: Release.File, version: String, into folder: URL) async throws -> URL {
        let (temporary, response) = try await URLSession.shared.download(from: file.url)
        defer { try? FileManager.default.removeItem(at: temporary) }
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw UpdateError.noAnswer }
        guard try Release.sha256(of: temporary) == file.sha256 else { throw UpdateError.damaged }
        let unzip = Process(); unzip.executableURL = URL(filePath: "/usr/bin/ditto"); unzip.arguments = ["-x", "-k", temporary.path, folder.path]
        try unzip.run(); unzip.waitUntilExit()
        guard unzip.terminationStatus == 0, let app = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first(where: { $0.pathExtension == "app" }) else { throw UpdateError.damaged }
        try verify(app)
        guard Bundle(url: app)?.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == version else { throw UpdateError.damaged }
        return app
    }

    /// Accepts only an intact app with this identifier, signed with the developer's certificate.
    nonisolated private static func verify(_ app: URL) throws {
        var code: SecStaticCode?, requirement: SecRequirement?
        let rule = #"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "4JT3V7XVXM" and identifier "local.netzwerkscanner""#
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code, SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode), requirement) == errSecSuccess else { throw UpdateError.damaged }
    }

    /// Runs while the app quits. The running program keeps working from the files already opened.
    func installWhenQuitting() {
        guard let update else { return }
        do { _ = try FileManager.default.replaceItemAt(Self.app, withItemAt: update) } catch { NSLog("Update failed: %@", error.localizedDescription) }
        discard()
    }

    func restart() {
        // Waits until this process is gone, otherwise two instances would run at the same time.
        let wait = Process(); wait.executableURL = URL(filePath: "/bin/sh")
        wait.arguments = ["-c", #"while kill -0 "$1" 2>/dev/null; do sleep 0.1; done; exec /usr/bin/open -n "$2""#, "sh", String(ProcessInfo.processInfo.processIdentifier), Self.app.path]
        do { try wait.run() } catch { state = .failed(error.localizedDescription); return }
        NSApp.terminate(nil)
    }
}

enum UpdateError: LocalizedError {
    case noAnswer, damaged
    var errorDescription: String? { switch self { case .noAnswer: L("GitHub did not provide any version information. Try again later."); case .damaged: L("The downloaded update is damaged and was not installed.") } }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let updater = Updater()
    func applicationDidFinishLaunching(_ notification: Notification) { updater.start() }
    func applicationWillTerminate(_ notification: Notification) { updater.installWhenQuitting() }
}

/// One line above the content once an update is ready.
struct UpdateNotice: View {
    @Environment(Updater.self) private var updater
    @Environment(AppModel.self) private var model
    var body: some View {
        if !updater.isNoticeHidden, let (text, isReady) = content {
            HStack(spacing: 12) {
                Label(text, systemImage: "arrow.down.circle").lineLimit(2)
                Spacer()
                if isReady { Button(L("Restart Now")) { updater.restart() }.disabled(model.isScanning) } else { Link(L("Open Download Page"), destination: Release.page) }
                Button(L("Hide"), systemImage: "xmark") { updater.isNoticeHidden = true }.labelStyle(.iconOnly).buttonStyle(.borderless)
            }.padding(.horizontal, 16).padding(.vertical, 8).background(.quaternary.opacity(0.5))
            Divider()
        }
    }
    private var content: (String, Bool)? {
        switch updater.state {
        case .ready(let v): (L("Version \(v) is ready and will be installed when you quit."), true)
        case .available(let v): (L("Version \(v) is available."), false)
        default: nil
        }
    }
}

struct UpdateSettings: View {
    @Environment(Updater.self) private var updater
    @Environment(AppModel.self) private var model
    var body: some View {
        @Bindable var updater = updater
        Form {
            Section {
                Toggle(L("Install updates automatically"), isOn: $updater.isAutomatic)
                LabeledContent(L("Installed Version"), value: updater.version)
                LabeledContent {
                    if case .ready = updater.state { Button(L("Restart Now")) { updater.restart() }.disabled(model.isScanning) }
                    else if case .available = updater.state { Link(L("Open Download Page"), destination: Release.page) }
                    else { Button(L("Check for Updates")) { updater.check(byUser: true) }.disabled(updater.isBusy) }
                } label: { Text(status) }
            } footer: { Text(L("The app asks GitHub for a new version at launch and installs it when you quit. No scan data is sent.")) }
        }.formStyle(.grouped)
    }
    private var status: String {
        switch updater.state {
        case .idle: L("Not checked yet"); case .checking: L("Checking for updates"); case .current: L("This is the latest version.")
        case .loading(let v): L("Downloading version \(v)"); case .ready(let v): L("Version \(v) is ready and will be installed when you quit.")
        case .available(let v): L("Version \(v) is available."); case .failed(let text): text
        }
    }
}
