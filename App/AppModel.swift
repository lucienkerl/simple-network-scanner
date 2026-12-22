import SwiftUI
import AppKit
import ScanKit

enum SidebarItem: Hashable {
    case all, new, missing, plugIn, foreign, category(ScanKit.Category)
    var isWatch: Bool { self == .plugIn || self == .foreign }
    var title: String { switch self { case .all: L("All Devices"); case .new: L("New"); case .missing: L("Not Found"); case .plugIn: L("Newly Connected"); case .foreign: L("Foreign IP Addresses"); case .category(let c): c.title } }
    var symbol: String { switch self { case .all: "square.grid.2x2"; case .new: "sparkles"; case .missing: "wifi.slash"; case .plugIn: "cable.connector"; case .foreign: "point.3.connected.trianglepath.dotted"; case .category(let c): c.symbol } }
}

extension ScanKit.Category {
    var symbol: String {
        switch self {
        case .esp: "cpu"; case .modbus: "gauge.with.dots.needle.33percent"; case .computer: "desktopcomputer"; case .phone: "iphone"
        case .camera: "video"; case .printer: "printer"; case .network: "wifi.router"; case .other: "shippingbox"
        }
    }
}

/// Result for one range. Kept until the app quits so you can switch back without scanning again.
struct StoredScan: Identifiable {
    let id: UUID
    let range: String
    let addresses: IntervalSet
    let adapters: Set<String>
    var devices: [IPv4: Device]
    let ports: IntervalSet
    let summary: String
    let baseline: Date?
    let date: Date
    var isComplete = true
    var selection: Set<IPv4> = []

    var networks: Set<String> { Set(devices.values.map(\.network)) }
    /// Same range in the same network. 192.168.1.0/24 at two locations makes two entries.
    func covers(_ other: IntervalSet, _ nets: Set<String>) -> Bool { addresses == other && (nets.isEmpty || networks.isEmpty || !nets.isDisjoint(with: networks)) }
}

struct ServiceCount: Identifiable { let name: String; let ports: String; let count: Int; var id: String { name } }

@MainActor @Observable
final class AppModel {
    // Input
    private(set) var adapters: [NetworkAdapter] = []
    private(set) var selectedAdapters: Set<String> = []
    var rangeText = ""
    var extraPortsText = ""
    var query = ""
    var sidebar: SidebarItem? = .all { didSet {
        // Both modes only run while their page is open.
        if sidebar != .plugIn { plugIn.stop() }
        if sidebar != .foreign { foreign.stop() }
    } }
    @ObservationIgnored private(set) lazy var plugIn = WatchModel(.plugIn, app: self)
    @ObservationIgnored private(set) lazy var foreign = WatchModel(.foreign, app: self)
    var watch: WatchModel? { switch sidebar { case .plugIn: plugIn; case .foreign: foreign; default: nil } }
    /// Permission to read raw packets, valid until the app quits.
    var packetAccess: PacketAccess?
    /// Devices with a foreign address seen in this session. Plug-in mode does not report them as new.
    var foreignMACs: Set<String> = []
    var filters: [String] = []
    var matchAll = false
    var selection: Set<IPv4> = []
    var sortOrder: [KeyPathComparator<Row>] = [KeyPathComparator(\.ip)]
    var portEntries: [PortEntry] { didSet { save(portEntries, "ports.json") } }

    enum SettingsTab { case ports, sites, history, updates }
    var settingsTab = SettingsTab.ports
    /// Keyed by network, e.g. "192.168.50.0/24".
    private(set) var sites: [String: SiteEntry] = [:]

    // Results
    private(set) var devices: [IPv4: Device] = [:]
    private(set) var isScanning = false
    private(set) var hasScanned = false
    private(set) var progress = 0.0
    private(set) var phase = ""
    private(set) var needsPermission = false
    private(set) var scannedPorts = IntervalSet()
    private(set) var summary = ""
    private(set) var baseline: Date?
    private(set) var history: ScanHistory
    private(set) var scans: [StoredScan] = []
    private(set) var shownScan: UUID?
    private(set) var shownRange = ""
    /// Progress of running port checks per device.
    private(set) var sweeps: [String: Double] = [:]
    /// Short feedback in the status bar.
    private(set) var notice: String?
    var errorMessage: String?
    var largeScanWarning: String?
    var renaming: Device?

    private var cancelFlag: CancelFlag?
    private var sweepers: [String: PortSweep] = [:]
    private var noteSave: Task<Void, Never>?
    private var scanID = 0
    private var suggested = ""
    private var keptSelection: Set<IPv4> = []

    struct Row: Identifiable {
        let device: Device
        let name: String
        let isNew: Bool
        let services: String
        let note: String?
        var id: IPv4 { device.ip }
        var ip: IPv4 { device.ip }
        var vendor: String { device.vendor ?? (device.isRandomMAC ? L("Private address") : "") }
        var mac: String { device.mac ?? "" }
    }

    init() {
        portEntries = Self.load("ports.json") ?? PortEntry.defaults
        history = Self.load("history.json") ?? ScanHistory()
        sites = Self.load("sites.json") ?? [:]
        Task { await refreshAdapters() }
    }

    // MARK: Adapters and range

    func refreshAdapters() async {
        guard !isScanning else { return }
        let fresh = await Task.detached { SystemNetwork.adapters() }.value
        guard fresh != adapters, !isScanning else { return }
        let wasEdited = rangeEdited
        adapters = fresh
        selectedAdapters = selectedAdapters.filter { id in fresh.contains { $0.id == id } }
        if selectedAdapters.isEmpty, let first = fresh.first { selectedAdapters = [first.id] }
        applySuggestion(keepText: wasEdited)
    }

    private func applySuggestion(keepText: Bool = false) {
        var nets: [CIDR] = []
        for a in adapters where selectedAdapters.contains(a.id) && !nets.contains(a.network) { nets.append(a.network) }
        suggested = nets.map(\.description).joined(separator: ", ")
        if !keepText { rangeText = suggested }
    }

    var rangeEdited: Bool { !suggested.isEmpty && rangeText != suggested }
    func resetRange() { rangeText = suggested; showStoredSuggestion() }

    func setAdapter(_ a: NetworkAdapter, on: Bool) {
        if on { selectedAdapters.insert(a.id) } else if selectedAdapters.count > 1 { selectedAdapters.remove(a.id) }
        applySuggestion()
        showStoredSuggestion()
    }

    // MARK: Sites

    var siteAdapters: [NetworkAdapter] {
        var seen = Set<CIDR>()
        return adapters.filter { !$0.isLocal && seen.insert($0.network).inserted }.sorted { $0.note.localizedStandardCompare($1.note) == .orderedAscending }
    }
    /// Without user input the router's tailnet name is suggested. That alone does not enable the site.
    func site(_ a: NetworkAdapter) -> SiteEntry { sites[a.network.description] ?? SiteEntry(target: a.routerName ?? "", enabled: false) }
    func setSite(_ a: NetworkAdapter, _ entry: SiteEntry) { sites[a.network.description] = entry; save(sites, "sites.json") }
    func hasSite(for d: Device) -> Bool { siteAdapters.contains { $0.network.contains(d.ip) && site($0).enabled } }

    // MARK: Earlier results

    /// Shows an earlier result without scanning again.
    func show(_ scan: StoredScan) {
        guard !isScanning, scan.id != shownScan else { return }
        keepSelection()
        let available = scan.adapters.filter { id in adapters.contains { $0.id == id } }
        if !available.isEmpty { selectedAdapters = available; applySuggestion(keepText: true) }
        rangeText = scan.range
        devices = scan.devices; scannedPorts = scan.ports; summary = scan.summary; baseline = scan.baseline
        selection = scan.selection; shownScan = scan.id; shownRange = scan.range; hasScanned = true
    }

    func rescan(_ scan: StoredScan) { show(scan); rangeText = scan.range; startScan() }

    func remove(_ scan: StoredScan) {
        scans.removeAll { $0.id == scan.id }
        guard shownScan == scan.id, !isScanning else { return }
        shownScan = nil
        if let last = scans.last { show(last) } else { devices = [:]; selection = []; hasScanned = false }
    }

    private func showStoredSuggestion() {
        guard let addresses = try? InputParser.addresses(rangeText), let scan = scans.filter({ $0.addresses == addresses }).max(by: { $0.date < $1.date }) else { return }
        show(scan)
    }

    private func keepSelection() { if let i = scans.firstIndex(where: { $0.id == shownScan }) { scans[i].selection = selection } }

    var adapterLabel: String {
        // System names such as "Thunderbolt Ethernet Slot 2, Port 3" are too long for the toolbar. The menu shows them in full.
        let names = adapters.filter { selectedAdapters.contains($0.id) }.map { $0.isWireless ? L("Wi-Fi") : $0.name.count > 20 && $0.name.contains("Ethernet") ? "Ethernet" : $0.name }
        guard let first = names.first else { return L("No Network") }
        return names.count > 1 ? "\(first) + \(names.count - 1)" : first
    }

    // MARK: Scan

    func toggleScan() { isScanning ? stop() : startScan() }

    func startScan(confirmed: Bool = false) {
        guard !isScanning else { return }
        let addresses: IntervalSet, extra: IntervalSet
        do {
            addresses = try InputParser.addresses(rangeText)
            extra = try InputParser.ports(extraPortsText)
        } catch { errorMessage = error.localizedDescription; return }
        if !confirmed, addresses.count > 4096 || extra.count > 2000 {
            largeScanWarning = L("\(addresses.count.formatted()) addresses and \(extra.count.formatted()) additional ports can take several minutes.")
            return
        }
        // Selected adapters take priority, the others help with ranges entered by hand.
        let ordered = adapters.filter { selectedAdapters.contains($0.id) } + adapters.filter { !selectedAdapters.contains($0.id) }
        let config = ScanConfiguration(addresses: addresses, adapters: ordered, ports: portEntries, extraPorts: extra,
                                       sites: siteAdapters.compactMap { a in let s = site(a); return s.enabled ? RemoteSite(network: a.network, target: s.target) : nil })

        plugIn.stop(); foreign.stop()
        if sidebar?.isWatch == true { sidebar = .all }
        scanID += 1
        let id = scanID, flag = CancelFlag(), buffer = EventBuffer(), started = Date()
        cancelFlag = flag
        keepSelection()
        if !needsPermission { keptSelection = selection }
        shownScan = nil; shownRange = rangeText.trimmingCharacters(in: .whitespaces)
        isScanning = true; hasScanned = true; progress = 0; phase = L("Looking for devices"); devices = [:]
        scannedPorts = config.allPorts

        let timer = Task { [weak self] in
            while !Task.isCancelled { try? await Task.sleep(for: .milliseconds(150)); self?.apply(buffer.take(), id) }
        }
        let thread = Thread {
            let result = ScanEngine(config, cancel: flag) { buffer.add($0) }.run()
            Task { @MainActor [weak self] in
                timer.cancel()
                let last = buffer.take()
                self?.apply(last, id)
                self?.finish(result, config, id, denied: last.denied, siteFailures: last.siteFailures, cancelled: flag.isCancelled, started: started)
            }
        }
        thread.stackSize = 1 << 20
        thread.start()
    }

    func stop() {
        cancelFlag?.cancel()
        if needsPermission { needsPermission = false; isScanning = false; hasScanned = false; if let last = scans.last { show(last) } }
        phase = L("Stopping")
    }

    private func apply(_ batch: EventBuffer.Batch, _ id: Int) {
        guard id == scanID, isScanning else { return }
        if batch.devices.values.contains(where: { $0.answeredPing || !$0.ports.isEmpty }) { needsPermission = false }
        if !needsPermission { devices.merge(batch.devices) { $1 } }
        if let (value, text) = batch.progress, !needsPermission { progress = max(progress, value); phase = text }
    }

    private func finish(_ result: [Device], _ config: ScanConfiguration, _ id: Int, denied: Bool, siteFailures: [String], cancelled: Bool, started: Date) {
        guard id == scanID, isScanning else { return }
        isScanning = false
        if denied {
            // On first launch macOS is asking for permission right now. The scan should then continue on its own.
            needsPermission = true; isScanning = true; devices = [:]
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(2))
                guard let self, self.needsPermission, self.scanID == id else { return }
                self.isScanning = false
                self.startScan(confirmed: true)
            }
            return
        }
        needsPermission = false
        devices = Dictionary(uniqueKeysWithValues: result.map { ($0.ip, $0) })
        if selection.isEmpty { selection = keptSelection.filter { devices[$0] != nil } }
        history.record(result, addresses: config.addresses, completed: !cancelled)
        devices = devices.mapValues(history.completed)
        let index = scans.firstIndex { $0.covers(config.addresses, Set(result.map(\.network))) }
        if let index {
            let earlier = Dictionary(scans[index].devices.values.map { ($0.key, $0) }) { a, _ in a }
            devices = devices.mapValues { d in earlier[d.key].map { d.keepingPorts(of: $0, outside: config.allPorts) } ?? d }
        }
        baseline = result.compactMap { history.baseline($0.network) }.max()
        save(history, "history.json")
        let time = started.formatted(date: .omitted, time: .shortened)
        let count = config.addresses.count == 1 ? L("1 address") : L("\(config.addresses.count.formatted()) addresses")
        summary = cancelled ? L("Scan stopped at \(time)") : L("\(count) scanned at \(time) in \(Int(Date().timeIntervalSince(started).rounded())) seconds")
        if !siteFailures.isEmpty { summary += L(". Router not queried, ") + siteFailures.joined(separator: " ") }
        // A cancelled scan does not overwrite a complete result.
        if index == nil || !cancelled {
            let scan = StoredScan(id: index.map { scans[$0].id } ?? UUID(), range: shownRange, addresses: config.addresses, adapters: selectedAdapters, devices: devices,
                                  ports: config.allPorts, summary: summary, baseline: baseline, date: started, isComplete: !cancelled, selection: selection)
            if let index { scans[index] = scan } else { scans.append(scan) }
            shownScan = scan.id
        }
    }

    /// Adds a single examined device to the history and to matching results.
    func absorb(_ found: Device, _ addresses: IntervalSet) -> Device {
        history.record([found], addresses: addresses, completed: false)
        let d = history.completed(found)
        save(history, "history.json")
        for i in scans.indices where scans[i].addresses.contains(d.ip.raw) && scans[i].networks.contains(d.network) {
            // A device with a new address must not appear twice in the list.
            scans[i].devices = scans[i].devices.filter { $0.value.key != d.key || $0.key == d.ip }
            scans[i].devices[d.ip] = d
            if scans[i].id == shownScan { devices = scans[i].devices }
        }
        return d
    }

    // MARK: Display

    func name(_ d: Device) -> String { history.known(d)?.customName ?? history.completed(d).name }
    private func matches(_ item: SidebarItem, _ d: Device) -> Bool {
        switch item { case .all: true; case .new: history.isNew(d); case .missing, .plugIn, .foreign: false; case .category(let c): d.categories.contains(c) }
    }
    func count(_ item: SidebarItem) -> Int { item == .missing ? missing.count : devices.values.count { matches(item, $0) } }

    /// "port:502" in the search field is treated as a port filter.
    private var parsedQuery: (text: String, port: String?) {
        guard let match = query.firstMatch(of: /(?i)port:\s*(\d*)/) else { return (query.trimmingCharacters(in: .whitespaces), nil) }
        let port = String(match.1)
        return (query.replacing(match.0, with: "").trimmingCharacters(in: .whitespaces), port.isEmpty ? nil : port)
    }
    var activeFilters: [String] { filters + [parsedQuery.port].compactMap { $0 } }

    var visible: [Row] {
        let (text, port) = parsedQuery
        return devices.values.filter { d in
            guard matches(sidebar ?? .all, d) else { return false }
            if !filters.isEmpty, !(matchAll ? filters.allSatisfy(d.speaks) : filters.contains(where: d.speaks)) { return false }
            if let port, !d.speaks(port) { return false }
            guard !text.isEmpty else { return true }
            return [name(d), d.ip.description, d.mac ?? "", d.vendor ?? "", d.kind, d.model ?? "", history.known(d)?.note ?? ""].contains { $0.localizedCaseInsensitiveContains(text) }
        }.map { d in
            let hits = d.ports.filter { p in activeFilters.contains { $0 == p.service || $0 == String(p.number) } }
            var seen = Set<String>()
            let text = hits.isEmpty ? d.ports.map(\.service).filter { seen.insert($0).inserted }.joined(separator: ", ")
                : hits.map { $0.service.hasPrefix("Port ") ? $0.service : "\($0.service) · \($0.number)" }.joined(separator: ", ")
            return Row(device: d, name: name(d), isNew: history.isNew(d), services: text, note: history.known(d)?.note)
        }.sorted(using: sortOrder)
    }

    var selectedDevice: Device? { selection.count == 1 ? selection.first.flatMap { devices[$0] } : nil }

    var services: [ServiceCount] {
        var found: [String: (Set<UInt16>, Int)] = [:]
        for d in devices.values { for (name, ports) in Dictionary(grouping: d.ports, by: \.service) { found[name, default: ([], 0)].0.formUnion(ports.map(\.number)); found[name]!.1 += 1 } }
        return found.map { ServiceCount(name: $0.key, ports: $0.key.hasPrefix("Port ") ? "" : $0.value.0.sorted().map(String.init).joined(separator: ", "), count: $0.value.1) }
            .sorted { ($1.count, $0.name) < ($0.count, $1.name) }
    }

    func toggleFilter(_ f: String) { if let i = filters.firstIndex(of: f) { filters.remove(at: i) } else { filters.append(f) } }
    /// Filtered ports that the last scan did not check at all.
    var unscannedPorts: [String] { activeFilters.filter { f in UInt32(f).map { !scannedPorts.contains($0) } ?? false } }
    func scanMissingPorts() {
        let missing = unscannedPorts.filter { !((try? InputParser.ports(extraPortsText))?.contains(UInt32($0)!) ?? false) }
        extraPortsText = ([extraPortsText] + missing).filter { !$0.isEmpty }.joined(separator: ", ")
        startScan()
    }

    // MARK: Actions

    func copy(_ text: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(text, forType: .string) }
    func open(_ d: Device, _ port: OpenPort? = nil) { if let port = port ?? d.primaryPort, let url = d.url(for: port) { NSWorkspace.shared.open(url) } }
    func rename(_ d: Device, to name: String) { history.rename(d, to: name); save(history, "history.json") }
    func clearHistory() { history.clear(); baseline = nil; save(history, "history.json") }
    func setNote(_ d: Device, to text: String) {
        history.setNote(d, to: text)
        // Do not write to disk after every keystroke.
        noteSave?.cancel()
        noteSave = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            if !Task.isCancelled { self?.saveNotes() }
        }
    }
    func saveNotes() { if noteSave != nil { noteSave?.cancel(); noteSave = nil; save(history, "history.json") } }

    func show(notice text: String) {
        notice = text
        Task { [weak self] in try? await Task.sleep(for: .seconds(8)); if self?.notice == text { self?.notice = nil } }
    }

    // MARK: Missing devices and Wake-on-LAN

    var missing: [ScanHistory.Missing] {
        guard !isScanning, let scan = scans.first(where: { $0.id == shownScan }), scan.isComplete else { return [] }
        return history.missing(from: Array(devices.values), in: scan.addresses)
    }
    func forget(_ items: [ScanHistory.Missing]) { items.forEach { history.forget($0) }; save(history, "history.json") }
    func canWake(_ mac: String?, _ ip: IPv4) -> Bool { mac != nil && WakeOnLAN.adapter(for: ip, in: adapters) != nil }

    func wake(_ targets: [(name: String, mac: String?, ip: IPv4)]) {
        let adapters = adapters, valid = targets.compactMap { t in t.mac.map { (t.name, $0, t.ip) } }.filter { canWake($0.1, $0.2) }
        guard !valid.isEmpty else { errorMessage = WakeOnLAN.Failure.notLocal.localizedDescription; return }
        Task {
            do {
                try await Task.detached { for (_, mac, ip) in valid { try WakeOnLAN.wake(mac: mac, lastIP: ip, adapters: adapters) } }.value
                show(notice: valid.count == 1 ? L("Wake-up packet sent to \(valid[0].0). Starting up can take a minute.") : L("Wake-up packets sent to \(valid.count) devices. Starting up can take a minute."))
            } catch { errorMessage = error.localizedDescription }
        }
    }

    // MARK: Check all ports

    private func sweepKey(_ d: Device) -> String { d.network + "|" + d.ip.description }
    func sweepProgress(_ d: Device) -> Double? { sweeps[sweepKey(d)] }
    func cancelSweep(_ d: Device) { sweepers[sweepKey(d)]?.cancel.cancel() }

    func sweep(_ d: Device) {
        let key = sweepKey(d)
        guard sweepers[key] == nil, !isScanning else { return }
        let sweeper = PortSweep(d, adapters: adapters, entries: portEntries), before = Set(d.ports.map(\.number))
        sweepers[key] = sweeper; sweeps[key] = 0
        let thread = Thread {
            let ports = sweeper.run { value in Task { @MainActor [weak self] in if self?.sweeps[key] != nil { self?.sweeps[key] = value } } }
            Task { @MainActor [weak self] in
                guard let self else { return }
                sweepers[key] = nil; sweeps[key] = nil
                guard let ports else { return }
                @MainActor func apply(_ x: Device?) -> Device? {
                    guard var x, self.sweepKey(x) == key else { return x }
                    x.ports = ports; x.fullPortScan = Date()
                    return x
                }
                devices[d.ip] = apply(devices[d.ip])
                for w in [plugIn, foreign] { if let x = apply(w.device(d.mac)) { w.update(x) } }
                for i in scans.indices { scans[i].devices[d.ip] = apply(scans[i].devices[d.ip]) }
                let added = ports.count { !before.contains($0.number) }
                show(notice: "\(name(d)): \(added == 0 ? L("no other open ports") : added == 1 ? L("1 more open port") : L("\(added) more open ports"))")
            }
        }
        thread.stackSize = 1 << 20
        thread.start()
    }

    // MARK: Export

    func exportCSV() {
        let rows = visible
        guard !rows.isEmpty else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = L("Network Scan \(shownRange.replacingOccurrences(of: "/", with: "-")) \(Date().formatted(Date.ISO8601FormatStyle(timeZone: .current).year().month().day())).csv")
        panel.message = L("Exports the \(rows.count) devices shown.")
        panel.begin { [weak self] answer in
            guard answer == .OK, let url = panel.url, let self else { return }
            do { try csv(rows).write(to: url, options: .atomic); show(notice: L("\(rows.count) devices exported to \(url.lastPathComponent)")) }
            catch { errorMessage = L("Export failed: \(error.localizedDescription)") }
        }
    }

    func csv(_ rows: [Row]) -> Data {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX"); format.dateFormat = "yyyy-MM-dd HH:mm:ss" // Local time
        func date(_ d: Date?) -> String { d.map(format.string) ?? "" }
        let head = [L("IP Address"), "Name", L("Device Type"), L("Model"), "Firmware", L("Vendor"), L("MAC Address"), L("Open Ports"), L("New"), L("Note"), L("First Seen"), L("Last Seen")]
        let body = rows.map { r -> [String] in
            let d = r.device, known = history.known(d)
            return [d.ip.description, r.name, d.kind, d.model ?? "", d.firmware ?? "", d.vendor ?? "", d.mac ?? "", d.ports.map { $0.service.hasPrefix("Port ") ? "\($0.number)" : "\($0.number) \($0.service)" }.joined(separator: ", "),
                    r.isNew ? L("yes") : L("no"), known?.note ?? "", date(known?.firstSeen), date(known?.lastSeen)]
        }
        // Excel expects a semicolon where the comma is the decimal separator.
        return CSV.make([head] + body, separator: Locale.current.decimalSeparator == "," ? ";" : ",")
    }

    func openPrivacySettings() { NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")!) }

    // MARK: Storage

    private static func file(_ name: String) -> URL {
        let folder = URL.applicationSupportDirectory.appending(path: "Netzwerkscanner") // Original name, keeps existing data
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder.appending(path: name)
    }
    private static func load<T: Decodable>(_ name: String) -> T? { (try? Data(contentsOf: file(name))).flatMap { try? JSONDecoder().decode(T.self, from: $0) } }
    private func save<T: Encodable>(_ value: T, _ name: String) {
        do { try JSONEncoder().encode(value).write(to: Self.file(name), options: .atomic) } catch { errorMessage = L("Saving failed: \(error.localizedDescription)") }
    }
}

/// Collects events from the scan thread so that the UI redraws only a few times per second.
final class EventBuffer: @unchecked Sendable {
    struct Batch { var devices: [IPv4: Device] = [:]; var progress: (Double, String)?; var denied = false; var siteFailures: [String] = [] }
    private let lock = NSLock()
    private var batch = Batch()
    func add(_ event: ScanEvent) {
        lock.withLock {
            switch event {
            case .device(let d): batch.devices[d.ip] = d
            case .progress(let v, let t): batch.progress = (v, t)
            case .localNetworkDenied: batch.denied = true
            case .siteFailed(let text): batch.siteFailures.append(text)
            }
        }
    }
    func take() -> Batch { lock.withLock { defer { batch = Batch(denied: batch.denied, siteFailures: batch.siteFailures) }; return batch } }
}
