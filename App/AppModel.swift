import SwiftUI
import AppKit
import ScanKit

enum SidebarItem: Hashable {
    case all, new, missing, plugIn, foreign, category(ScanKit.Category)
    var isWatch: Bool { self == .plugIn || self == .foreign }
    var title: String { switch self { case .all: "Alle Geräte"; case .new: "Neu"; case .missing: "Nicht gefunden"; case .plugIn: "Einsteck-Modus"; case .foreign: "Fremde IP-Adressen"; case .category(let c): c.rawValue } }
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

/// Ergebnis eines Bereichs. Bleibt bis zum Beenden der App erhalten, damit man ohne neuen Scan zurückwechseln kann.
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
    /// Gleicher Bereich im selben Netz. 192.168.1.0/24 an zwei Orten sind zwei Einträge.
    func covers(_ other: IntervalSet, _ nets: Set<String>) -> Bool { addresses == other && (nets.isEmpty || networks.isEmpty || !nets.isDisjoint(with: networks)) }
}

struct ServiceCount: Identifiable { let name: String; let ports: String; let count: Int; var id: String { name } }

@MainActor @Observable
final class AppModel {
    // Eingaben
    private(set) var adapters: [NetworkAdapter] = []
    private(set) var selectedAdapters: Set<String> = []
    var rangeText = ""
    var extraPortsText = ""
    var query = ""
    var sidebar: SidebarItem? = .all { didSet {
        // Beide Betriebsarten laufen nur, solange ihre Seite offen ist.
        if sidebar != .plugIn { plugIn.stop() }
        if sidebar != .foreign { foreign.stop() }
    } }
    @ObservationIgnored private(set) lazy var plugIn = WatchModel(.plugIn, app: self)
    @ObservationIgnored private(set) lazy var foreign = WatchModel(.foreign, app: self)
    var watch: WatchModel? { switch sidebar { case .plugIn: plugIn; case .foreign: foreign; default: nil } }
    /// Freigabe für Rohpakete, gilt bis zum Beenden der App.
    var packetAccess: PacketAccess?
    /// Geräte mit fremder Adresse aus dieser Sitzung. Der Einsteck-Modus meldet sie nicht als neu.
    var foreignMACs: Set<String> = []
    var filters: [String] = []
    var matchAll = false
    var selection: Set<IPv4> = []
    var sortOrder: [KeyPathComparator<Row>] = [KeyPathComparator(\.ip)]
    var portEntries: [PortEntry] { didSet { save(portEntries, "ports.json") } }

    enum SettingsTab { case ports, sites, history }
    var settingsTab = SettingsTab.ports
    /// Schlüssel ist das Netz, z. B. „192.168.50.0/24“.
    private(set) var sites: [String: SiteEntry] = [:]

    // Ergebnis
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
    /// Fortschritt laufender Portprüfungen je Gerät.
    private(set) var sweeps: [String: Double] = [:]
    /// Kurze Rückmeldung in der Statuszeile.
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
        var vendor: String { device.vendor ?? (device.isRandomMAC ? "Private Adresse" : "") }
        var mac: String { device.mac ?? "" }
    }

    init() {
        portEntries = Self.load("ports.json") ?? PortEntry.defaults
        history = Self.load("history.json") ?? ScanHistory()
        sites = Self.load("sites.json") ?? [:]
        Task { await refreshAdapters() }
    }

    // MARK: Adapter und Bereich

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

    // MARK: Standorte

    var siteAdapters: [NetworkAdapter] {
        var seen = Set<CIDR>()
        return adapters.filter { !$0.isLocal && seen.insert($0.network).inserted }.sorted { $0.note.localizedStandardCompare($1.note) == .orderedAscending }
    }
    /// Ohne eigene Eingabe wird der Name des Routers im Tailnet vorgeschlagen, eingeschaltet ist der Standort damit nicht.
    func site(_ a: NetworkAdapter) -> SiteEntry { sites[a.network.description] ?? SiteEntry(target: a.routerName ?? "", enabled: false) }
    func setSite(_ a: NetworkAdapter, _ entry: SiteEntry) { sites[a.network.description] = entry; save(sites, "sites.json") }
    func hasSite(for d: Device) -> Bool { siteAdapters.contains { $0.network.contains(d.ip) && site($0).enabled } }

    // MARK: Frühere Ergebnisse

    /// Zeigt ein früheres Ergebnis, ohne neu zu scannen.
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
        // Systemnamen wie „Thunderbolt-Ethernet-Steckplatz 2, Anschluss 3“ sind für die Symbolleiste zu lang. Das Menü zeigt sie vollständig.
        let names = adapters.filter { selectedAdapters.contains($0.id) }.map { $0.isWireless ? "WLAN" : $0.name.count > 20 && $0.name.contains("Ethernet") ? "Ethernet" : $0.name }
        guard let first = names.first else { return "Kein Netz" }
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
            largeScanWarning = "\(addresses.count.formatted()) Adressen und \(extra.count.formatted()) zusätzliche Ports können mehrere Minuten dauern."
            return
        }
        // Ausgewählte Adapter haben Vorrang, die übrigen helfen bei von Hand eingetragenen Bereichen.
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
        isScanning = true; hasScanned = true; progress = 0; phase = "Suche Geräte"; devices = [:]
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
        phase = "Wird gestoppt"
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
            // Beim ersten Start fragt macOS gerade nach der Erlaubnis. Danach soll der Scan von selbst weiterlaufen.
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
        let count = config.addresses.count == 1 ? "1 Adresse" : "\(config.addresses.count.formatted()) Adressen"
        summary = cancelled ? "Scan um \(time) gestoppt" : "\(count) um \(time) in \(Int(Date().timeIntervalSince(started).rounded())) Sekunden gescannt"
        if !siteFailures.isEmpty { summary += ". Router nicht gefragt, " + siteFailures.joined(separator: " ") }
        // Ein abgebrochener Scan überschreibt kein vollständiges Ergebnis.
        if index == nil || !cancelled {
            let scan = StoredScan(id: index.map { scans[$0].id } ?? UUID(), range: shownRange, addresses: config.addresses, adapters: selectedAdapters, devices: devices,
                                  ports: config.allPorts, summary: summary, baseline: baseline, date: started, isComplete: !cancelled, selection: selection)
            if let index { scans[index] = scan } else { scans.append(scan) }
            shownScan = scan.id
        }
    }

    /// Übernimmt ein einzeln untersuchtes Gerät in den Verlauf und in passende Ergebnisse.
    func absorb(_ found: Device, _ addresses: IntervalSet) -> Device {
        history.record([found], addresses: addresses, completed: false)
        let d = history.completed(found)
        save(history, "history.json")
        for i in scans.indices where scans[i].addresses.contains(d.ip.raw) && scans[i].networks.contains(d.network) {
            // Ein Gerät mit neuer Adresse soll nicht doppelt in der Liste stehen.
            scans[i].devices = scans[i].devices.filter { $0.value.key != d.key || $0.key == d.ip }
            scans[i].devices[d.ip] = d
            if scans[i].id == shownScan { devices = scans[i].devices }
        }
        return d
    }

    // MARK: Anzeige

    func name(_ d: Device) -> String { history.known(d)?.customName ?? history.completed(d).name }
    private func matches(_ item: SidebarItem, _ d: Device) -> Bool {
        switch item { case .all: true; case .new: history.isNew(d); case .missing, .plugIn, .foreign: false; case .category(let c): d.categories.contains(c) }
    }
    func count(_ item: SidebarItem) -> Int { item == .missing ? missing.count : devices.values.count { matches(item, $0) } }

    /// „port:502“ im Suchfeld wird als Portfilter gelesen.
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
    /// Gefilterte Ports, die beim letzten Scan gar nicht geprüft wurden.
    var unscannedPorts: [String] { activeFilters.filter { f in UInt32(f).map { !scannedPorts.contains($0) } ?? false } }
    func scanMissingPorts() {
        let missing = unscannedPorts.filter { !((try? InputParser.ports(extraPortsText))?.contains(UInt32($0)!) ?? false) }
        extraPortsText = ([extraPortsText] + missing).filter { !$0.isEmpty }.joined(separator: ", ")
        startScan()
    }

    // MARK: Aktionen

    func copy(_ text: String) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(text, forType: .string) }
    func open(_ d: Device, _ port: OpenPort? = nil) { if let port = port ?? d.primaryPort, let url = d.url(for: port) { NSWorkspace.shared.open(url) } }
    func rename(_ d: Device, to name: String) { history.rename(d, to: name); save(history, "history.json") }
    func clearHistory() { history.clear(); baseline = nil; save(history, "history.json") }
    func setNote(_ d: Device, to text: String) {
        history.setNote(d, to: text)
        // Beim Tippen nicht nach jedem Zeichen auf die Platte schreiben.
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

    // MARK: Fehlende Geräte und Wake-on-LAN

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
                show(notice: valid.count == 1 ? "Weckpaket an \(valid[0].0) gesendet. Der Start kann eine Minute dauern." : "Weckpakete an \(valid.count) Geräte gesendet. Der Start kann eine Minute dauern.")
            } catch { errorMessage = error.localizedDescription }
        }
    }

    // MARK: Alle Ports prüfen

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
                show(notice: "\(name(d)): \(added == 0 ? "keine weiteren offenen Ports" : added == 1 ? "1 weiterer offener Port" : "\(added) weitere offene Ports")")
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
        panel.nameFieldStringValue = "Netzwerkscan \(shownRange.replacingOccurrences(of: "/", with: "-")) \(Date().formatted(Date.ISO8601FormatStyle(timeZone: .current).year().month().day())).csv"
        panel.message = "Exportiert die \(rows.count) angezeigten Geräte."
        panel.begin { [weak self] answer in
            guard answer == .OK, let url = panel.url, let self else { return }
            do { try csv(rows).write(to: url, options: .atomic); show(notice: "\(rows.count) Geräte nach \(url.lastPathComponent) exportiert") }
            catch { errorMessage = "Export fehlgeschlagen: \(error.localizedDescription)" }
        }
    }

    func csv(_ rows: [Row]) -> Data {
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX"); format.dateFormat = "yyyy-MM-dd HH:mm:ss" // Ortszeit
        func date(_ d: Date?) -> String { d.map(format.string) ?? "" }
        let head = ["IP-Adresse", "Name", "Geräteart", "Modell", "Firmware", "Hersteller", "MAC-Adresse", "Offene Ports", "Neu", "Notiz", "Zuerst gesehen", "Zuletzt gesehen"]
        let body = rows.map { r -> [String] in
            let d = r.device, known = history.known(d)
            return [d.ip.description, r.name, d.kind, d.model ?? "", d.firmware ?? "", d.vendor ?? "", d.mac ?? "", d.ports.map { $0.service.hasPrefix("Port ") ? "\($0.number)" : "\($0.number) \($0.service)" }.joined(separator: ", "),
                    r.isNew ? "ja" : "nein", known?.note ?? "", date(known?.firstSeen), date(known?.lastSeen)]
        }
        // Excel erwartet dort ein Semikolon, wo das Komma Dezimalzeichen ist.
        return CSV.make([head] + body, separator: Locale.current.decimalSeparator == "," ? ";" : ",")
    }

    func openPrivacySettings() { NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")!) }

    // MARK: Speichern

    private static func file(_ name: String) -> URL {
        let folder = URL.applicationSupportDirectory.appending(path: "Netzwerkscanner")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder.appending(path: name)
    }
    private static func load<T: Decodable>(_ name: String) -> T? { (try? Data(contentsOf: file(name))).flatMap { try? JSONDecoder().decode(T.self, from: $0) } }
    private func save<T: Encodable>(_ value: T, _ name: String) {
        do { try JSONEncoder().encode(value).write(to: Self.file(name), options: .atomic) } catch { errorMessage = "Speichern fehlgeschlagen: \(error.localizedDescription)" }
    }
}

/// Sammelt Ereignisse vom Scan-Thread, damit die Oberfläche nur wenige Male pro Sekunde neu zeichnet.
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
