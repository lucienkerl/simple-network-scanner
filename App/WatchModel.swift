import SwiftUI
import ScanKit

/// One run of plug-in mode or of the search for foreign IP addresses. Only runs while the page is open.
@MainActor @Observable
final class WatchModel {
    enum Phase: Equatable { case idle, authorizing, preparing, watching }
    /// If the user forgets to stop, watching ends on its own.
    static let limit: TimeInterval = 15 * 60

    let mode: WatchMode
    @ObservationIgnored unowned let app: AppModel
    private(set) var phase = Phase.idle
    private(set) var items: [WatchItem] = []
    private(set) var devices: [String: Device] = [:]
    /// Already seen in an earlier scan, with date.
    private(set) var known: [String: Date] = [:]
    private(set) var identifying: Set<String> = []
    private(set) var knownCount = 0
    private(set) var probing: Double?
    private(set) var adapter: NetworkAdapter?
    private(set) var end: Date?
    private(set) var usesPackets = false
    private(set) var hasRun = false
    var selection: String?

    private var cancelFlag: CancelFlag?
    private var runID = 0
    private var attempts: [String: (ip: IPv4, count: Int)] = [:]

    init(_ mode: WatchMode, app: AppModel) { self.mode = mode; self.app = app }

    var isRunning: Bool { phase != .idle }
    var candidates: [NetworkAdapter] { app.adapters.filter { app.selectedAdapters.contains($0.id) && $0.group == .mac } }

    /// Unknown devices first, newest on top.
    var sorted: [WatchItem] {
        func rank(_ i: WatchItem) -> Int { i.reason == .returned || i.localIP != nil ? 2 : known[i.mac] != nil || isUncertain(i) ? 1 : 0 }
        return items.sorted { (rank($0), $1.firstSeen, $0.mac) < (rank($1), $0.firstSeen, $1.mac) }
    }

    /// Foreign address without joining the network: may have been there for longer.
    func isUncertain(_ i: WatchItem) -> Bool { mode == .plugIn && i.isForeign && !i.hasAnnounced }

    func start(packets: Bool, extra text: String = "") {
        guard !isRunning, !app.isScanning else { return }
        let adapters = candidates
        guard let first = adapters.first else { app.errorMessage = L("Choose one of this Mac’s network adapters above. Devices being connected cannot be watched behind Tailscale."); return }
        var extra = IntervalSet()
        if !text.trimmingCharacters(in: .whitespaces).isEmpty {
            do { extra = try InputParser.addresses(text) } catch { app.errorMessage = error.localizedDescription; return }
            guard extra.count <= 4096 else { app.errorMessage = L("At most 4,096 additional addresses are possible."); return }
        }
        runID += 1
        let id = runID
        items = []; devices = [:]; known = [:]; identifying = []; attempts = [:]; selection = nil; probing = nil; end = nil
        adapter = first; usesPackets = packets
        guard packets, app.packetAccess == nil else { run(adapters, app.packetAccess, extra, id); return }
        phase = .authorizing
        Task {
            let result = await Task.detached { Result { try PacketAccess.request() } }.value
            if case .success(let access) = result { app.packetAccess = access }
            guard id == runID, phase == .authorizing else { return }
            switch result {
            case .success(let access): run(adapters, access, extra, id)
            case .failure(let error):
                phase = .idle
                if case PacketAccess.Failure.cancelled = error { return }
                app.errorMessage = error.localizedDescription
            }
        }
    }

    private func run(_ adapters: [NetworkAdapter], _ access: PacketAccess?, _ extra: IntervalSet, _ id: Int) {
        let flag = CancelFlag()
        cancelFlag = flag
        phase = .preparing; hasRun = true
        end = Date().addingTimeInterval(Self.limit)
        let watcher = Watcher(mode: mode, adapters: adapters, access: usesPackets ? access : nil, extra: extra, seen: app.foreignMACs, cancel: flag) { event in
            Task { @MainActor [weak self] in self?.handle(event, id) }
        }
        let thread = Thread { watcher.run() }
        thread.stackSize = 1 << 20
        thread.start()
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.limit))
            guard let self, self.runID == id, self.isRunning else { return }
            self.stop()
            self.app.show(notice: L("Ended automatically after 15 minutes"))
        }
    }

    func stop() {
        cancelFlag?.cancel(); cancelFlag = nil
        runID += 1
        phase = .idle; probing = nil; end = nil; identifying = []
    }

    private func handle(_ event: WatchEvent, _ id: Int) {
        guard id == runID, isRunning else { return }
        switch event {
        case .ready(let count): if mode == .foreign, phase == .watching { return }; knownCount = count; phase = .watching
        case .probing(let value): probing = value; if mode == .foreign { phase = .watching }
        case .failed(let text): stop(); app.packetAccess = nil; app.errorMessage = text
        case .items(let list):
            items = list
            app.foreignMACs.formUnion(list.filter(\.isForeign).map(\.mac))
            for item in list where !item.isForeign { if let ip = item.ip, attempts[item.mac]?.ip != ip { attempts[item.mac] = (ip, 0); identify(item, ip, id) } }
        }
    }

    /// Examines only this one device, using the same means as a normal scan.
    private func identify(_ item: WatchItem, _ ip: IPv4, _ id: Int) {
        let mac = item.mac
        identifying.insert(mac)
        let addresses = IntervalSet([ip.raw...ip.raw])
        let config = ScanConfiguration(addresses: addresses, adapters: candidates, ports: app.portEntries), flag = cancelFlag ?? CancelFlag()
        Thread {
            let found = ScanEngine(config, cancel: flag) { _ in }.run().first
            Task { @MainActor [weak self] in
                guard let self, self.runID == id, self.attempts[mac]?.ip == ip else { return }
                self.identifying.remove(mac)
                if let found, found.mac == mac {
                    if self.known[mac] == nil, self.devices[mac] == nil, let old = self.app.history.known(found) { self.known[mac] = old.lastSeen }
                    self.devices[mac] = self.app.absorb(found, addresses)
                    if self.selection == nil, self.known[mac] == nil { self.selection = mac }
                }
                // Services are often not running yet right after power-on.
                self.attempts[mac]?.count += 1
                guard let count = self.attempts[mac]?.count, count < 3, self.devices[mac]?.ports.isEmpty ?? true else { return }
                try? await Task.sleep(for: .seconds(10))
                if self.runID == id, self.attempts[mac]?.ip == ip { self.identify(item, ip, id) }
            }
        }.start()
    }

    func update(_ d: Device) { if let mac = d.mac, devices[mac]?.ip == d.ip { devices[mac] = d } }
    func device(_ mac: String?) -> Device? { mac.flatMap { devices[$0] }.map { app.devices[$0.ip].flatMap { [mac] d in d.mac == mac ? d : nil } ?? $0 } }

    func name(_ item: WatchItem) -> String {
        if let d = device(item.mac) { let name = app.name(d); if name != L("Unknown device") || item.hostName == nil { return name } }
        let old = app.history.known(mac: item.mac)
        return old?.customName ?? old?.foundName ?? item.hostName ?? item.vendor.map { L("\($0) device") } ?? L("Unknown device")
    }
}
