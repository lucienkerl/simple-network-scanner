import Foundation
import ScanKit

// Testwerkzeug: scancli [Bereich] [Zusatzports]. Ohne Bereich wird das Netz des aktiven Adapters gescannt.
setvbuf(stdout, nil, _IOLBF, 0)
let adapters = SystemNetwork.adapters()
for a in adapters { print("\(a.isPrimary ? "*" : " ") \(a.group.rawValue) | \(a.name) | \(a.network) | \(a.note) | Router \(a.router?.description ?? "-")") }
if CommandLine.arguments.contains("--adapters") { exit(0) }
guard let first = adapters.first else { exit(1) }
let args = CommandLine.arguments.dropFirst().filter { !$0.hasPrefix("-") }
let range = try InputParser.addresses(args.first ?? first.network.description)
let extra = args.count > 1 ? try InputParser.ports(args[1]) : IntervalSet()
let start = Date()
final class Last: @unchecked Sendable { var phase = "" }
let last = Last()
let engine = ScanEngine(ScanConfiguration(addresses: range, adapters: [first], ports: PortEntry.defaults, extraPorts: extra), cancel: CancelFlag()) { event in
    switch event {
    case .progress(_, let text): if text != last.phase { last.phase = text; print(String(format: "%5.1fs %@", Date().timeIntervalSince(start), text)) }
    case .localNetworkDenied: print("LOKALES NETZ BLOCKIERT")
    case .siteFailed(let text): print("Router: \(text)")
    case .device: break
    }
}
let devices = engine.run()
for d in devices {
    let ports = d.ports.map { "\($0.number) \($0.service)" }.joined(separator: ", ")
    print("\(d.ip) | \(d.name) | \(d.vendor ?? "-") | \(d.mac ?? "-") | \(d.kind) | \(d.categories.map(\.rawValue).joined(separator: "+")) | \(ports)")
    if CommandLine.arguments.contains("-v") { print("      " + d.evidence.joined(separator: "; ")) }
}
print(String(format: "%d Geräte in %.1f s, mit Name: %d, mit MAC: %d", devices.count, Date().timeIntervalSince(start), devices.filter { !$0.names.isEmpty }.count, devices.filter { $0.mac != nil }.count))
