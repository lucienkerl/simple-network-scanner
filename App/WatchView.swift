import SwiftUI
import ScanKit

struct WatchView: View {
    @Environment(AppModel.self) private var model
    @Bindable var watch: WatchModel
    @AppStorage("plugInFindsForeign") private var includeForeign = false
    @AppStorage("extraForeignRange") private var extraRange = ""

    private var isPlugIn: Bool { watch.mode == .plugIn }

    var body: some View {
        if watch.isRunning || watch.hasRun && !watch.items.isEmpty { results } else { intro }
    }

    // MARK: Start

    private var intro: some View {
        VStack(spacing: 8) {
            Image(systemName: isPlugIn ? "cable.connector" : "point.3.connected.trianglepath.dotted").font(.system(size: 56, weight: .light)).foregroundStyle(.tint).padding(.bottom, 10)
            Text(isPlugIn ? L("Connect a Device and Find It") : L("Find Devices with a Foreign IP Address")).font(.title).bold()
            Text(isPlugIn ? L("Start watching first, then connect the device. Only newly connected devices appear here.")
                          : L("Finds devices on the same cable or Wi-Fi whose fixed IP address does not match your network, such as a camera at 192.168.1.108."))
                .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 420)
            VStack(alignment: .leading, spacing: 10) {
                if isPlugIn {
                    Toggle(L("Also find devices with a foreign IP address"), isOn: $includeForeign)
                } else {
                    LabeledContent(L("Also search")) { TextField(L("Also search"), text: $extraRange, prompt: Text(L("e.g. 192.168.77.0/24"))).labelsHidden().frame(width: 190) }
                    Text(L("Common factory networks such as 192.168.0.x, 192.168.1.x and 10.0.0.x are always included.")).font(.callout).foregroundStyle(.secondary)
                }
                if !isPlugIn || includeForeign, model.packetAccess == nil {
                    Label(L("macOS asks for your password for this, once per app launch."), systemImage: "lock").font(.callout).foregroundStyle(.secondary)
                }
            }.padding(.top, 14)
            Button(isPlugIn ? L("Start Watching") : L("Start Search")) { start() }.buttonStyle(.borderedProminent).controlSize(.extraLarge).keyboardShortcut(.defaultAction)
                .padding(.top, 14).disabled(model.isScanning || watch.candidates.isEmpty)
            Text(watch.candidates.first.map { L("Using \($0.name) (\($0.network.description))") } ?? L("Choose one of this Mac’s network adapters above."))
                .font(.callout).foregroundStyle(.secondary).padding(.top, 4)
        }.frame(maxWidth: .infinity, maxHeight: .infinity).padding()
    }

    private func start() { watch.start(packets: !isPlugIn || includeForeign, extra: isPlugIn ? "" : extraRange) }

    // MARK: Results

    private var results: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                status
                Spacer()
                if watch.isRunning { Button(L("End")) { watch.stop() }.keyboardShortcut(.cancelAction) }
                else { Button(L("Restart")) { start() }.disabled(model.isScanning) }
            }.padding(.horizontal, 14).frame(height: 42)
            Divider()
            List(selection: $watch.selection) {
                let all = watch.sorted, second = all.filter { $0.localIP != nil }
                let first = all.filter { $0.localIP == nil }
                if !first.isEmpty { Section(isPlugIn ? L("Found: \(first.count)") : L("Found only at a foreign IP address: \(first.count)")) { rows(first) } }
                if !second.isEmpty { Section(L("Second address of known devices: \(second.count)")) { rows(second) } }
            }
            .listStyle(.inset).environment(\.defaultMinListRowHeight, 58)
            .overlay { if watch.items.isEmpty { waiting.frame(maxWidth: .infinity, maxHeight: .infinity).background(.background) } }
        }
    }

    private func rows(_ items: [WatchItem]) -> some View { ForEach(items) { WatchRow(watch: watch, item: $0).tag($0.mac) } }

    @ViewBuilder private var status: some View {
        switch watch.phase {
        case .idle: Text(L("Ended")).foregroundStyle(.secondary)
        case .authorizing: Text(L("Waiting for your password")).foregroundStyle(.secondary)
        case .preparing: ProgressView().controlSize(.small); Text(isPlugIn ? L("Recording the devices already present") : L("Searching"))
        case .watching:
            if let value = watch.probing {
                ProgressView(value: value).frame(width: 140).controlSize(.small)
                Text(L("Searching common factory networks")).foregroundStyle(.secondary)
            } else {
                Image(systemName: "circle.fill").font(.system(size: 8)).foregroundStyle(.green)
                Text(isPlugIn ? L("Ready, connect the device now. \(watch.knownCount) existing devices are hidden.") : L("Factory networks searched, still listening"))
            }
        }
    }

    @ViewBuilder private var waiting: some View {
        switch watch.phase {
        case .authorizing: ContentUnavailableView(L("Enter Your Password"), systemImage: "lock", description: Text(L("macOS protects access to network packets. Your password goes only to macOS.")))
        case .preparing where !isPlugIn: ContentUnavailableView(L("Searching"), systemImage: "network", description: Text(L("Devices appear as soon as they respond.")))
        case .preparing: ContentUnavailableView(L("Do Not Connect Yet"), systemImage: "hourglass", description: Text(L("The devices already present are being recorded. This takes a few seconds.")))
        default:
            if isPlugIn { ContentUnavailableView(L("Connect the Device Now"), systemImage: "cable.connector", description: Text(L("It appears here as soon as it shows up on the network. On Wi-Fi this can take half a minute after power-on."))) }
            else if watch.probing != nil { ContentUnavailableView(L("Searching"), systemImage: "network", description: Text(L("Devices appear as soon as they respond."))) }
            else { ContentUnavailableView(L("No Device with a Foreign IP Address Found"), systemImage: "checkmark.circle", description: Text(L("Restart the device you are looking for while the search is running. Many devices announce themselves at power-on."))) }
        }
    }
}

private struct WatchRow: View {
    @Environment(AppModel.self) private var model
    let watch: WatchModel
    let item: WatchItem
    @State private var showsConnect = false

    private var tag: (String, Color) {
        if item.localIP != nil { return (L("Second address"), .secondary) }
        if item.isLinkLocal { return (L("No DHCP"), .orange) }
        if item.isForeign { return (L("Foreign IP"), .orange) }
        switch item.reason {
        case .returned: return (L("Back again"), .secondary)
        case .moved: return (L("New IP"), .blue)
        case .new: return watch.known[item.mac] == nil ? (L("New"), .accentColor) : (L("Known"), .secondary)
        }
    }

    var body: some View {
        let device = watch.device(item.mac)
        HStack(spacing: 12) {
            Image(systemName: device?.categories.first?.symbol ?? "shippingbox").font(.title2).foregroundStyle(tag.1 == .secondary ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tint)).frame(width: 32)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(watch.name(item)).font(.headline).lineLimit(1)
                    Text(tag.0).font(.caption.weight(.medium)).padding(.horizontal, 6).padding(.vertical, 1).foregroundStyle(tag.1).background(tag.1.opacity(0.15), in: .capsule)
                }
                Text([device.flatMap { $0.kind == L("Unknown device") ? nil : $0.kind }, item.localIP.map { L("also \($0.description)") }, item.vendor ?? L("Private address"), item.mac, watch.isUncertain(item) ? L("may have been there for longer") : nil, L("since \(item.firstSeen.formatted(date: .omitted, time: .standard))")].compactMap { $0 }.joined(separator: "  ·  "))
                    .font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 12)
            if watch.identifying.contains(item.mac) { ProgressView().controlSize(.small).help(L("Examining device")) }
            if let ip = item.ip {
                Text(ip.description).font(.title2.weight(.semibold)).monospacedDigit().textSelection(.enabled)
                Button(L("Copy")) { model.copy(ip.description) }
                if item.isForeign {
                    Button(L("Connect…")) { showsConnect = true }.popover(isPresented: $showsConnect, arrowEdge: .bottom) { ConnectHelp(watch: watch, ip: ip) }
                } else if let device, let port = device.primaryPort { Button(L("Open")) { model.open(device, port) }.help(L("Open \(port.service)")) }
            } else { Text(L("No IP address yet")).foregroundStyle(.secondary) }
        }.frame(height: 54) // Fixed height, otherwise the list clips rows when a device moves to another section.
    }
}

/// The Mac temporarily needs a second address in the device's network. The app does not change that itself.
private struct ConnectHelp: View {
    @Environment(AppModel.self) private var model
    let watch: WatchModel
    let ip: IPv4

    var body: some View {
        let t = TemporaryAddress(for: ip, interface: watch.adapter?.interface ?? "en0", taken: Set(watch.items.compactMap(\.ip)))
        VStack(alignment: .leading, spacing: 12) {
            Text(L("Reach \(ip.description)")).font(.headline)
            Text(L("Your Mac is on a different network. With a second, temporary address you can reach the device. Enter the commands in Terminal.")).fixedSize(horizontal: false, vertical: true)
            step(L("1. Add address \(t.address.description)"), t.add)
            VStack(alignment: .leading, spacing: 4) {
                Text(L("2. Open and reconfigure the device")).bold()
                Button(L("Open http://\(ip.description)")) { NSWorkspace.shared.open(URL(string: "http://\(ip.description)")!) }
            }
            step(L("3. Remove the address again"), t.remove)
            Text(L("The second address is also gone after restarting the Mac.")).font(.callout).foregroundStyle(.secondary)
            if watch.items.count(where: { $0.ip == ip }) > 1 {
                Label(L("Several devices use this address. Only one of them can be reached, so disconnect the others first."), systemImage: "exclamationmark.triangle").foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let vpn = model.adapters.first(where: { !$0.isLocal && $0.network.contains(ip) }) {
                Label(L("The same addresses also exist behind Tailscale or a VPN (\(vpn.network.description), \(vpn.note)). Disconnect it first, otherwise you may reach the wrong device."), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }.padding(16).frame(width: 440)
    }

    private func step(_ title: String, _ command: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).bold()
            HStack {
                Text(command).font(.callout.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button(L("Copy")) { model.copy(command) }
            }.padding(8).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
        }
    }
}
