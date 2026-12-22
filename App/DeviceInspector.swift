import SwiftUI
import ScanKit

struct DeviceInspector: View {
    @Environment(AppModel.self) private var model
    let device: Device
    @State private var copied = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(spacing: 4) {
                    Image(systemName: device.categories.first?.symbol ?? "shippingbox").font(.system(size: 28)).foregroundStyle(.white)
                        .frame(width: 60, height: 60).background(.tint, in: .rect(cornerRadius: 14)).padding(.bottom, 6)
                    Text(model.name(device)).font(.title3.bold()).multilineTextAlignment(.center).textSelection(.enabled)
                    Text(device.kind).foregroundStyle(.secondary).multilineTextAlignment(.center)
                }.frame(maxWidth: .infinity)

                HStack {
                    Text(device.ip.description).font(.title2.weight(.semibold)).monospacedDigit().textSelection(.enabled)
                    Spacer()
                    Button(copied ? L("Copied") : L("Copy")) {
                        model.copy(device.ip.description); copied = true
                        Task { try? await Task.sleep(for: .seconds(1.5)); copied = false }
                    }
                }.padding(10).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 12))

                HStack {
                    if let port = device.primaryPort { Button { model.open(device, port) } label: { Text(port.openWith.isWeb ? L("Web Interface") : L("Open \(port.service)")).frame(maxWidth: .infinity) } }
                    Button { model.renaming = device } label: { Text(L("Rename")).frame(maxWidth: .infinity) }.disabled(model.isScanning)
                }.controlSize(.large)

                section(L("Identified By")) {
                    ForEach(device.evidence, id: \.self) { text in
                        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: "checkmark").foregroundStyle(.green).fontWeight(.semibold) }
                    }
                    if device.evidence.isEmpty { Text(L("Still being examined")).foregroundStyle(.secondary) }
                }
                section(L("Open Ports")) {
                        if device.ports.isEmpty { Text(device.fullPortScan == nil ? L("None of the checked ports is open") : L("No open ports")).foregroundStyle(.secondary) }
                        ForEach(device.ports, id: \.number) { port in
                            HStack(alignment: .firstTextBaseline) {
                                Text(String(port.number)).monospacedDigit().frame(width: 44, alignment: .leading)
                                VStack(alignment: .leading) {
                                    Text(port.service)
                                    if let detail = port.detail, !detail.isEmpty { Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(2) }
                                }
                                Spacer()
                                if port.openWith != .none { Button(L("Open"), systemImage: "arrow.up.forward.square") { model.open(device, port) }.labelStyle(.iconOnly).buttonStyle(.borderless).help(L("Open \(port.service)")) }
                            }
                        }
                        PortSweepControl(device: device)
                }
                if model.history.known(device) != nil { section(L("Note")) { NoteField(device: device).id(device.network + device.key) } }
                if device.model != nil || device.firmware != nil {
                    section(L("Product")) {
                        if let text = device.model { fact(L("Model"), text) }
                        if let text = device.firmware { fact("Firmware", text) }
                    }
                }
                section(L("Network")) {
                    fact("MAC", device.mac ?? L("Not visible"))
                    if device.mac == nil, device.network.hasPrefix("vpn "), !model.hasSite(for: device) {
                        SettingsLink { Text(L("Get from Subnet Router…")) }.simultaneousGesture(TapGesture().onEnded { model.settingsTab = .sites })
                    }
                    fact(L("Vendor"), device.vendor ?? (device.isRandomMAC ? L("Private address") : L("Unknown")))
                    fact("Adapter", device.adapter)
                    if let latency = device.latency { fact(L("Response Time"), "\((latency * 1000).formatted(.number.precision(.fractionLength(latency < 0.01 ? 1 : 0)))) ms") }
                    if let known = model.history.known(device) { fact(L("First Seen"), known.firstSeen.formatted(date: .abbreviated, time: .shortened)) }
                }
            }.padding(16)
        }
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 7) { Text(title).font(.headline); content() }.frame(maxWidth: .infinity, alignment: .leading)
    }
    private func fact(_ key: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(key).foregroundStyle(.secondary).fixedSize()
            Spacer(minLength: 12)
            Text(value).monospacedDigit().textSelection(.enabled).multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true).layoutPriority(1)
        }
    }
}

private struct PortSweepControl: View {
    @Environment(AppModel.self) private var model
    let device: Device
    var body: some View {
        if let progress = model.sweepProgress(device) {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    ProgressView(value: progress).accessibilityLabel(L("Port check"))
                    Button(L("Stop Check"), systemImage: "xmark.circle.fill") { model.cancelSweep(device) }.labelStyle(.iconOnly).buttonStyle(.borderless).help(L("Stop the port check"))
                }
                Text(L("Checking all ports, \(progress.formatted(.percent.precision(.fractionLength(0))))")).font(.callout).foregroundStyle(.secondary).monospacedDigit()
            }.padding(.top, 2)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Button(L("Check All Ports")) { model.sweep(device) }.disabled(model.isScanning).help(L("Checks all 65,535 TCP ports of this device"))
                if let date = device.fullPortScan { Text(L("All ports checked at \(date.formatted(date: .omitted, time: .shortened))")).font(.callout).foregroundStyle(.secondary) }
            }.padding(.top, 2)
        }
    }
}

private struct NoteField: View {
    @Environment(AppModel.self) private var model
    let device: Device
    @State private var text = ""
    var body: some View {
        TextField(L("Note"), text: $text, prompt: Text(L("e.g. location or purpose")), axis: .vertical).lineLimit(2...8).textFieldStyle(.roundedBorder)
            .onAppear { text = model.history.known(device)?.note ?? "" }
            .onChange(of: text) { if text != model.history.known(device)?.note ?? "" { model.setNote(device, to: text) } }
            .onDisappear { model.saveNotes() }
    }
}
