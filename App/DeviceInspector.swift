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
                    Button(copied ? "Kopiert" : "Kopieren") {
                        model.copy(device.ip.description); copied = true
                        Task { try? await Task.sleep(for: .seconds(1.5)); copied = false }
                    }
                }.padding(10).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 12))

                HStack {
                    if let port = device.primaryPort { Button { model.open(device, port) } label: { Text(port.openWith.isWeb ? "Weboberfläche" : "\(port.service) öffnen").frame(maxWidth: .infinity) } }
                    Button { model.renaming = device } label: { Text("Umbenennen").frame(maxWidth: .infinity) }.disabled(model.isScanning)
                }.controlSize(.large)

                section("Erkannt an") {
                    ForEach(device.evidence, id: \.self) { text in
                        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: { Image(systemName: "checkmark").foregroundStyle(.green).fontWeight(.semibold) }
                    }
                    if device.evidence.isEmpty { Text("Wird noch untersucht").foregroundStyle(.secondary) }
                }
                section("Offene Ports") {
                        if device.ports.isEmpty { Text(device.fullPortScan == nil ? "Keiner der geprüften Ports ist offen" : "Kein Port ist offen").foregroundStyle(.secondary) }
                        ForEach(device.ports, id: \.number) { port in
                            HStack(alignment: .firstTextBaseline) {
                                Text(String(port.number)).monospacedDigit().frame(width: 44, alignment: .leading)
                                VStack(alignment: .leading) {
                                    Text(port.service)
                                    if let detail = port.detail, !detail.isEmpty { Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(2) }
                                }
                                Spacer()
                                if port.openWith != .none { Button("Öffnen", systemImage: "arrow.up.forward.square") { model.open(device, port) }.labelStyle(.iconOnly).buttonStyle(.borderless).help("\(port.service) öffnen") }
                            }
                        }
                        PortSweepControl(device: device)
                }
                if model.history.known(device) != nil { section("Notiz") { NoteField(device: device).id(device.network + device.key) } }
                if device.model != nil || device.firmware != nil {
                    section("Produkt") {
                        if let text = device.model { fact("Modell", text) }
                        if let text = device.firmware { fact("Firmware", text) }
                    }
                }
                section("Netzwerk") {
                    fact("MAC", device.mac ?? "Nicht sichtbar")
                    if device.mac == nil, device.network.hasPrefix("vpn "), !model.hasSite(for: device) {
                        SettingsLink { Text("Über Subnet-Router ermitteln …") }.simultaneousGesture(TapGesture().onEnded { model.settingsTab = .sites })
                    }
                    fact("Hersteller", device.vendor ?? (device.isRandomMAC ? "Private Adresse" : "Unbekannt"))
                    fact("Adapter", device.adapter)
                    if let latency = device.latency { fact("Antwortzeit", "\((latency * 1000).formatted(.number.precision(.fractionLength(latency < 0.01 ? 1 : 0)))) ms") }
                    if let known = model.history.known(device) { fact("Zuerst gesehen", known.firstSeen.formatted(date: .abbreviated, time: .shortened)) }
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
                    ProgressView(value: progress).accessibilityLabel("Portprüfung")
                    Button("Stoppen", systemImage: "xmark.circle.fill") { model.cancelSweep(device) }.labelStyle(.iconOnly).buttonStyle(.borderless).help("Portprüfung stoppen")
                }
                Text("Prüfe alle Ports, \(progress.formatted(.percent.precision(.fractionLength(0))))").font(.callout).foregroundStyle(.secondary).monospacedDigit()
            }.padding(.top, 2)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Button("Alle Ports prüfen") { model.sweep(device) }.disabled(model.isScanning).help("Prüft alle 65.535 TCP-Ports dieses Geräts")
                if let date = device.fullPortScan { Text("Alle Ports geprüft um \(date.formatted(date: .omitted, time: .shortened))").font(.callout).foregroundStyle(.secondary) }
            }.padding(.top, 2)
        }
    }
}

private struct NoteField: View {
    @Environment(AppModel.self) private var model
    let device: Device
    @State private var text = ""
    var body: some View {
        TextField("Notiz", text: $text, prompt: Text("z. B. Standort oder Zweck"), axis: .vertical).lineLimit(2...8).textFieldStyle(.roundedBorder)
            .onAppear { text = model.history.known(device)?.note ?? "" }
            .onChange(of: text) { if text != model.history.known(device)?.note ?? "" { model.setNote(device, to: text) } }
            .onDisappear { model.saveNotes() }
    }
}
