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
            Text(isPlugIn ? "Gerät anschließen und finden" : "Geräte mit fremder IP-Adresse finden").font(.title).bold()
            Text(isPlugIn ? "Starte zuerst den Einsteck-Modus und schließe danach das Gerät an. Hier erscheint nur, was neu dazukommt."
                          : "Findet Geräte am selben Kabel oder WLAN, deren feste IP-Adresse nicht zu deinem Netz passt, etwa eine Kamera mit 192.168.1.108.")
                .foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 420)
            VStack(alignment: .leading, spacing: 10) {
                if isPlugIn {
                    Toggle("Auch Geräte mit fremder IP-Adresse finden", isOn: $includeForeign)
                } else {
                    LabeledContent("Zusätzlich durchsuchen") { TextField("Zusätzlich durchsuchen", text: $extraRange, prompt: Text("z. B. 192.168.77.0/24")).labelsHidden().frame(width: 190) }
                    Text("Übliche Werksnetze wie 192.168.0.x, 192.168.1.x und 10.0.0.x sind immer dabei.").font(.callout).foregroundStyle(.secondary)
                }
                if !isPlugIn || includeForeign, model.packetAccess == nil {
                    Label("macOS fragt dafür nach deinem Passwort, einmal pro App-Start.", systemImage: "lock").font(.callout).foregroundStyle(.secondary)
                }
            }.padding(.top, 14)
            Button(isPlugIn ? "Einsteck-Modus starten" : "Suche starten") { start() }.buttonStyle(.borderedProminent).controlSize(.extraLarge).keyboardShortcut(.defaultAction)
                .padding(.top, 14).disabled(model.isScanning || watch.candidates.isEmpty)
            Text(watch.candidates.first.map { "Über \($0.name) (\($0.network.description))" } ?? "Wähle oben einen Netzwerkadapter dieses Macs aus.")
                .font(.callout).foregroundStyle(.secondary).padding(.top, 4)
        }.frame(maxWidth: .infinity, maxHeight: .infinity).padding()
    }

    private func start() { watch.start(packets: !isPlugIn || includeForeign, extra: isPlugIn ? "" : extraRange) }

    // MARK: Ergebnis

    private var results: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                status
                Spacer()
                if watch.isRunning { Button("Beenden") { watch.stop() }.keyboardShortcut(.cancelAction) }
                else { Button("Neu starten") { start() }.disabled(model.isScanning) }
            }.padding(.horizontal, 14).frame(height: 42)
            Divider()
            List(selection: $watch.selection) {
                let all = watch.sorted, second = all.filter { $0.localIP != nil }
                let first = all.filter { $0.localIP == nil }
                if !first.isEmpty { Section(isPlugIn ? "Gefunden: \(first.count)" : "Nur unter fremder IP-Adresse gefunden: \(first.count)") { rows(first) } }
                if !second.isEmpty { Section("Zweite Adresse bekannter Geräte: \(second.count)") { rows(second) } }
            }
            .listStyle(.inset).environment(\.defaultMinListRowHeight, 58)
            .overlay { if watch.items.isEmpty { waiting.frame(maxWidth: .infinity, maxHeight: .infinity).background(.background) } }
        }
    }

    private func rows(_ items: [WatchItem]) -> some View { ForEach(items) { WatchRow(watch: watch, item: $0).tag($0.mac) } }

    @ViewBuilder private var status: some View {
        switch watch.phase {
        case .idle: Text("Beendet").foregroundStyle(.secondary)
        case .authorizing: Text("Warte auf dein Passwort").foregroundStyle(.secondary)
        case .preparing: ProgressView().controlSize(.small); Text(isPlugIn ? "Merke mir die vorhandenen Geräte" : "Suche läuft")
        case .watching:
            if let value = watch.probing {
                ProgressView(value: value).frame(width: 140).controlSize(.small)
                Text("Durchsuche übliche Werksnetze").foregroundStyle(.secondary)
            } else {
                Image(systemName: "circle.fill").font(.system(size: 8)).foregroundStyle(.green)
                Text(isPlugIn ? "Bereit, jetzt anschließen. \(watch.knownCount) vorhandene Geräte sind ausgeblendet." : "Werksnetze durchsucht, höre weiter zu")
            }
        }
    }

    @ViewBuilder private var waiting: some View {
        switch watch.phase {
        case .authorizing: ContentUnavailableView("Passwort eingeben", systemImage: "lock", description: Text("macOS schützt den Zugriff auf Netzwerkpakete. Das Passwort geht nur an macOS."))
        case .preparing where !isPlugIn: ContentUnavailableView("Suche läuft", systemImage: "network", description: Text("Geräte erscheinen, sobald sie antworten."))
        case .preparing: ContentUnavailableView("Noch nicht anschließen", systemImage: "hourglass", description: Text("Die vorhandenen Geräte werden erfasst. Das dauert wenige Sekunden."))
        default:
            if isPlugIn { ContentUnavailableView("Schließe das Gerät jetzt an", systemImage: "cable.connector", description: Text("Es erscheint hier, sobald es sich im Netz meldet. Im WLAN kann das nach dem Einschalten eine halbe Minute dauern.")) }
            else if watch.probing != nil { ContentUnavailableView("Suche läuft", systemImage: "network", description: Text("Geräte erscheinen, sobald sie antworten.")) }
            else { ContentUnavailableView("Kein Gerät mit fremder IP-Adresse gefunden", systemImage: "checkmark.circle", description: Text("Starte das gesuchte Gerät neu, solange die Suche läuft. Beim Einschalten melden sich viele Geräte von selbst.")) }
        }
    }
}

private struct WatchRow: View {
    @Environment(AppModel.self) private var model
    let watch: WatchModel
    let item: WatchItem
    @State private var showsConnect = false

    private var tag: (String, Color) {
        if item.localIP != nil { return ("Zweitadresse", .secondary) }
        if item.isLinkLocal { return ("Ohne DHCP", .orange) }
        if item.isForeign { return ("Fremde IP", .orange) }
        switch item.reason {
        case .returned: return ("Wieder da", .secondary)
        case .moved: return ("Neue IP", .blue)
        case .new: return watch.known[item.mac] == nil ? ("Neu", .accentColor) : ("Bekannt", .secondary)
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
                Text([device.flatMap { $0.kind == "Unbekanntes Gerät" ? nil : $0.kind }, item.localIP.map { "auch \($0.description)" }, item.vendor ?? "Private Adresse", item.mac, watch.isUncertain(item) ? "vielleicht schon länger da" : nil, "seit \(item.firstSeen.formatted(date: .omitted, time: .standard))"].compactMap { $0 }.joined(separator: "  ·  "))
                    .font(.callout).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 12)
            if watch.identifying.contains(item.mac) { ProgressView().controlSize(.small).help("Gerät wird untersucht") }
            if let ip = item.ip {
                Text(ip.description).font(.title2.weight(.semibold)).monospacedDigit().textSelection(.enabled)
                Button("Kopieren") { model.copy(ip.description) }
                if item.isForeign {
                    Button("Verbinden …") { showsConnect = true }.popover(isPresented: $showsConnect, arrowEdge: .bottom) { ConnectHelp(watch: watch, ip: ip) }
                } else if let device, let port = device.primaryPort { Button("Öffnen") { model.open(device, port) }.help("\(port.service) öffnen") }
            } else { Text("Noch keine IP-Adresse").foregroundStyle(.secondary) }
        }.frame(height: 54) // Feste Höhe, sonst schneidet die Liste Zeilen ab, wenn ein Gerät den Abschnitt wechselt.
    }
}

/// Der Mac braucht vorübergehend eine zweite Adresse im Netz des Geräts. Die App ändert das nicht selbst.
private struct ConnectHelp: View {
    @Environment(AppModel.self) private var model
    let watch: WatchModel
    let ip: IPv4

    var body: some View {
        let t = TemporaryAddress(for: ip, interface: watch.adapter?.interface ?? "en0", taken: Set(watch.items.compactMap(\.ip)))
        VStack(alignment: .leading, spacing: 12) {
            Text("\(ip.description) erreichen").font(.headline)
            Text("Dein Mac liegt in einem anderen Netz. Mit einer zweiten, vorübergehenden Adresse erreichst du das Gerät. Gib die Befehle im Terminal ein.").fixedSize(horizontal: false, vertical: true)
            step("1. Adresse \(t.address.description) hinzufügen", t.add)
            VStack(alignment: .leading, spacing: 4) {
                Text("2. Gerät öffnen und umstellen").bold()
                Button("http://\(ip.description) öffnen") { NSWorkspace.shared.open(URL(string: "http://\(ip.description)")!) }
            }
            step("3. Adresse wieder entfernen", t.remove)
            Text("Nach einem Neustart des Macs ist die zweite Adresse ebenfalls weg.").font(.callout).foregroundStyle(.secondary)
            if watch.items.count(where: { $0.ip == ip }) > 1 {
                Label("Mehrere Geräte benutzen diese Adresse. Erreichbar ist dann nur eines davon, trenne die anderen vorher.", systemImage: "exclamationmark.triangle").foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let vpn = model.adapters.first(where: { !$0.isLocal && $0.network.contains(ip) }) {
                Label("Dieselben Adressen gibt es auch hinter Tailscale oder VPN (\(vpn.network.description), \(vpn.note)). Trenne die Verbindung vorher, sonst landest du womöglich beim falschen Gerät.", systemImage: "exclamationmark.triangle")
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
                Button("Kopieren") { model.copy(command) }
            }.padding(8).background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
        }
    }
}
