import SwiftUI
import ScanKit

/// Gespeicherte Einstellung für ein Netz hinter einem Subnet-Router.
struct SiteEntry: Codable, Equatable { var target: String; var enabled: Bool }

struct SiteSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let nets = model.siteAdapters
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Subnet-Router per SSH fragen").font(.headline)
                Text("Durch Tailscale kommen weder MAC-Adressen noch Bonjour-Namen an, der Router vor Ort sieht sie aber. Bei eingeschalteten Standorten meldet sich jeder Scan dort per SSH an, pingt das Netz und liest die Nachbartabelle. Auf dem Router wird nichts installiert oder gespeichert.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if nets.isEmpty {
                ContentUnavailableView("Keine entfernten Netze", systemImage: "network.slash", description: Text("Verbinde Tailscale oder ein VPN, dann erscheinen die Netze hier.")).frame(maxHeight: .infinity)
            } else {
                Form { ForEach(nets) { SiteRow(adapter: $0) } }.formStyle(.grouped).padding(.horizontal, -20)
            }
            Text("Die App benutzt deine SSH-Schlüssel und deine SSH-Konfiguration. Passwörter kann sie nicht eingeben, unbekannte Router lehnt sie ab.").font(.callout).foregroundStyle(.secondary)
        }.padding(20).task { await model.refreshAdapters() }
    }
}

private struct SiteRow: View {
    @Environment(AppModel.self) private var model
    let adapter: NetworkAdapter
    @State private var isChecking = false
    @State private var result: (ok: Bool, text: String)?

    var body: some View {
        let entry = model.site(adapter), valid = RemoteSite.isValid(entry.target)
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Toggle(isOn: Binding { entry.enabled } set: { model.setSite(adapter, SiteEntry(target: entry.target, enabled: $0)) }) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(adapter.network.description).monospacedDigit()
                        Text(adapter.note).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    }
                }.toggleStyle(.switch).controlSize(.small).disabled(!valid).accessibilityLabel("\(adapter.network.description) per SSH fragen")
                Spacer()
                TextField("SSH-Ziel", text: Binding { entry.target } set: { model.setSite(adapter, SiteEntry(target: $0.trimmingCharacters(in: .whitespaces), enabled: entry.enabled && RemoteSite.isValid($0.trimmingCharacters(in: .whitespaces)))); result = nil }, prompt: Text("root@router"))
                    .labelsHidden().textFieldStyle(.roundedBorder).frame(width: 220).help("Benutzer und Router, z. B. root@router oder pi@router:2222")
                Button("Testen") { check(entry.target) }.disabled(!valid || isChecking).help("Meldet sich einmal am Router an, ohne das Netz abzufragen")
            }
            if isChecking { HStack { ProgressView().controlSize(.small); Text("Melde mich an").foregroundStyle(.secondary) } }
            else if !valid, !entry.target.isEmpty { Label("Kein gültiges SSH-Ziel. Beispiel: root@router", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout) }
            else if let result { Label(result.text, systemImage: result.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill").foregroundStyle(result.ok ? .green : .orange).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
        }.padding(.vertical, 2)
    }

    private func check(_ target: String) {
        isChecking = true; result = nil
        let site = RemoteSite(network: adapter.network, target: target)
        Thread {
            let answer: (Bool, String)
            do { answer = (true, try RemoteRouter.check(site)) } catch { answer = (false, error.localizedDescription) }
            Task { @MainActor in
                isChecking = false
                if model.site(adapter).target == target { result = answer }
            }
        }.start()
    }
}
