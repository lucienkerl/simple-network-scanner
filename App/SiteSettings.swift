import SwiftUI
import ScanKit

/// Saved setting for a network behind a subnet router.
struct SiteEntry: Codable, Equatable { var target: String; var enabled: Bool }

struct SiteSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let nets = model.siteAdapters
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(L("Query subnet routers over SSH")).font(.headline)
                Text(L("MAC addresses and Bonjour names do not get through Tailscale, but the router on site can see them. For each enabled site, every scan signs in there over SSH, pings the network and reads the neighbor table. Nothing is installed or stored on the router."))
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if nets.isEmpty {
                ContentUnavailableView(L("No Remote Networks"), systemImage: "network.slash", description: Text(L("Connect Tailscale or a VPN and the networks will appear here."))).frame(maxHeight: .infinity)
            } else {
                Form { ForEach(nets) { SiteRow(adapter: $0) } }.formStyle(.grouped).padding(.horizontal, -20)
            }
            Text(L("The app uses your SSH keys and your SSH configuration. It cannot enter passwords, and it rejects unknown routers.")).font(.callout).foregroundStyle(.secondary)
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
                }.toggleStyle(.switch).controlSize(.small).disabled(!valid).accessibilityLabel(L("Query \(adapter.network.description) over SSH"))
                Spacer()
                TextField(L("SSH target"), text: Binding { entry.target } set: { model.setSite(adapter, SiteEntry(target: $0.trimmingCharacters(in: .whitespaces), enabled: entry.enabled && RemoteSite.isValid($0.trimmingCharacters(in: .whitespaces)))); result = nil }, prompt: Text("root@router"))
                    .labelsHidden().textFieldStyle(.roundedBorder).frame(width: 220).help(L("User and router, e.g. root@router or pi@router:2222"))
                Button(L("Test")) { check(entry.target) }.disabled(!valid || isChecking).help(L("Signs in to the router once without querying the network"))
            }
            if isChecking { HStack { ProgressView().controlSize(.small); Text(L("Signing in")).foregroundStyle(.secondary) } }
            else if !valid, !entry.target.isEmpty { Label(L("Not a valid SSH target. Example: root@router"), systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout) }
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
