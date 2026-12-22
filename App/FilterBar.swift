import SwiftUI
import ScanKit

struct FilterBar: View {
    @Environment(AppModel.self) private var model
    @State private var showsMenu = false

    var body: some View {
        @Bindable var model = model
        ScrollView(.horizontal) {
            HStack(spacing: 8) {
                Button { showsMenu.toggle() } label: { Label(L("Service or Port"), systemImage: "line.3.horizontal.decrease") }
                    .popover(isPresented: $showsMenu, arrowEdge: .bottom) { FilterMenu(isPresented: $showsMenu).environment(model) }
                ForEach(model.filters, id: \.self) { filter in
                    let title = UInt16(filter) == nil ? filter : "Port \(filter)"
                    Button { model.toggleFilter(filter) } label: {
                        HStack(spacing: 5) { Text(title); Image(systemName: "xmark").font(.caption2.bold()) }
                            .padding(.horizontal, 10).frame(height: 22).background(.tint, in: .capsule).foregroundStyle(.white)
                    }.buttonStyle(.plain).accessibilityLabel(L("Remove filter \(title)"))
                }
                if model.filters.count > 1 {
                    Picker(L("Combine filters"), selection: $model.matchAll) { Text(L("Match Any")).tag(false); Text(L("Match All")).tag(true) }.labelsHidden().fixedSize()
                }
                if model.filters.isEmpty { Text(L("Show only devices that use a certain protocol")).foregroundStyle(.secondary) }
                else {
                    Text(L("\(model.visible.count) of \(model.devices.count) devices")).foregroundStyle(.secondary)
                    Button(L("Reset")) { model.filters = [] }.buttonStyle(.link)
                }
            }.padding(.horizontal, 14).frame(height: 42)
        }.scrollIndicators(.never)
    }
}

private struct FilterMenu: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openSettings) private var openSettings
    @Binding var isPresented: Bool
    @State private var port = ""

    private var isValid: Bool { UInt16(port).map { $0 > 0 } ?? false }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack { Text(L("Found on the Network")); Spacer(); Text(L("Devices")) }.font(.caption.bold()).foregroundStyle(.secondary)
            if model.services.isEmpty { Text(L("No open ports found yet")).foregroundStyle(.secondary) }
            ScrollView {
                VStack(spacing: 7) {
                    ForEach(model.services) { s in
                        Toggle(isOn: Binding { model.filters.contains(s.name) } set: { _ in model.toggleFilter(s.name) }) {
                            HStack { Text(s.name); Text(s.ports).foregroundStyle(.secondary).font(.callout); Spacer(); Text("\(s.count)").foregroundStyle(.secondary).monospacedDigit() }
                        }
                    }
                }.padding(.trailing, 8)
            }.frame(maxHeight: 340).fixedSize(horizontal: false, vertical: true)
            Divider()
            HStack {
                Text(L("Other port")); Spacer()
                TextField("8006", text: $port).frame(width: 70).onSubmit(add).accessibilityLabel(L("Other port"))
                Button(L("Filter"), action: add).disabled(!isValid)
            }
            Divider()
            Button(L("Edit Port List…")) { isPresented = false; openSettings() }.buttonStyle(.link)
        }.padding(14).frame(width: 310)
    }

    private func add() {
        guard isValid, let number = UInt16(port) else { return }
        if !model.filters.contains(String(number)) { model.toggleFilter(String(number)) }
        port = ""; isPresented = false
    }
}
