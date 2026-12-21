import SwiftUI

struct PhoneRootView: View {
    @StateObject private var model = DashboardModel()

    var body: some View {
        TabView {
            DashboardPane(model: model)
                .tabItem { Label("Dashboard", systemImage: "circle.hexagongrid") }
            RoutingPane()
                .tabItem { Label("Routing", systemImage: "arrow.triangle.branch") }
            ActivityPane()
                .tabItem { Label("Activity", systemImage: "waveform.path") }
            ToolboxPane()
                .tabItem { Label("Toolbox", systemImage: "wrench.and.screwdriver") }
            SettingsPane(model: model)
                .tabItem { Label("Settings", systemImage: "slider.horizontal.3") }
        }
        .tint(AetherTheme.copper)
    }
}

struct DashboardPane: View {
    @ObservedObject var model: DashboardModel

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    AetherMark()
                    VStack(alignment: .leading) {
                        Text("AetherRoute")
                            .font(.title2.weight(.semibold))
                        Text(model.running ? "Listeners are bound" : "Not running")
                            .foregroundStyle(.secondary)
                    }
                }
                Text(model.message)
                    .font(.body)
                if let status = model.status {
                    ForEach(status.listeners) { listener in
                        LabeledContent(listener.name, value: "\(listener.protocolName) \(listener.bound)")
                    }
                    LabeledContent("TUN", value: status.tun.opened ? "opened" : status.tun.detail)
                }
                Button("Start engine") { model.start() }
                    .buttonStyle(.borderedProminent)
                Spacer()
            }
            .padding()
            .navigationTitle("Dashboard")
        }
    }
}

struct RoutingPane: View {
    var body: some View {
        NavigationStack {
            List {
                Text("Phase 1 routes with the native matcher list: domain, suffix, keyword, regex, CIDR, port, protocol, and logical and/or/not.")
                Text("SSID, process, GeoIP, GeoSite, and ASN rules stay marked platform-limited or dataset-limited. They do not match unless the required context is present.")
            }
            .navigationTitle("Routing")
        }
    }
}

struct ActivityPane: View {
    var body: some View {
        NavigationStack {
            ContentUnavailableView(
                "No live sessions",
                systemImage: "waveform.path",
                description: Text("Connection logging is a Phase 2 feature. This screen stays empty until real sessions are recorded.")
            )
            .navigationTitle("Activity")
        }
    }
}

struct ToolboxPane: View {
    var body: some View {
        NavigationStack {
            List {
                Text("Diagnostics that report measured results belong to Phase 2. No placeholder latency numbers are shown.")
            }
            .navigationTitle("Toolbox")
        }
    }
}

struct SettingsPane: View {
    @ObservedObject var model: DashboardModel

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile") {
                    TextEditor(text: $model.profileText)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 220)
                }
                Section("Tunnel") {
                    Text("Packet capture uses Network Extension. This build cannot open a tunnel without the packet-tunnel entitlement, a signing identity, and a linked engine library.")
                }
            }
            .navigationTitle("Settings")
        }
    }
}
