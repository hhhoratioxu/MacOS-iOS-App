import SwiftUI

@main
struct AetherRouteMacApp: App {
    @StateObject private var model = DashboardModel()

    var body: some Scene {
        WindowGroup {
            NavigationSplitView {
                List {
                    Label("Overview", systemImage: "circle.hexagongrid")
                    Label("Routes", systemImage: "arrow.triangle.branch")
                    Label("Profile", systemImage: "doc.text")
                }
                .navigationTitle("AetherRoute")
            } detail: {
                DashboardPane(model: model)
            }
            .frame(minWidth: 860, minHeight: 560)
        }
        MenuBarExtra("AetherRoute", systemImage: "circle.hexagongrid") {
            Text(model.running ? "Listeners bound" : "Not running")
            Button("Start engine") { model.start() }
        }
    }
}
