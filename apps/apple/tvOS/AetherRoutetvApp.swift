import SwiftUI

@main
struct AetherRoutetvApp: App {
    @StateObject private var model = DashboardModel()

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 24) {
                AetherMark()
                Text("AetherRoute")
                    .font(.largeTitle)
                Text(model.message)
                    .multilineTextAlignment(.center)
                Button("Start engine") { model.start() }
            }
            .padding(60)
        }
    }
}
