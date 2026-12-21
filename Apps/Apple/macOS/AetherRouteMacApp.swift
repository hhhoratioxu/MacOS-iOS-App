import SwiftUI

@main
struct AetherRouteMacApp: App {
    @StateObject private var engine = EngineController()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(engine)
                .frame(minWidth: 880, minHeight: 560)
        }
        .defaultSize(width: 1080, height: 720)
    }
}
