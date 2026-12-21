import SwiftUI

@main
struct AetherRouteiOSApp: App {
    @StateObject private var engine = EngineController()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(engine)
        }
    }
}
