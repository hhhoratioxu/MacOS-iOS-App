import SwiftUI

struct RootView: View {
    @EnvironmentObject private var engine: EngineController
    @State private var section: AppSection = .dashboard

    var body: some View {
#if os(macOS)
        NavigationSplitView {
            List(AppSection.allCases, selection: $section) { item in
                Label(item.rawValue, systemImage: item.symbol)
                    .tag(item)
            }
            .navigationTitle("AetherRoute")
        } detail: {
            sectionView
                .padding(20)
        }
#else
        TabView(selection: $section) {
            ForEach(AppSection.allCases) { item in
                NavigationStack {
                    sectionView(for: item)
                }
                .tabItem { Label(item.rawValue, systemImage: item.symbol) }
                .tag(item)
            }
        }
#endif
    }

    @ViewBuilder
    private var sectionView: some View {
        sectionView(for: section)
    }

    @ViewBuilder
    private func sectionView(for item: AppSection) -> some View {
        switch item {
        case .dashboard: DashboardView()
        case .routing: RoutingView()
        case .activity: ActivityView()
        case .toolbox: ToolboxView()
        case .settings: SettingsView()
        }
    }
}
