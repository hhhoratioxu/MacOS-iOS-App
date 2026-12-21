import SwiftUI

struct ActivityView: View {
    @EnvironmentObject private var engine: EngineController

    var body: some View {
        List(engine.connections) { item in
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(item.target).font(.headline)
                    Spacer()
                    Text(item.status).foregroundStyle(.secondary)
                }
                Text("\(item.inbound) → \(item.policy)")
                    .font(.subheadline)
                Text(item.rule)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let error = item.error {
                    Text(error).font(.caption).foregroundStyle(AetherTheme.ember)
                }
            }
            .padding(.vertical, 4)
        }
        .overlay {
            if engine.connections.isEmpty {
                ContentUnavailableView("还没有连接", systemImage: "point.3.connected.trianglepath.dotted", description: Text("启动引擎后，通过混合端口产生的真实连接会出现在这里。"))
            }
        }
        .navigationTitle("活动")
    }
}
