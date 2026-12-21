import SwiftUI

struct ToolboxView: View {
    var body: some View {
        List {
            Section("现在可用") {
                Label("规则命中解释走本地控制接口 /v1/explain", systemImage: "text.magnifyingglass")
                Label("配置检查：aether check", systemImage: "checkmark.seal")
                Label("配置导入会给出兼容性报告", systemImage: "square.and.arrow.down")
            }
            Section("后续阶段") {
                Text("DNS 诊断、Ping、Traceroute、抓包和 MITM 会在对应引擎完成后接入。")
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("工具")
    }
}
