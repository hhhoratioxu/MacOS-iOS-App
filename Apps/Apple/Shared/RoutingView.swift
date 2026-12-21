import SwiftUI

struct RoutingView: View {
    @EnvironmentObject private var engine: EngineController

    var body: some View {
        List {
            Section("当前模式") {
                LabeledContent("模式", value: engine.status?.mode ?? "未启动")
                LabeledContent("规则数量", value: "\(engine.status?.ruleCount ?? 0)")
            }
            Section("Phase 1 已支持的规则") {
                Text("DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX")
                Text("IP-CIDR、IP-CIDR6、DST-PORT、FINAL")
                Text("AND、OR、NOT")
            }
            Section("明确尚未支持") {
                Text("GEOIP、GEOSITE、ASN、进程、SSID、规则集")
                    .foregroundStyle(.secondary)
                Text("这些类型会被配置检查拒绝，不会假装已经生效。")
                    .foregroundStyle(.secondary)
            }
            if let conflicts = engine.status?.conflicts, !conflicts.isEmpty {
                Section("冲突") {
                    ForEach(conflicts, id: \.self) { Text($0) }
                }
            }
        }
        .navigationTitle("分流")
    }
}
