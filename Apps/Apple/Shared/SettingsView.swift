import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var engine: EngineController

    var body: some View {
        Form {
            Section("界面") {
                Toggle("专业模式", isOn: $engine.professionalMode)
            }
            Section("隐私") {
                Text("默认不收集流量，不上传订阅，控制接口只监听本机。")
                Text("HTTPS MITM 默认关闭，且不属于当前阶段。")
            }
            Section("能力边界") {
                LabeledContent("本地 HTTP / SOCKS5", value: "可用")
                LabeledContent("Packet Tunnel", value: "未启用")
                LabeledContent("系统代理接管", value: "未启用")
            }
            if engine.professionalMode, let token = engine.status?.token {
                Section("控制令牌") {
                    Text(token).font(.footnote.monospaced())
                }
            }
        }
        .navigationTitle("设置")
    }
}
