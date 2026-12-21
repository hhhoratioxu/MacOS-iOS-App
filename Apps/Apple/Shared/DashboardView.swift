import SwiftUI

struct DashboardView: View {
    @EnvironmentObject private var engine: EngineController

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("AetherRoute")
                    .font(.largeTitle.weight(.semibold))
                Text("本地代理已可真实转发。系统级 TUN 要等 Network Extension 权限和用户态协议栈完成后再启用。")
                    .foregroundStyle(.secondary)

                AetherCard {
                    HStack {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(engine.status?.running == true ? "引擎运行中" : "引擎未启动")
                                .font(.title2.weight(.medium))
                            Text("混合端口 \(engine.mixedEndpoint)")
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(engine.status?.running == true ? "停止" : "启动") {
                            Task {
                                if engine.status?.running == true {
                                    engine.stop()
                                } else {
                                    await engine.start()
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(AetherTheme.tide)
                        .disabled(engine.isBusy)
                    }
                }

                VStack(spacing: 10) {
                    metric("活动连接", value: "\(engine.status?.activeConnections ?? 0)")
                    metric("上行", value: byteText(engine.status?.uplinkBytes ?? 0))
                    metric("下行", value: byteText(engine.status?.downlinkBytes ?? 0))
                }

                if let error = engine.lastError {
                    AetherCard {
                        Text(error).foregroundStyle(AetherTheme.ember)
                    }
                }
            }
            .padding()
        }
        .navigationTitle("总览")
    }

    private func metric(_ title: String, value: String) -> some View {
        AetherCard {
            HStack {
                Text(title).foregroundStyle(.secondary)
                Spacer()
                Text(value).font(.title3.monospacedDigit())
            }
        }
    }

    private func byteText(_ value: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(value), countStyle: .binary)
    }
}
