import NetworkExtension

/// Phase 1 只建立 Packet Tunnel 入口。用户态协议栈尚未接入，因此启动必须失败，
/// 避免系统显示已连接而实际没有转发流量。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let error = NSError(
            domain: "app.aetherroute.tunnel",
            code: 1,
            userInfo: [
                NSLocalizedDescriptionKey: "AetherRoute 的 TUN 数据面尚未启用。当前版本只提供可验证的本地代理，不会伪装成已接管系统流量。"
            ]
        )
        completionHandler(error)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}
