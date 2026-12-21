import NetworkExtension

/// Packet tunnel entry point.
///
/// Phase 1 opens a tunnel only when the engine can actually relay packets.
/// Until the Rust library is linked and a userspace TCP stack terminates flows,
/// start fails instead of reporting a connected tunnel that drops traffic.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let error = NSError(
            domain: "com.aetherroute.tunnel",
            code: 1,
            userInfo: [
                NSLocalizedDescriptionKey: "AetherRoute packet tunnel is not started: the engine library is not linked, and TCP termination over the Apple packet flow is not implemented in this Phase 1 build."
            ]
        )
        completionHandler(error)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }
}
