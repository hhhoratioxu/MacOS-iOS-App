import Foundation
import Combine

@MainActor
final class DashboardModel: ObservableObject {
    @Published var profileText: String = SampleProfile.text
    @Published var status: EngineStatus?
    @Published var message: String = "Engine has not been started."
    @Published var running = false

    func start() {
        switch EngineBridge.start(profileYAML: profileText) {
        case .success(let status):
            self.status = status
            self.running = !status.listeners.isEmpty
            self.message = running
                ? "Listeners bound: \(status.listeners.map(\.bound).joined(separator: ", "))"
                : "Engine started, but no listener is bound."
        case .failure(let error):
            self.status = nil
            self.running = false
            self.message = error.localizedDescription
        }
    }
}

enum SampleProfile {
    static let text = """
    format: aetherroute
    version: 1
    profile:
      name: default
      mode: simple
    listeners:
      - name: local-http
        protocol: http
        bind: 127.0.0.1
        port: 18080
      - name: local-socks
        protocol: socks5
        bind: 127.0.0.1
        port: 11080
    outbounds:
      - name: direct
        protocol: direct
      - name: reject
        protocol: reject
    routing:
      otherwise: direct
      rules: []
    """
}
