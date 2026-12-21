import Foundation

struct ListenerStatus: Decodable, Identifiable {
    var id: String { name }
    let name: String
    let protocolName: String
    let bound: String

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case bound
    }
}

struct TunStatus: Decodable {
    let requested: Bool
    let opened: Bool
    let interface: String?
    let detail: String
}

struct EngineStatus: Decodable {
    let profile: String
    let listeners: [ListenerStatus]
    let tun: TunStatus
}

enum EngineBridgeError: Error, LocalizedError {
    case libraryUnavailable
    case startFailed(String)

    var errorDescription: String? {
        switch self {
        case .libraryUnavailable:
            return "The AetherRoute engine library is not linked in this build."
        case .startFailed(let detail):
            return detail
        }
    }
}

/// Reads real engine status. A missing library is reported as unavailable, never as connected.
enum EngineBridge {
    static func start(profileYAML: String) -> Result<EngineStatus, EngineBridgeError> {
        #if AETHER_ENGINE_LINKED
        return profileYAML.withCString { pointer in
            let code = aether_start(pointer)
            guard let raw = aether_last_status() else {
                return .failure(.startFailed("Engine returned no status."))
            }
            defer { aether_string_free(raw) }
            let json = String(cString: raw)
            guard code == 0, let data = json.data(using: .utf8) else {
                return .failure(.startFailed(json))
            }
            do {
                return .success(try JSONDecoder().decode(EngineStatus.self, from: data))
            } catch {
                return .failure(.startFailed(json))
            }
        }
        #else
        return .failure(.libraryUnavailable)
        #endif
    }
}
