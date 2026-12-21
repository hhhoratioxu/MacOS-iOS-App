import Foundation

struct EngineStatus: Codable, Equatable {
    var running: Bool
    var mode: String
    var mixedAddr: String?
    var controlAddr: String?
    var ruleCount: Int
    var conflicts: [String]
    var activeConnections: UInt64
    var uplinkBytes: UInt64
    var downlinkBytes: UInt64
    var token: String?

    enum CodingKeys: String, CodingKey {
        case running, mode, token, conflicts
        case mixedAddr = "mixed_addr"
        case controlAddr = "control_addr"
        case ruleCount = "rule_count"
        case activeConnections = "active_connections"
        case uplinkBytes = "uplink_bytes"
        case downlinkBytes = "downlink_bytes"
    }
}

struct ConnectionRecord: Codable, Identifiable, Equatable {
    var id: UInt64
    var startedAtMs: UInt64
    var inbound: String
    var target: String
    var policy: String
    var rule: String
    var status: String
    var uplinkBytes: UInt64
    var downlinkBytes: UInt64
    var error: String?

    enum CodingKeys: String, CodingKey {
        case id, inbound, target, policy, rule, status, error
        case startedAtMs = "started_at_ms"
        case uplinkBytes = "uplink_bytes"
        case downlinkBytes = "downlink_bytes"
    }
}

struct ConnectionSnapshot: Codable {
    var active: UInt64
    var uplinkBytes: UInt64
    var downlinkBytes: UInt64
    var records: [ConnectionRecord]

    enum CodingKeys: String, CodingKey {
        case active, records
        case uplinkBytes = "uplink_bytes"
        case downlinkBytes = "downlink_bytes"
    }
}

enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case dashboard = "总览"
    case routing = "分流"
    case activity = "活动"
    case toolbox = "工具"
    case settings = "设置"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .dashboard: return "gauge.with.dots.needle.67percent"
        case .routing: return "arrow.triangle.branch"
        case .activity: return "waveform.path.ecg"
        case .toolbox: return "wrench.and.screwdriver"
        case .settings: return "slider.horizontal.3"
        }
    }
}
