import Foundation

@MainActor
final class EngineController: ObservableObject {
    @Published var status: EngineStatus?
    @Published var connections: [ConnectionRecord] = []
    @Published var lastError: String?
    @Published var isBusy = false
    @Published var professionalMode = false

    private var token: String = ""
    private var pollTask: Task<Void, Never>?

#if os(macOS)
    private var process: Process?
#endif

    var mixedEndpoint: String {
        status?.mixedAddr ?? "127.0.0.1:17890"
    }

    func start() async {
        isBusy = true
        lastError = nil
        defer { isBusy = false }
        do {
            try prepareConfig()
#if os(macOS)
            try launchMacEngine()
#else
            try startEmbeddedEngine()
#endif
            try await refresh()
            startPolling()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func stop() {
        pollTask?.cancel()
        pollTask = nil
#if os(macOS)
        process?.terminate()
        process = nil
#else
        aether_stop()
#endif
        status = nil
        connections = []
    }

    func refresh() async throws {
        guard let control = status?.controlAddr ?? pendingControlAddr else {
            throw ControllerError.message("控制端口尚未就绪")
        }
        let statusData = try await get(path: "/v1/status", control: control)
        var decoded = try JSONDecoder().decode(EngineStatus.self, from: statusData)
        if decoded.token == nil {
            decoded.token = token
        }
        status = decoded
        let connectionData = try await get(path: "/v1/connections", control: control)
        let snapshot = try JSONDecoder().decode(ConnectionSnapshot.self, from: connectionData)
        connections = snapshot.records
    }

    private var pendingControlAddr: String? {
        "127.0.0.1:17891"
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                try? await self?.refresh()
            }
        }
    }

    private func configURL() throws -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = base.appendingPathComponent("AetherRoute", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("default.aether.toml")
    }

    private func prepareConfig() throws {
        let url = try configURL()
        if !FileManager.default.fileExists(atPath: url.path) {
            try Self.defaultConfig.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    private func get(path: String, control: String) async throws -> Data {
        guard let url = URL(string: "http://\(control)\(path)") else {
            throw ControllerError.message("控制地址无效")
        }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw ControllerError.message("控制接口返回失败")
        }
        return data
    }

#if os(macOS)
    private func launchMacEngine() throws {
        if process?.isRunning == true { return }
        let binary = try locateEngineBinary()
        let config = try configURL()
        token = UUID().uuidString
        let task = Process()
        task.executableURL = binary
        task.arguments = ["run", "-c", config.path, "--token", token]
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        try task.run()
        process = task
        // Give the listener a moment before the first status poll.
        Thread.sleep(forTimeInterval: 0.25)
        if !task.isRunning {
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let text = String(data: data, encoding: .utf8) ?? "引擎启动失败"
            throw ControllerError.message(text)
        }
    }

    private func locateEngineBinary() throws -> URL {
        let candidates = [
            Bundle.main.url(forResource: "aether", withExtension: nil),
            URL(fileURLWithPath: "/Users/lume/agent/repos/MacOS-iOS-App/dist/aether"),
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("dist/aether"),
        ]
        for url in candidates.compactMap({ $0 }) where FileManager.default.isExecutableFile(atPath: url.path) {
            return url
        }
        throw ControllerError.message("找不到 aether 引擎。请先运行 scripts/build-engine.sh")
    }
#else
    private func startEmbeddedEngine() throws {
        let config = try configURL()
        var err = [CChar](repeating: 0, count: 512)
        let code = config.path.withCString { path in
            aether_start(path, &err, err.count)
        }
        if code != 0 {
            throw ControllerError.message(String(cString: err))
        }
        guard let raw = aether_status_json() else {
            throw ControllerError.message("引擎已启动，但状态不可读")
        }
        defer { aether_string_free(raw) }
        let data = Data(String(cString: raw).utf8)
        let decoded = try JSONDecoder().decode(EngineStatus.self, from: data)
        token = decoded.token ?? ""
        status = decoded
    }
#endif

    static let defaultConfig = """
    [general]
    mode = "rule"
    mixed_port = 17890
    control_port = 17891
    log_level = "info"

    [proxy.direct]
    type = "direct"

    [rule]
    items = [
      "DOMAIN-SUFFIX,local,DIRECT",
      "FINAL,DIRECT",
    ]
    """
}

enum ControllerError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        }
    }
}
