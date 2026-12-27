import Core
import Foundation
import NetworkExtension

struct NodeItem: Identifiable, Codable, Equatable {
  var id: String { raw }
  let protocolName: String
  let name: String
  let server: String
  let port: Int
  let raw: String

  enum CodingKeys: String, CodingKey {
    case protocolName = "protocol"
    case name, server, port, raw
  }
}

@MainActor
final class TunnelModel: ObservableObject {
  @Published var nodes: [NodeItem] = []
  @Published var selected: NodeItem?
  @Published var connected = false
  @Published var error: String?

  private var manager: NETunnelProviderManager?
  private let storeKey = "nodes.v1"
  private let selectedKey = "selected.v1"

  func load() async {
    if let data = UserDefaults.standard.data(forKey: storeKey),
      let saved = try? JSONDecoder().decode([NodeItem].self, from: data)
    {
      nodes = saved
    }
    if let raw = UserDefaults.standard.string(forKey: selectedKey) {
      selected = nodes.first { $0.raw == raw }
    }
    let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
    manager = all.first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
        == Shared.tunnelBundleID
    }
    connected = manager?.connection.status == .connected
    NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: nil, queue: .main
    ) { [weak self] _ in
      Task { @MainActor in
        self?.connected = self?.manager?.connection.status == .connected
      }
    }
  }

  func addLinks(_ blob: String) {
    var parseError: NSError?
    let json = CoreParseLinks(blob, &parseError)
    if let parseError {
      error = parseError.localizedDescription
      return
    }
    guard let data = json.data(using: .utf8),
      let parsed = try? JSONDecoder().decode([NodeItem].self, from: data)
    else {
      error = "链接解析失败"
      return
    }
    for node in parsed where !nodes.contains(node) {
      nodes.append(node)
    }
    if selected == nil { selected = nodes.first }
    persist()
    error = nil
  }

  func delete(at offsets: IndexSet) {
    nodes.remove(atOffsets: offsets)
    if let selected, !nodes.contains(selected) { self.selected = nodes.first }
    persist()
  }

  private func persist() {
    if let data = try? JSONEncoder().encode(nodes) {
      UserDefaults.standard.set(data, forKey: storeKey)
    }
    UserDefaults.standard.set(selected?.raw, forKey: selectedKey)
  }

  func start() async {
    guard let selected else { return }
    error = nil
    // Link -> engine + native config, generated in the app process.
    var cfgError: NSError?
    let json = CoreConfigForLink(selected.raw, &cfgError)
    if let cfgError {
      error = cfgError.localizedDescription
      return
    }
    guard let data = json.data(using: .utf8),
      let made = try? JSONDecoder().decode([String: String].self, from: data),
      let engine = made["engine"], let config = made["config"]
    else {
      error = "配置生成失败"
      return
    }
    // tsubasa keys are derived here, never in the extension (64 MiB).
    var keys = ""
    if engine == "tsubasa" {
      var keyError: NSError?
      keys = CoreDeriveKeys(config, &keyError)
      if let keyError {
        error = keyError.localizedDescription
        return
      }
    }
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = Shared.tunnelBundleID
      proto.serverAddress = selected.server
      proto.providerConfiguration = [
        Shared.engineKey: engine,
        Shared.configKey: config,
        Shared.keysKey: keys,
      ]
      manager.protocolConfiguration = proto
      manager.localizedDescription = "mao"
      manager.isEnabled = true
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()
      self.manager = manager
      // Switching engine/protocol: always restart the tunnel so exactly
      // one engine runs in the extension process.
      if manager.connection.status != .disconnected {
        manager.connection.stopVPNTunnel()
        try await Task.sleep(nanoseconds: 500_000_000)
      }
      try manager.connection.startVPNTunnel()
      persist()
    } catch {
      self.error = error.localizedDescription
    }
  }

  func stop() {
    manager?.connection.stopVPNTunnel()
  }
}
