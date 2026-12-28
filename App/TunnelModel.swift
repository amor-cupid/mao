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
  var isSingBox: Bool { protocolName != "tsubasa" }
}

/// Mirror of core.Profile for display/editing; the Go core remains the
/// authority that validates and compiles it.
struct ProfileDoc: Codable {
  var name: String?
  var mode: String?
  var nodes: [String]?
  var groups: [Group]?
  var dns: DNS?
  var rules: [Rule]?
  var final: String?
  struct Group: Codable, Identifiable {
    var id: String { tag }
    var tag: String
    var type: String
    var outbounds: [String]
    var `default`: String?
  }
  struct DNS: Codable {
    var fake_ip: Bool?
    var remote: String?
    var local: String?
    var cn_direct: Bool?
  }
  struct Rule: Codable, Identifiable {
    var id: String { (domain_suffix ?? domain ?? ip_cidr ?? [outbound]).joined() + outbound }
    var domain: [String]?
    var domain_suffix: [String]?
    var domain_keyword: [String]?
    var ip_cidr: [String]?
    var geoip: String?
    var geosite: String?
    var outbound: String
    var summary: String {
      if let v = domain_suffix { return "DOMAIN-SUFFIX " + v.joined(separator: ",") }
      if let v = domain { return "DOMAIN " + v.joined(separator: ",") }
      if let v = domain_keyword { return "DOMAIN-KEYWORD " + v.joined(separator: ",") }
      if let v = ip_cidr { return "IP-CIDR " + v.joined(separator: ",") }
      if let v = geoip { return "GEOIP " + v.uppercased() }
      if let v = geosite { return "GEOSITE " + v }
      return "RULE"
    }
  }
}

@MainActor
final class TunnelModel: ObservableObject {
  @Published var nodes: [NodeItem] = []
  @Published var selected: NodeItem?
  @Published var connected = false
  @Published var connecting = false
  @Published var error: String?
  @Published var profileText = ""
  @Published var logs = ""
  @Published var statusText = "未连接"

  private var manager: NETunnelProviderManager?
  private let storeKey = "nodes.v1"
  private let selectedKey = "selected.v1"
  private let profileKey = "profile.v1"

  var profile: ProfileDoc? {
    guard let data = profileText.data(using: .utf8) else { return nil }
    return try? JSONDecoder().decode(ProfileDoc.self, from: data)
  }
  var mode: String { profile?.mode ?? "rule" }

  func load() async {
    if let data = UserDefaults.standard.data(forKey: storeKey),
      let saved = try? JSONDecoder().decode([NodeItem].self, from: data)
    { nodes = saved }
    if let raw = UserDefaults.standard.string(forKey: selectedKey) {
      selected = nodes.first { $0.raw == raw }
    }
    profileText = UserDefaults.standard.string(forKey: profileKey) ?? ""
    if profileText.isEmpty { regenerateProfile() }
    let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
    manager = all.first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
        == Shared.tunnelBundleID
    }
    refreshStatus()
    NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: nil, queue: .main
    ) { [weak self] _ in Task { @MainActor in self?.refreshStatus() } }
  }

  private func refreshStatus() {
    let status = manager?.connection.status ?? .disconnected
    connected = status == .connected
    connecting = status == .connecting || status == .reasserting
    statusText = connected ? "已连接" : (connecting ? "连接中…" : "未连接")
  }

  func addLinks(_ blob: String) {
    var parseError: NSError?
    let json = CoreParseLinks(blob, &parseError)
    if let parseError { error = parseError.localizedDescription; return }
    guard let data = json.data(using: .utf8),
      let parsed = try? JSONDecoder().decode([NodeItem].self, from: data)
    else { error = "链接解析失败"; return }
    for node in parsed where !nodes.contains(node) { nodes.append(node) }
    if selected == nil { selected = nodes.first }
    persist()
    regenerateProfile()
    error = nil
  }

  func delete(at offsets: IndexSet) {
    nodes.remove(atOffsets: offsets)
    if let selected, !nodes.contains(selected) { self.selected = nodes.first }
    persist()
    regenerateProfile()
  }

  func select(_ node: NodeItem) {
    selected = node
    persist()
  }

  /// Rebuild the default profile from current sing-box nodes. Only
  /// called when nodes change or the user taps reset, so hand edits
  /// survive until then.
  func regenerateProfile() {
    let links = nodes.filter(\.isSingBox).map(\.raw).joined(separator: "\n")
    guard !links.isEmpty else { return }
    var err: NSError?
    let text = CoreDefaultProfile(links, &err)
    if err == nil, !text.isEmpty {
      profileText = text
      UserDefaults.standard.set(text, forKey: profileKey)
    }
  }

  func saveProfile(_ text: String) -> Bool {
    var err: NSError?
    _ = CoreBuildProfile(text, &err)
    if let err { error = err.localizedDescription; return false }
    profileText = text
    UserDefaults.standard.set(text, forKey: profileKey)
    error = nil
    return true
  }

  func setMode(_ mode: String) { mutateProfile { $0["mode"] = mode } }
  func setFakeIP(_ on: Bool) {
    mutateProfile { doc in
      var dns = doc["dns"] as? [String: Any] ?? [:]
      dns["fake_ip"] = on
      doc["dns"] = dns
    }
  }
  func setCNDirect(_ on: Bool) {
    mutateProfile { doc in
      var dns = doc["dns"] as? [String: Any] ?? [:]
      dns["cn_direct"] = on
      doc["dns"] = dns
    }
  }

  private func mutateProfile(_ change: (inout [String: Any]) -> Void) {
    guard let data = profileText.data(using: .utf8),
      var doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else { return }
    change(&doc)
    if let out = try? JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
      let text = String(data: out, encoding: .utf8)
    { _ = saveProfile(text) }
  }

  func fetchLogs() {
    guard let session = manager?.connection as? NETunnelProviderSession else {
      logs = "隧道未运行，无日志"
      return
    }
    let request = TunnelRequest(op: "logs")
    guard let data = try? JSONEncoder().encode(request) else { return }
    try? session.sendProviderMessage(data) { [weak self] reply in
      Task { @MainActor in
        if let reply, let text = String(data: reply, encoding: .utf8), !text.isEmpty {
          self?.logs = text
        } else {
          self?.logs = "暂无日志（先连接一次）"
        }
      }
    }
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
    var engine = ""
    var config = ""
    var keys = ""
    if selected.isSingBox {
      // Clash-style profile path: groups + rules + DNS.
      if profileText.isEmpty { regenerateProfile() }
      var err: NSError?
      let json = CoreBuildProfile(profileText, &err)
      if let err { error = err.localizedDescription; return }
      guard let data = json.data(using: .utf8),
        let made = try? JSONDecoder().decode([String: String].self, from: data),
        let e = made["engine"], let c = made["config"]
      else { error = "配置生成失败"; return }
      engine = e; config = c
    } else {
      var cfgError: NSError?
      let json = CoreConfigForLink(selected.raw, &cfgError)
      if let cfgError { error = cfgError.localizedDescription; return }
      guard let data = json.data(using: .utf8),
        let made = try? JSONDecoder().decode([String: String].self, from: data),
        let e = made["engine"], let c = made["config"]
      else { error = "配置生成失败"; return }
      engine = e; config = c
      var keyError: NSError?
      keys = CoreDeriveKeys(config, &keyError)
      if let keyError { error = keyError.localizedDescription; return }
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
      if manager.connection.status != .disconnected {
        manager.connection.stopVPNTunnel()
        try await Task.sleep(nanoseconds: 500_000_000)
      }
      try manager.connection.startVPNTunnel()
      persist()
      refreshStatus()
    } catch {
      self.error = error.localizedDescription
    }
  }

  func stop() {
    manager?.connection.stopVPNTunnel()
    refreshStatus()
  }
}
