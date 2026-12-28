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
  @Published var uploadTotal: Int64 = 0
  @Published var downloadTotal: Int64 = 0
  @Published var uploadSpeed: Int64 = 0
  @Published var downloadSpeed: Int64 = 0
  @Published var connectionCount = 0
  @Published var subscriptionURL = ""
  private var lastStatsAt: Date?

  private var manager: NETunnelProviderManager?
  private let storeKey = "nodes.v1"
  private let selectedKey = "selected.v1"
  private let profileKey = "profile.v1"
  private let subscriptionKey = "subscription.v1"

  var profile: ProfileDoc? {
    guard let data = profileText.data(using: .utf8) else { return nil }
    return try? JSONDecoder().decode(ProfileDoc.self, from: data)
  }
  var mode: String { profile?.mode ?? "rule" }

  /// Starter document used before any sing-box node exists. The
  /// mode picker and DNS toggles edit the profile, so it must never
  /// be empty: with only tsubasa nodes the old code left profileText
  /// blank, every mutation silently no-opped, and the controls
  /// snapped back (真机反馈 2026-12-28). BuildProfile still rejects
  /// it at start time ("profile has no nodes"), which is correct.
  private static let starterProfile = """
    {
      "dns" : {
        "cn_direct" : true,
        "fake_ip" : true,
        "local" : "223.5.5.5",
        "remote" : "1.1.1.1"
      },
      "final" : "direct",
      "groups" : [
        {
          "default" : "direct",
          "outbounds" : ["direct"],
          "tag" : "Proxy",
          "type" : "selector"
        }
      ],
      "mode" : "rule",
      "name" : "mao",
      "nodes" : [],
      "rules" : []
    }
    """

  /// Guarantee profileText holds a parseable document, preserving
  /// the user's mode/DNS choices when falling back to the starter.
  private func ensureProfile() {
    if profile != nil { return }
    profileText = Self.starterProfile
    UserDefaults.standard.set(profileText, forKey: profileKey)
  }

  func load() async {
    if let data = UserDefaults.standard.data(forKey: storeKey),
      let saved = try? JSONDecoder().decode([NodeItem].self, from: data)
    { nodes = saved }
    if let raw = UserDefaults.standard.string(forKey: selectedKey) {
      selected = nodes.first { $0.raw == raw }
    }
    profileText = UserDefaults.standard.string(forKey: profileKey) ?? ""
    subscriptionURL = UserDefaults.standard.string(forKey: subscriptionKey) ?? ""
    ensureProfile()
    // Upgrade path: sing-box nodes saved but profile never built.
    if (profile?.nodes ?? []).isEmpty, nodes.contains(where: \.isSingBox) {
      regenerateProfile()
    }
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
    var singBoxChanged = false
    for node in parsed where !nodes.contains(node) {
      nodes.append(node)
      if node.isSingBox { singBoxChanged = true }
    }
    if selected == nil { selected = nodes.first }
    persist()
    // Only rebuild for sing-box changes, so adding a tsubasa node
    // does not clobber an imported/hand-edited profile.
    if singBoxChanged { regenerateProfile() }
    error = nil
  }

  func delete(at offsets: IndexSet) {
    let singBoxChanged = offsets.contains { nodes[$0].isSingBox }
    nodes.remove(atOffsets: offsets)
    if let selected, !nodes.contains(selected) { self.selected = nodes.first }
    persist()
    if singBoxChanged { regenerateProfile() }
  }

  func select(_ node: NodeItem) {
    selected = node
    persist()
  }

  /// Rebuild the default profile from current sing-box nodes. Only
  /// called when nodes change or the user taps reset, so hand edits
  /// survive until then.
  func regenerateProfile() {
    let old = profile
    let links = nodes.filter(\.isSingBox).map(\.raw).joined(separator: "\n")
    var text = Self.starterProfile
    if !links.isEmpty {
      var err: NSError?
      let made = CoreDefaultProfile(links, &err)
      if err == nil, !made.isEmpty { text = made }
    }
    // Keep the user's mode/DNS choices across rebuilds; resetting
    // them on every node change looks like the controls don't stick.
    if let old,
      let data = text.data(using: .utf8),
      var doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    {
      if let mode = old.mode { doc["mode"] = mode }
      if let dns = old.dns {
        var dnsDoc = doc["dns"] as? [String: Any] ?? [:]
        if let v = dns.fake_ip { dnsDoc["fake_ip"] = v }
        if let v = dns.cn_direct { dnsDoc["cn_direct"] = v }
        if let v = dns.remote { dnsDoc["remote"] = v }
        if let v = dns.local { dnsDoc["local"] = v }
        doc["dns"] = dnsDoc
      }
      if let out = try? JSONSerialization.data(
        withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
        let merged = String(data: out, encoding: .utf8)
      { text = merged }
    }
    profileText = text
    UserDefaults.standard.set(text, forKey: profileKey)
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
    ensureProfile()
    guard let data = profileText.data(using: .utf8),
      var doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else { return }
    change(&doc)
    guard let out = try? JSONSerialization.data(
        withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
      let text = String(data: out, encoding: .utf8)
    else { return }
    // Persist directly, without the BuildProfile gate saveProfile
    // uses: mode/DNS choices must stick even before any sing-box
    // node exists (the starter profile does not compile yet).
    // Compile validation still runs on config save and on start.
    profileText = text
    UserDefaults.standard.set(text, forKey: profileKey)
    error = nil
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

  /// Dashboard numbers from the local clash API the generated config
  /// exposes on 127.0.0.1:9090 (sing-box engine only).
  func fetchStats() async {
    guard connected,
      let url = URL(string: "http://127.0.0.1:9090/connections"),
      let (data, _) = try? await URLSession.shared.data(from: url),
      let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else { return }
    let up = (doc["uploadTotal"] as? NSNumber)?.int64Value ?? 0
    let down = (doc["downloadTotal"] as? NSNumber)?.int64Value ?? 0
    let now = Date()
    if let last = lastStatsAt {
      let dt = max(now.timeIntervalSince(last), 0.1)
      uploadSpeed = Int64(Double(max(up - uploadTotal, 0)) / dt)
      downloadSpeed = Int64(Double(max(down - downloadTotal, 0)) / dt)
    }
    lastStatsAt = now
    uploadTotal = up
    downloadTotal = down
    connectionCount = (doc["connections"] as? [Any])?.count ?? 0
  }

  /// Remote subscription: fetch, base64-decode if needed, merge nodes.
  func updateSubscription() async {
    let text = subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let url = URL(string: text), url.scheme?.hasPrefix("http") == true else {
      error = "订阅链接无效"
      return
    }
    UserDefaults.standard.set(text, forKey: subscriptionKey)
    do {
      let (data, _) = try await URLSession.shared.data(from: url)
      var body = String(data: data, encoding: .utf8) ?? ""
      if !body.contains("://"),
        let decoded = Data(base64Encoded: body.trimmingCharacters(in: .whitespacesAndNewlines)),
        let plain = String(data: decoded, encoding: .utf8)
      { body = plain }
      addLinks(body)
    } catch {
      self.error = "订阅更新失败: \(error.localizedDescription)"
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
      ensureProfile()
      if (profile?.nodes ?? []).isEmpty { regenerateProfile() }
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
