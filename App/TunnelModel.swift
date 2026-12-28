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
  var subscriptions: [String]?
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

struct ProfileEntry: Identifiable, Codable {
  var id = UUID().uuidString
  var name: String
  var text: String
  var updatedAt: String = ""
}

@MainActor
final class TunnelModel: ObservableObject {
  @Published var profiles: [ProfileEntry] = []
  @Published var currentProfileID = ""
  @Published var onDemandEnabled = false
  @Published var onDemandSSIDs = ""
  @Published var externalAccess = false
  @Published var nodes: [NodeItem] = []
  @Published var selected: NodeItem?
  @Published var connected = false
  @Published var connecting = false
  @Published var error: String?
  /// Internal profile JSON (conversion target only). The user-facing
  /// configuration format is Clash YAML: yamlText is what the
  /// editor, config list and import/export speak.
  @Published var profileText = "" {
    didSet { if !suppressYAMLRegen { refreshYAMLFromProfile() } }
  }
  @Published var yamlText = ""
  private var suppressYAMLRegen = false
  @Published var logs = ""
  @Published var statusText = "未连接"
  @Published var uploadTotal: Int64 = 0
  @Published var downloadTotal: Int64 = 0
  @Published var uploadSpeed: Int64 = 0
  @Published var downloadSpeed: Int64 = 0
  @Published var connectionCount = 0
  @Published var subscriptionURL = ""
  /// Latency from the clash API delay test, keyed by outbound tag.
  @Published var delays: [String: Int] = [:]
  @Published var testingTags: Set<String> = []
  private var lastStatsAt: Date?

  private var manager: NETunnelProviderManager?
  private let storeKey = "nodes.v1"
  private let selectedKey = "selected.v1"
  private let profileKey = "profile.v1"
  private let yamlKey = "profile.yaml.v1"

  func refreshYAMLFromProfile() {
    var err: NSError?
    let yaml = CoreProfileToClashYAML(profileText, &err)
    if err == nil, !yaml.isEmpty {
      yamlText = yaml
      UserDefaults.standard.set(yaml, forKey: yamlKey)
    }
  }
  /// Set internal JSON while keeping the user's original YAML text
  /// (comments and field order survive an import untouched).
  private func setProfilePreservingYAML(_ json: String, yaml: String) {
    suppressYAMLRegen = true
    profileText = json
    suppressYAMLRegen = false
    yamlText = yaml
    UserDefaults.standard.set(json, forKey: profileKey)
    UserDefaults.standard.set(yaml, forKey: yamlKey)
  }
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
    suppressYAMLRegen = true
    profileText = UserDefaults.standard.string(forKey: profileKey) ?? ""
    suppressYAMLRegen = false
    yamlText = UserDefaults.standard.string(forKey: yamlKey) ?? ""
    if let data = UserDefaults.standard.data(forKey: "profiles.v1"),
      let saved = try? JSONDecoder().decode([ProfileEntry].self, from: data)
    { profiles = saved }
    currentProfileID = UserDefaults.standard.string(forKey: "profiles.current") ?? ""
    onDemandEnabled = UserDefaults.standard.bool(forKey: "ondemand.enabled")
    onDemandSSIDs = UserDefaults.standard.string(forKey: "ondemand.ssids") ?? ""
    externalAccess = UserDefaults.standard.bool(forKey: "external.access")
    subscriptionURL = UserDefaults.standard.string(forKey: subscriptionKey) ?? ""
    ensureProfile()
    if yamlText.isEmpty { refreshYAMLFromProfile() }
    // Selected may be a profile node (imported config), which is not
    // in the manually-added nodes list.
    if selected == nil, let raw = UserDefaults.standard.string(forKey: selectedKey) {
      selected = profileNodes.first { $0.raw == raw }
    }
    // Upgrade path: sing-box nodes saved but profile never built.
    if (profile?.nodes ?? []).isEmpty, nodes.contains(where: \.isSingBox) {
      regenerateProfile()
    }
    Task { await fetchProviders() }
    startProviderSchedule()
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

  /// Nodes that live in the imported profile (config file), parsed
  /// for display. Their outbound tags follow the Go core's rule
  /// (link name, deduplicated with -2/-3 suffixes, direct/block
  /// pre-seeded), so group membership matches what BuildProfile
  /// compiles. Without this the imported nodes were invisible and
  /// only the tsubasa node showed in the list (真机反馈 2026-12-28).
  var profileNodes: [NodeItem] {
    let links = (profile?.nodes ?? []).joined(separator: "\n")
    guard !links.isEmpty else { return [] }
    var parseError: NSError?
    let json = CoreParseLinks(links, &parseError)
    guard parseError == nil, let data = json.data(using: .utf8),
      let parsed = try? JSONDecoder().decode([NodeItem].self, from: data)
    else { return [] }
    return parsed
  }

  /// Outbound tag per profile node, same order as profileNodes.
  var profileNodeTags: [String] {
    var seen: Set<String> = ["direct", "block"]
    return profileNodes.map { node in
      var tag = node.name.trimmingCharacters(in: .whitespaces)
      if tag.isEmpty { tag = "node" }
      let base = tag
      var i = 2
      while seen.contains(tag) { tag = "\(base)-\(i)"; i += 1 }
      seen.insert(tag)
      return tag
    }
  }

  func tag(forProfileNode node: NodeItem) -> String? {
    let nodes = profileNodes
    guard let idx = nodes.firstIndex(where: { $0.raw == node.raw }) else { return nil }
    return profileNodeTags[idx]
  }

  /// Tap a profile node: select it for the next start and point the
  /// Proxy selector (if present) at it, so rules/final follow.
  func selectProfileNode(_ node: NodeItem) {
    selected = node
    persist()
    if let tag = tag(forProfileNode: node),
      (profile?.groups ?? []).contains(where: { $0.tag == "Proxy" && $0.type == "selector" })
    {
      setGroupDefault("Proxy", member: tag)
    }
  }

  /// Tap a group member (selector only; urltest picks by itself).
  /// Saves the choice as the group's default in the profile so it
  /// survives reconnect, switches the live selector through the
  /// clash API when already connected, and makes sure the selected
  /// node is a sing-box one so start() actually runs the profile
  /// instead of the tsubasa tunnel.
  func selectGroupMember(groupTag: String, member: String) {
    setGroupDefault(groupTag, member: member)
    if let idx = profileNodeTags.firstIndex(of: member) {
      selected = profileNodes[idx]
      persist()
    } else if selected?.isSingBox != true, let first = profileNodes.first {
      selected = first
      persist()
    }
    if connected, selected?.isSingBox == false {
      error = "已选 tsubasa 节点，断开重连后切换到 tsubasa 内核"
    }
    Task { await applyLiveSelection(groupTag: groupTag, member: member) }
  }

  private func setGroupDefault(_ groupTag: String, member: String) {
    mutateProfile { doc in
      guard var groups = doc["groups"] as? [[String: Any]] else { return }
      for i in groups.indices where (groups[i]["tag"] as? String) == groupTag {
        groups[i]["default"] = member
      }
      doc["groups"] = groups
    }
  }

  /// Live-switch a selector via the local clash API; harmless
  /// no-op when the sing-box engine is not running (the saved
  /// default applies on the next reconnect either way).
  private func applyLiveSelection(groupTag: String, member: String) async {
    guard connected, let url = clashURL("/proxies/\(groupTag)") else { return }
    var request = URLRequest(url: url)
    request.httpMethod = "PUT"
    request.httpBody = try? JSONSerialization.data(withJSONObject: ["name": member])
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    _ = try? await URLSession.shared.data(for: request)
  }

  private func clashURL(_ path: String) -> URL? {
    let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))
    let encoded = path.split(separator: "/").map {
      String($0).addingPercentEncoding(withAllowedCharacters: allowed) ?? String($0)
    }.joined(separator: "/")
    return URL(string: "http://127.0.0.1:9090/\(encoded)")
  }

  /// Latency test one outbound. Runs inside the extension via a
  /// provider message: the clash API listens on the extension's
  /// 127.0.0.1:9090, and asking it from the app while the tsubasa
  /// engine was running marked every node timeout. When sing-box
  /// is not the connected engine, say so instead of faking timeouts.
  func testDelay(tag: String) {
    guard connected, selected?.isSingBox == true else {
      error = "先选 Hy2/AnyTLS/Reality 节点并连接，再测速（tsubasa 模式没有测速）"
      return
    }
    guard !testingTags.contains(tag),
      let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "delay", tag: tag))
    else { return }
    testingTags.insert(tag)
    try? session.sendProviderMessage(data) { [weak self] reply in
      Task { @MainActor in
        guard let self else { return }
        self.testingTags.remove(tag)
        if let reply, let text = String(data: reply, encoding: .utf8),
          text.hasPrefix("engine:")
        {
          self.error = "当前是 tsubasa 模式，先切 Hy2/AnyTLS/Reality 节点连接再测速"
          return
        }
        if let reply,
          let doc = (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any],
          let delay = (doc["delay"] as? NSNumber)?.intValue
        {
          self.delays[tag] = delay
        } else {
          self.delays[tag] = -1
        }
      }
    }
  }

  /// Rebuild the default profile from current sing-box nodes. Only
  /// called when nodes change or the user taps reset, so hand edits
  /// survive until then.
  func regenerateProfile() {
    let old = profile
    let links = nodes.map(\.raw).joined(separator: "\n")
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

  /// Editor save: Clash YAML is the format. Legacy JSON still
  /// accepted and immediately rendered back as YAML.
  func saveProfile(_ text: String) -> Bool {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("{") {
      var err: NSError?
      _ = CoreBuildProfile(trimmed, &err)
      if let err { error = err.localizedDescription; return false }
      profileText = trimmed
      UserDefaults.standard.set(trimmed, forKey: profileKey)
      error = nil
      return true
    }
    var err: NSError?
    let converted = CoreConvertClashYAML(trimmed, &err)
    if let err { error = "Clash YAML 转换失败: \(err.localizedDescription)"; return false }
    _ = CoreBuildProfile(converted, &err)
    if let err { error = "配置校验失败: \(err.localizedDescription)"; return false }
    setProfilePreservingYAML(converted, yaml: text)
    if let i = profiles.firstIndex(where: { $0.id == currentProfileID }) {
      profiles[i].text = yamlText
      persistProfiles()
    }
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
    // Shared-container log first: it survives a failed start that
    // killed the extension, which is exactly when logs matter.
    if let file = Shared.logFile,
      let text = try? String(contentsOf: file, encoding: .utf8), !text.isEmpty
    {
      logs = text
      if !connected { return }
    }
    guard let session = manager?.connection as? NETunnelProviderSession else {
      if logs.isEmpty { logs = "隧道未运行，无日志" }
      return
    }
    let request = TunnelRequest(op: "logs")
    guard let data = try? JSONEncoder().encode(request) else { return }
    try? session.sendProviderMessage(data) { [weak self] reply in
      Task { @MainActor in
        if let reply, let text = String(data: reply, encoding: .utf8), !text.isEmpty {
          self?.logs = text
        } else if self?.logs.isEmpty == true {
          self?.logs = "暂无日志（先连接一次）"
        }
      }
    }
  }

  private func lastExtensionError() -> String? {
    guard let file = Shared.lastErrorFile,
      let text = try? String(contentsOf: file, encoding: .utf8),
      !text.isEmpty
    else { return nil }
    return text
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

  // MARK: 多配置 / 导入 / 资源 / 连接

  func persistProfiles() {
    UserDefaults.standard.set(try? JSONEncoder().encode(profiles), forKey: "profiles.v1")
    UserDefaults.standard.set(currentProfileID, forKey: "profiles.current")
  }

  func saveCurrentAsProfile(name: String) {
    let entry = ProfileEntry(name: name.isEmpty ? (profile?.name ?? "配置") : name,
                             text: yamlText,
                             updatedAt: ISO8601DateFormatter().string(from: Date()))
    profiles.append(entry)
    currentProfileID = entry.id
    persistProfiles()
  }

  func switchProfile(_ entry: ProfileEntry) {
    // Keep the outgoing edits in its entry first.
    if let i = profiles.firstIndex(where: { $0.id == currentProfileID }) {
      profiles[i].text = yamlText
    }
    currentProfileID = entry.id
    let trimmed = entry.text.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("{") {
      // Legacy JSON entry: load it, YAML regenerates from it.
      profileText = entry.text
      UserDefaults.standard.set(profileText, forKey: profileKey)
    } else {
      var err: NSError?
      let converted = CoreConvertClashYAML(trimmed, &err)
      if let err { error = "Clash YAML 转换失败: \(err.localizedDescription)"; return }
      setProfilePreservingYAML(converted, yaml: entry.text)
    }
    if let first = profileNodes.first { selected = first; persist() }
    persistProfiles()
    error = nil
    Task { await fetchProviders() }
  }

  func deleteProfile(_ entry: ProfileEntry) {
    profiles.removeAll { $0.id == entry.id }
    persistProfiles()
  }

  /// Import Clash YAML or mao profile JSON (file or pasted text).
  /// Clash YAML goes through the Go converter; skipped entries are
  /// reported, not hidden.
  func importAny(_ text: String, name: String) -> String {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    var profileJSON = trimmed
    var note = ""
    if !trimmed.hasPrefix("{") {
      var err: NSError?
      let converted = CoreConvertClashYAML(trimmed, &err)
      if let err { return "Clash YAML 转换失败: \(err.localizedDescription)" }
      profileJSON = converted
      if let data = converted.data(using: .utf8),
        let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
        let skipped = doc["skipped"] as? [String], !skipped.isEmpty
      {
        note = "未支持已跳过: " + skipped.joined(separator: ", ")
      }
      if let data = converted.data(using: .utf8),
        let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
        let subs = doc["subscriptions"] as? [String]
      {
        for sub in subs {
          let parts = sub.split(separator: "=", maxSplits: 1).map(String.init)
          let url = parts.count == 2
            ? String(parts[1].split(separator: "|").first ?? "") : ""
          if parts.count == 2, !url.isEmpty,
            !FeatureStore.shared.resources.contains(where: { $0.url == url })
          {
            FeatureStore.shared.resources.append(
              ResourceItem(name: parts[0], url: url))
          }
        }
        FeatureStore.shared.save()
      }
    }
    var err: NSError?
    _ = CoreBuildProfile(profileJSON, &err)
    if let err { return "配置校验失败: \(err.localizedDescription)" }
    if trimmed.hasPrefix("{") {
      profileText = profileJSON
      UserDefaults.standard.set(profileText, forKey: profileKey)
    } else {
      setProfilePreservingYAML(profileJSON, yaml: text)
    }
    let entry = ProfileEntry(
      name: name.isEmpty ? (profile?.name ?? "导入配置") : name,
      text: yamlText,
      updatedAt: ISO8601DateFormatter().string(from: Date()))
    profiles.append(entry)
    currentProfileID = entry.id
    persistProfiles()
    if let first = profileNodes.first { selected = first; persist() }
    error = nil
    Task { await fetchProviders() }
    return note.isEmpty ? "导入成功，重连生效" : "导入成功。\(note)"
  }

  private var providerTimer: Timer?
  /// proxy-providers from the YAML config: fetch each subscription,
  /// merge its nodes into the groups that use it. Fetched nodes
  /// live in the internal profile only; the YAML keeps the
  /// provider declaration, like Clash.
  func fetchProviders() async {
    guard let subs = profile?.subscriptions, !subs.isEmpty else { return }
    for sub in subs {
      let parts = sub.split(separator: "=", maxSplits: 1).map(String.init)
      guard parts.count == 2 else { continue }
      let urlText = String(parts[1].split(separator: "|").first ?? "")
      guard let url = URL(string: urlText),
        let (data, _) = try? await URLSession.shared.data(from: url)
      else { continue }
      var body = String(data: data, encoding: .utf8) ?? ""
      if !body.contains("://") && !body.contains("proxies:"),
        let decoded = Data(base64Encoded: body.trimmingCharacters(in: .whitespacesAndNewlines)),
        let plain = String(data: decoded, encoding: .utf8)
      { body = plain }
      var err: NSError?
      let merged = CoreMergeProviderNodes(profileText, parts[0], body, &err)
      if err == nil, !merged.isEmpty, merged != profileText {
        suppressYAMLRegen = true
        profileText = merged
        suppressYAMLRegen = false
        UserDefaults.standard.set(merged, forKey: profileKey)
      }
    }
  }
  private func startProviderSchedule() {
    providerTimer?.invalidate()
    // Shortest provider interval from the config, floor 5 minutes,
    // default hourly. App-process timer; iOS may defer in background.
    var interval: TimeInterval = 3600
    for sub in profile?.subscriptions ?? [] {
      if let tail = sub.split(separator: "|").last, let secs = TimeInterval(tail), secs > 0 {
        interval = min(interval, max(secs, 300))
      }
    }
    providerTimer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
      Task { @MainActor in await self?.fetchProviders() }
    }
  }

  func updateResource(_ item: ResourceItem) async -> String {
    guard let url = URL(string: item.url) else { return "地址无效" }
    do {
      let (data, response) = try await URLSession.shared.data(from: url)
      var body = String(data: data, encoding: .utf8) ?? ""
      var traffic = ""
      if let http = response as? HTTPURLResponse,
        let info = http.value(forHTTPHeaderField: "subscription-userinfo")
      {
        traffic = info
      }
      if !body.contains("://") && !body.contains("proxies:"),
        let decoded = Data(base64Encoded: body.trimmingCharacters(in: .whitespacesAndNewlines)),
        let plain = String(data: decoded, encoding: .utf8)
      { body = plain }
      var message = ""
      if body.contains("proxies:") {
        message = importAny(body, name: item.name)
      } else {
        addLinks(body)
        message = error ?? "节点已合并"
      }
      if let i = FeatureStore.shared.resources.firstIndex(where: { $0.id == item.id }) {
        FeatureStore.shared.resources[i].updatedAt =
          ISO8601DateFormatter().string(from: Date())
        FeatureStore.shared.resources[i].traffic = traffic
        FeatureStore.shared.resources[i].nodeCount =
          nodes.count + profileNodes.count
        FeatureStore.shared.save()
      }
      return message
    } catch {
      return "更新失败: \(error.localizedDescription)"
    }
  }

  func fetchConnections() async -> (rows: [String], message: String) {
    guard connected,
      let url = URL(string: "http://127.0.0.1:9090/connections"),
      let (data, _) = try? await URLSession.shared.data(from: url),
      let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      let conns = doc["connections"] as? [[String: Any]]
    else { return ([], "先连接 sing-box 节点再看连接列表") }
    let rows = conns.map { conn -> String in
      let meta = conn["metadata"] as? [String: Any] ?? [:]
      let host = (meta["host"] as? String) ?? (meta["destinationIP"] as? String) ?? "?"
      let port = (meta["destinationPort"] as? String) ?? ""
      let chains = (conn["chains"] as? [String])?.joined(separator: " → ") ?? ""
      let up = (conn["upload"] as? NSNumber)?.int64Value ?? 0
      let down = (conn["download"] as? NSNumber)?.int64Value ?? 0
      return "\(host):\(port)  \(chains)  ↑\(up) ↓\(down)"
    }
    return (rows, "共 \(rows.count) 条")
  }

  func closeAllConnections() async {
    guard let url = URL(string: "http://127.0.0.1:9090/connections") else { return }
    var request = URLRequest(url: url)
    request.httpMethod = "DELETE"
    _ = try? await URLSession.shared.data(for: request)
  }

  func setOnDemand(enabled: Bool, ssids: String) {
    onDemandEnabled = enabled
    onDemandSSIDs = ssids
    UserDefaults.standard.set(enabled, forKey: "ondemand.enabled")
    UserDefaults.standard.set(ssids, forKey: "ondemand.ssids")
    Task { await applyOnDemand() }
  }

  func applyOnDemand() async {
    guard let manager else { return }
    manager.isOnDemandEnabled = onDemandEnabled
    if onDemandEnabled {
      let ssids = onDemandSSIDs.split(separator: ",")
        .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
      let wifi = NEOnDemandRuleConnect()
      wifi.interfaceTypeMatch = .wiFi
      if !ssids.isEmpty { wifi.ssidMatch = ssids }
      let cellular = NEOnDemandRuleConnect()
      cellular.interfaceTypeMatch = .cellular
      manager.onDemandRules = ssids.isEmpty ? [wifi, cellular] : [wifi]
    } else {
      manager.onDemandRules = nil
    }
    try? await manager.saveToPreferences()
  }

  func setExternalAccess(_ on: Bool) {
    externalAccess = on
    UserDefaults.standard.set(on, forKey: "external.access")
    mutateProfile { $0["external_access"] = on }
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
      var effectiveProfile = profileText
      let overridesJSON = FeatureStore.shared.enabledOverridesJSON
      if overridesJSON != "[]" {
        var oErr: NSError?
        let merged = CoreApplyOverrides(profileText, overridesJSON, &oErr)
        if oErr == nil, !merged.isEmpty { effectiveProfile = merged }
      }
      var err: NSError?
      let json = CoreBuildProfile(effectiveProfile, &err)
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
      manager.isOnDemandEnabled = onDemandEnabled
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()
      self.manager = manager
      await applyOnDemand()
      if manager.connection.status != .disconnected {
        manager.connection.stopVPNTunnel()
        try await Task.sleep(nanoseconds: 500_000_000)
      }
      // Clear the previous failure so the poll below only reports
      // this attempt's error.
      if let file = Shared.lastErrorFile {
        try? FileManager.default.removeItem(at: file)
      }
      connecting = true
      statusText = "连接中…"
      try manager.connection.startVPNTunnel()
      persist()
      refreshStatus()
      // startVPNTunnel only asks the system; the extension can
      // still fail seconds later (engine start error, OOM kill)
      // and the status silently falls back to disconnected. Poll
      // and surface the extension's own error instead of leaving
      // "轻点连接一直不行" with no reason on screen.
      var sawConnecting = false
      for tick in 0..<24 {
        try await Task.sleep(nanoseconds: 500_000_000)
        refreshStatus()
        if connected { error = nil; return }
        if connecting { sawConnecting = true }
        // Ignore the initial disconnected before the system picks
        // the request up; only a fall-back after connecting (or a
        // last-error file appearing) is a failure.
        if manager.connection.status == .disconnected,
          sawConnecting || tick >= 4 || lastExtensionError() != nil
        {
          error = lastExtensionError() ?? "连接失败，工具页看日志"
          fetchLogs()
          return
        }
      }
      if !connected {
        error = lastExtensionError() ?? "连接超时，工具页看日志"
      }
    } catch {
      connecting = false
      refreshStatus()
      self.error = lastExtensionError() ?? error.localizedDescription
    }
  }

  func stop() {
    manager?.connection.stopVPNTunnel()
    refreshStatus()
  }
}
