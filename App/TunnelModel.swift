import Core
import Foundation
import Network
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
  var global_outbound: String?
  var subscriptions: [String]?
  var hosts: [String: [String]]?
  var node_meta: [String: NodeMeta]?
  var mixed_port: Int?
  var sniffer: Bool?
  var ipv6: Bool?
  var reject_aaaa: Bool?
  var happy_eyeballs: Bool?
  struct Group: Codable, Identifiable {
    var id: String { tag }
    var tag: String
    var type: String
    var outbounds: [String]
    var `default`: String?
    var use: [String]?
    var filter: String?
    var excludeFilter: String?
    var includeAll: Bool?
    var url: String?
    var interval: String?
  }
  struct NodeMeta: Codable {
    var dialer_proxy: String?
    var interface_name: String?
    var remark: String?
    var delay_test_url: String?
  }
  struct FallbackFilter: Codable {
    var geoip: Bool?
    var geoip_code: String?
    var ipcidr: [String]?
    var domain: [String]?
  }
  /// nameserver-policy values: list in new profiles, plain string
  /// in profiles saved before the DNS page existed. Accept both or
  /// the whole profile fails to decode and gets reset.
  struct PolicyServers: Codable {
    var values: [String]
    init(from decoder: Decoder) throws {
      let box = try decoder.singleValueContainer()
      if let list = try? box.decode([String].self) {
        values = list
      } else {
        values = [try box.decode(String.self)]
      }
    }
    func encode(to encoder: Encoder) throws {
      var box = encoder.singleValueContainer()
      try box.encode(values)
    }
  }
  struct DNS: Codable {
    var fake_ip: Bool?
    var remote: String?
    var local: String?
    var cn_direct: Bool?
    var enable: Bool?
    var enhanced_mode: String?
    var listen: String?
    var ipv6: Bool?
    var use_hosts: Bool?
    var use_system_hosts: Bool?
    var respect_rules: Bool?
    var fake_ip_range: String?
    var fake_ip_range6: String?
    var fake_ip_filter: [String]?
    var fake_ip_filter_mode: String?
    var default_nameserver: [String]?
    var nameserver: [String]?
    var fallback: [String]?
    var fallback_filter: FallbackFilter?
    var proxy_server_nameserver: [String]?
    var direct_nameserver: [String]?
    var direct_nameserver_follow_policy: Bool?
    var nameserver_policy: [String: PolicyServers]?
    var skip_cert_verify: Bool?
    var user_agent: String?
  }
  struct Rule: Codable, Identifiable {
    var id: String { summary + "|" + outbound }
    var domain: [String]?
    var domain_suffix: [String]?
    var domain_keyword: [String]?
    var domain_regex: [String]?
    var network: String?
    var process_name: [String]?
    var process_path: [String]?
    var uid: [Int]?
    var ip_cidr: [String]?
    var port: [Int]?
    var `protocol`: String?
    var rule_set: [String]?
    var geoip: String?
    var geosite: String?
    var outbound: String
    /// Clash rule type for the editor picker.
    var kind: String {
      if domain != nil { return "DOMAIN" }
      if domain_suffix != nil { return "DOMAIN-SUFFIX" }
      if domain_keyword != nil { return "DOMAIN-KEYWORD" }
      if domain_regex != nil { return "DOMAIN-REGEX" }
      if ip_cidr != nil { return "IP-CIDR" }
      if port != nil { return "DST-PORT" }
      if geoip != nil { return "GEOIP" }
      if geosite != nil { return "GEOSITE" }
      if rule_set != nil { return "RULE-SET" }
      if process_name != nil { return "PROCESS-NAME" }
      if network != nil { return "NETWORK" }
      return "DOMAIN-SUFFIX"
    }
    var value: String {
      if let v = domain { return v.joined(separator: ",") }
      if let v = domain_suffix { return v.joined(separator: ",") }
      if let v = domain_keyword { return v.joined(separator: ",") }
      if let v = domain_regex { return v.joined(separator: ",") }
      if let v = ip_cidr { return v.joined(separator: ",") }
      if let v = port { return v.map { String($0) }.joined(separator: ",") }
      if let v = geoip { return v.uppercased() }
      if let v = geosite { return v.uppercased() }
      if let v = rule_set { return v.joined(separator: ",") }
      if let v = process_name { return v.joined(separator: ",") }
      if let v = network { return v.uppercased() }
      return ""
    }
    var summary: String { kind + " " + value }
  }
}

struct ProfileEntry: Identifiable, Codable {
  var id = UUID().uuidString
  var name: String
  var text: String
  var updatedAt: String = ""
  /// Subscription URL this config came from, for one-tap update.
  var sourceURL: String?
}

/// Tolerant decoding for everything persisted across versions: a
/// field added, renamed or nulled by a newer build must never make
/// the whole document fail to decode, because the old code then
/// treated the profile as empty and overwrote it, taking every
/// node with it (真机反馈 2026-12-28: 装新版节点没了). Missing or
/// null fields fall back to defaults; unknown fields are ignored.
extension NodeItem {
  init(from decoder: Decoder) throws {
    let box = try decoder.container(keyedBy: CodingKeys.self)
    protocolName = try box.decodeIfPresent(String.self, forKey: .protocolName) ?? ""
    name = try box.decodeIfPresent(String.self, forKey: .name) ?? ""
    server = try box.decodeIfPresent(String.self, forKey: .server) ?? ""
    port = try box.decodeIfPresent(Int.self, forKey: .port) ?? 0
    raw = try box.decodeIfPresent(String.self, forKey: .raw) ?? ""
  }
  func encode(to encoder: Encoder) throws {
    var box = encoder.container(keyedBy: CodingKeys.self)
    try box.encode(protocolName, forKey: .protocolName)
    try box.encode(name, forKey: .name)
    try box.encode(server, forKey: .server)
    try box.encode(port, forKey: .port)
    try box.encode(raw, forKey: .raw)
  }
}

extension ProfileDoc.Group {
  enum CodingKeys: String, CodingKey {
    case tag, type, outbounds, `default`, use, filter
    case excludeFilter = "exclude_filter"
    case includeAll = "include_all"
    case url, interval
  }
  init(from decoder: Decoder) throws {
    let box = try decoder.container(keyedBy: CodingKeys.self)
    tag = try box.decodeIfPresent(String.self, forKey: .tag) ?? ""
    type = try box.decodeIfPresent(String.self, forKey: .type) ?? "selector"
    // Provider-only groups carry "outbounds": null from Go.
    outbounds = try box.decodeIfPresent([String].self, forKey: .outbounds) ?? []
    self.default = try box.decodeIfPresent(String.self, forKey: .default)
    use = try box.decodeIfPresent([String].self, forKey: .use)
    filter = try box.decodeIfPresent(String.self, forKey: .filter)
    excludeFilter = try box.decodeIfPresent(String.self, forKey: .excludeFilter)
    includeAll = try box.decodeIfPresent(Bool.self, forKey: .includeAll)
    url = try box.decodeIfPresent(String.self, forKey: .url)
    interval = try box.decodeIfPresent(String.self, forKey: .interval)
  }
  func encode(to encoder: Encoder) throws {
    var box = encoder.container(keyedBy: CodingKeys.self)
    try box.encode(tag, forKey: .tag)
    try box.encode(type, forKey: .type)
    try box.encode(outbounds, forKey: .outbounds)
    try box.encodeIfPresent(self.default, forKey: .default)
    try box.encodeIfPresent(use, forKey: .use)
    try box.encodeIfPresent(filter, forKey: .filter)
    try box.encodeIfPresent(excludeFilter, forKey: .excludeFilter)
    try box.encodeIfPresent(includeAll, forKey: .includeAll)
    try box.encodeIfPresent(url, forKey: .url)
    try box.encodeIfPresent(interval, forKey: .interval)
  }
}

extension ProfileDoc.Rule {
  enum CodingKeys: String, CodingKey {
    case domain
    case domainSuffix = "domain_suffix"
    case domainKeyword = "domain_keyword"
    case domainRegex = "domain_regex"
    case network
    case processName = "process_name"
    case processPath = "process_path"
    case uid
    case ipCidr = "ip_cidr"
    case port, `protocol`
    case ruleSet = "rule_set"
    case geoip, geosite, outbound
  }
  init(from decoder: Decoder) throws {
    let box = try decoder.container(keyedBy: CodingKeys.self)
    domain = try box.decodeIfPresent([String].self, forKey: .domain)
    domain_suffix = try box.decodeIfPresent([String].self, forKey: .domainSuffix)
    domain_keyword = try box.decodeIfPresent([String].self, forKey: .domainKeyword)
    domain_regex = try box.decodeIfPresent([String].self, forKey: .domainRegex)
    network = try box.decodeIfPresent(String.self, forKey: .network)
    process_name = try box.decodeIfPresent([String].self, forKey: .processName)
    process_path = try box.decodeIfPresent([String].self, forKey: .processPath)
    uid = try box.decodeIfPresent([Int].self, forKey: .uid)
    ip_cidr = try box.decodeIfPresent([String].self, forKey: .ipCidr)
    port = try box.decodeIfPresent([Int].self, forKey: .port)
    self.protocol = try box.decodeIfPresent(String.self, forKey: .protocol)
    rule_set = try box.decodeIfPresent([String].self, forKey: .ruleSet)
    geoip = try box.decodeIfPresent(String.self, forKey: .geoip)
    geosite = try box.decodeIfPresent(String.self, forKey: .geosite)
    outbound = try box.decodeIfPresent(String.self, forKey: .outbound) ?? "direct"
  }
  func encode(to encoder: Encoder) throws {
    var box = encoder.container(keyedBy: CodingKeys.self)
    try box.encodeIfPresent(domain, forKey: .domain)
    try box.encodeIfPresent(domain_suffix, forKey: .domainSuffix)
    try box.encodeIfPresent(domain_keyword, forKey: .domainKeyword)
    try box.encodeIfPresent(domain_regex, forKey: .domainRegex)
    try box.encodeIfPresent(network, forKey: .network)
    try box.encodeIfPresent(process_name, forKey: .processName)
    try box.encodeIfPresent(process_path, forKey: .processPath)
    try box.encodeIfPresent(uid, forKey: .uid)
    try box.encodeIfPresent(ip_cidr, forKey: .ipCidr)
    try box.encodeIfPresent(port, forKey: .port)
    try box.encodeIfPresent(self.protocol, forKey: .protocol)
    try box.encodeIfPresent(rule_set, forKey: .ruleSet)
    try box.encodeIfPresent(geoip, forKey: .geoip)
    try box.encodeIfPresent(geosite, forKey: .geosite)
    try box.encode(outbound, forKey: .outbound)
  }
}

extension ProfileEntry {
  enum CodingKeys: String, CodingKey {
    case id, name, text, updatedAt, sourceURL
  }
  init(from decoder: Decoder) throws {
    let box = try decoder.container(keyedBy: CodingKeys.self)
    id = try box.decodeIfPresent(String.self, forKey: .id) ?? UUID().uuidString
    name = try box.decodeIfPresent(String.self, forKey: .name) ?? "配置"
    text = try box.decodeIfPresent(String.self, forKey: .text) ?? ""
    updatedAt = try box.decodeIfPresent(String.self, forKey: .updatedAt) ?? ""
    sourceURL = try box.decodeIfPresent(String.self, forKey: .sourceURL)
  }
  func encode(to encoder: Encoder) throws {
    var box = encoder.container(keyedBy: CodingKeys.self)
    try box.encode(id, forKey: .id)
    try box.encode(name, forKey: .name)
    try box.encode(text, forKey: .text)
    try box.encode(updatedAt, forKey: .updatedAt)
    try box.encodeIfPresent(sourceURL, forKey: .sourceURL)
  }
}

/// What a delay test on a tag actually dials: a node, or a group
/// resolved recursively to its current/first node.
private enum DelayTarget {
  case node(tag: String, node: NodeItem)
  case direct
  case block
  case emptyGroup(String)
  case unknown
}

@MainActor
final class TunnelModel: ObservableObject {
  @Published var profiles: [ProfileEntry] = []
  @Published var currentProfileID = ""
  @Published var onDemandEnabled = false
  @Published var onDemandSSIDs = ""
  /// 按需连接 (Stash): keepRunning = always reconnect + no sleep
  /// disconnect; wifi/cellular gate their interface rules;
  /// excludedSSIDs disconnect on those Wi-Fi networks.
  @Published var keepRunning = false
  @Published var onDemandWiFi = true
  @Published var onDemandCellular = true
  @Published var excludedSSIDs: [String] = []
  @Published var externalAccess = false
  /// 网络设置 (Stash): delay method get/tcp, test concurrency,
  /// break existing connections when switching nodes.
  @Published var delayMethod = "get"
  @Published var delayConcurrency = 5
  @Published var switchBreaksConnections = false
  @Published var nodes: [NodeItem] = []
  @Published var selected: NodeItem?
  /// Explicit tsubasa engine choice (tapping a tsubasa node).
  /// Selecting a sing-box node or any strategy-group member
  /// clears it, so a stale tsubasa selection can never hijack
  /// rule/global mode: PROXY=chain-los-rack must run sing-box
  /// even if home previously showed tsubasa-104 (真机反馈).
  @Published var tsubasaEngine = false
  /// Engine of the live tunnel, for auto-restart on switch.
  @Published var connectedEngine = ""
  /// Engine shown in About/home: live engine when set, else the
  /// default for the next start (Mihomo, YAML native).
  var engineDisplay: String {
    switch connectedEngine {
    case "mihomo": return "Mihomo + tsubasa"
    case "singbox": return "sing-box（回退）"
    case "tsubasa": return "tsubasa"
    default: return "Mihomo + tsubasa（默认）"
    }
  }
  /// Default engine is Mihomo whenever a YAML config exists.
  /// The sing-box profile path is only a fallback for features
  /// not yet wired into the Mihomo path (enabled overrides,
  /// live temp rules, MitM-ready) or a missing YAML text.
  var willUseMihomo: Bool {
    useSingBoxEngine && !yamlText.isEmpty
  }
  @Published var connected = false
  @Published var connecting = false
  @Published var error: String?
  /// Save-time validation warnings (non-blocking), shown under
  /// the editor; errors block saving and land in `error`.
  @Published var validationWarning: String?
  private var connectCancelled = false
  private var startInProgress = false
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
  @Published var subscriptionURL = "" {
    didSet {
      UserDefaults.standard.set(subscriptionURL, forKey: subscriptionKey)
    }
  }
  /// Last airport/provider fetch result, shown in the proxy page
  /// so a failed import is visible instead of silent 0 members.
  @Published var providerStatus = ""
  /// Latency from the clash API delay test, keyed by outbound tag.
  @Published var delays: [String: Int] = [:]
  @Published var testingTags: Set<String> = []
  /// Last delay-test outcome, shown on group/proxy pages so a
  /// tap always has visible feedback.
  @Published var delayStatus = ""
  /// Live kernel proxies/groups from clash API /proxies, keyed
  /// by name. Under Mihomo this is the only place airport
  /// (proxy-provider) members exist: the kernel fetches the
  /// provider itself, the app profile only has group `use`.
  struct LiveProxy: Equatable {
    var type: String
    var now: String?
    var all: [String]
  }
  // Parse caches keyed by source text. profile/profileNodes used
  // to re-decode JSON and re-run Go link parsing on EVERY access;
  // a 65-group list touches them per row, so scrolling re-parsed
  // the whole config hundreds of times (上一版不顺滑主因).
  private var profileCacheSource: String?
  private var profileCache: ProfileDoc?
  private var nodesCacheSource: String?
  private var nodesCache: [NodeItem] = []
  private var tagsCache: [String] = []
  private var nodeByTagCache: [String: NodeItem] = [:]
  private var yamlTypeCacheSource: String?
  private var yamlTypeCache: [String: String] = [:]
  private var regexCache: [String: NSRegularExpression] = [:]
  private var yamlIconCacheSource: String?
  private var yamlIconCache: [String: String] = [:]

  /// Clean a YAML scalar (name / icon): strip trailing inline comment
  /// outside quotes, trailing commas/braces, whitespace, and quotes.
  private static func cleanYAMLScalar(_ raw: Substring) -> String {
    var s = String(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    if let first = s.first, first == "\"" || first == "'" {
      if let close = s.dropFirst().firstIndex(of: first) {
        return String(s[s.index(after: s.startIndex)..<close])
          .trimmingCharacters(in: .whitespacesAndNewlines)
      }
      return s.trimmingCharacters(in: CharacterSet(charactersIn: "\"' \t\r\n"))
    }
    if let hash = s.range(of: " #") {
      s = String(s[..<hash.lowerBound])
    } else if s.hasPrefix("#") {
      return ""
    }
    if let end = s.firstIndex(where: { $0 == "," || $0 == "}" }) {
      s = String(s[..<end])
    }
    return s.trimmingCharacters(in: CharacterSet(charactersIn: "\"' \t\r\n"))
  }

  private static func yamlKeyRange(_ key: String, in text: String, anchored: Bool) -> Range<String.Index>? {
    let candidates = ["\(key):", "\"\(key)\":", "'\(key)':"]
    for c in candidates {
      if let r = text.range(of: c), (!anchored || r.lowerBound == text.startIndex) {
        return r
      }
    }
    return nil
  }

  /// Group icon URL from the YAML (icon: https://...), parsed
  /// once per YAML text for the cached icon view. Supports CRLF,
  /// quoted keys, single-line/multi-line flow entries, and block
  /// entries under `proxy-groups:`.
  func groupIconURL(_ tag: String) -> URL? {
    if yamlIconCacheSource != yamlText {
      yamlIconCacheSource = yamlText
      yamlIconCache = [:]
      var inProxyGroups = false
      var currentName = ""
      var currentIcon = ""
      func flushCurrent() {
        if !currentName.isEmpty, currentIcon.hasPrefix("http"),
          yamlIconCache[currentName] == nil {
          yamlIconCache[currentName] = currentIcon
        }
        currentName = ""
        currentIcon = ""
      }
      for rawLine in yamlText.split(separator: "\n", omittingEmptySubsequences: false) {
        let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
        let indent = rawLine.prefix(while: { $0 == " " || $0 == "\t" }).count
        if indent == 0 {
          if trimmed.hasPrefix("proxy-groups:") {
            inProxyGroups = true
            continue
          }
          if inProxyGroups && !trimmed.hasPrefix("-") && !trimmed.hasPrefix("&") {
            flushCurrent()
            inProxyGroups = false
          }
        }
        guard inProxyGroups else { continue }
        // Single-line flow entry: - {name: Foo, type: select, icon: https://...}
        if trimmed.contains("{") && trimmed.contains("}") {
          flushCurrent()
          if let nr = Self.yamlKeyRange("name", in: trimmed, anchored: false),
            let ir = Self.yamlKeyRange("icon", in: trimmed, anchored: false) {
            let n = Self.cleanYAMLScalar(trimmed[nr.upperBound...])
            let i = Self.cleanYAMLScalar(trimmed[ir.upperBound...])
            if !n.isEmpty, i.hasPrefix("http"), yamlIconCache[n] == nil {
              yamlIconCache[n] = i
            }
          }
          continue
        }
        // Multi-line block or flow entry start: - name: Foo / - { name: Foo,
        if trimmed.hasPrefix("-") {
          flushCurrent()
          var afterDash = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
          if afterDash.hasPrefix("{") {
            afterDash = String(afterDash.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
          }
          if let nr = Self.yamlKeyRange("name", in: afterDash, anchored: true) {
            currentName = Self.cleanYAMLScalar(afterDash[nr.upperBound...])
          }
          if let ir = Self.yamlKeyRange("icon", in: afterDash, anchored: false) {
            currentIcon = Self.cleanYAMLScalar(afterDash[ir.upperBound...])
          }
          continue
        }
        if let nr = Self.yamlKeyRange("name", in: trimmed, anchored: true) {
          currentName = Self.cleanYAMLScalar(trimmed[nr.upperBound...])
        } else if let ir = Self.yamlKeyRange("icon", in: trimmed, anchored: true) {
          currentIcon = Self.cleanYAMLScalar(trimmed[ir.upperBound...])
        }
      }
      flushCurrent()
    }
    return yamlIconCache[tag].flatMap(URL.init(string:))
  }
  @Published var liveProxies: [String: LiveProxy] = [:]
  private var lastStatsAt: Date?

  private var manager: NETunnelProviderManager?
  /// Bumped on every connect; stale live-sync loops exit.
  private var liveSyncGeneration = 0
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
    if profileCacheSource == profileText { return profileCache }
    profileCacheSource = profileText
    profileCache = profileText.data(using: .utf8).flatMap {
      try? JSONDecoder().decode(ProfileDoc.self, from: $0)
    }
    return profileCache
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
        "default_nameserver" : ["223.5.5.5", "119.29.29.29"],
        "enhanced_mode" : "fake-ip",
        "fake_ip" : true,
        "fake_ip_filter" : ["+.lan", "geosite:private"],
        "fake_ip_range" : "198.18.0.0/15",
        "fallback" : ["https://1.1.1.1/dns-query"],
        "local" : "223.5.5.5",
        "nameserver" : ["https://223.5.5.5/dns-query"],
        "proxy_server_nameserver" : ["223.5.5.5"],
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

  /// Guarantee profileText holds a parseable document. Never
  /// overwrite a non-empty saved profile just because this build
  /// cannot decode it: keep the raw text (and its nodes) and let
  /// recovery try the other copies first. Only a truly empty
  /// profile gets the starter.
  private func ensureProfile() {
    if profile != nil { return }
    if !profileText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      return
    }
    profileText = Self.starterProfile
    UserDefaults.standard.set(profileText, forKey: profileKey)
  }

  // MARK: 备份与恢复 (节点防丢)

  /// Every non-empty state is mirrored to backup keys, the app
  /// group container and iCloud KV, so a container reset, a bad
  /// decode or a delete-then-reinstall still has a copy to
  /// recover from. Empty/starter state never overwrites a backup.
  private func writeBackup() {
    let defaults = UserDefaults.standard
    if !nodes.isEmpty, let data = try? JSONEncoder().encode(nodes) {
      defaults.set(data, forKey: "backup." + storeKey)
    }
    if let raw = selected?.raw, !raw.isEmpty {
      defaults.set(raw, forKey: "backup." + selectedKey)
    }
    let hasProfileNodes = !(profile?.nodes ?? []).isEmpty
    if hasProfileNodes {
      defaults.set(profileText, forKey: "backup." + profileKey)
    }
    if !yamlText.isEmpty, yamlText.contains("proxies:") {
      defaults.set(yamlText, forKey: "backup." + yamlKey)
      if yamlText.utf8.count < 900_000 {
        let store = NSUbiquitousKeyValueStore.default
        if store.string(forKey: "mao.backup.yaml") != yamlText {
          store.set(yamlText, forKey: "mao.backup.yaml")
          store.synchronize()
        }
      }
    }
    if !profiles.isEmpty, let data = try? JSONEncoder().encode(profiles) {
      defaults.set(data, forKey: "backup.profiles.v1")
      defaults.set(currentProfileID, forKey: "backup.profiles.current")
    }
    if let dir = Shared.sharedContainer {
      var doc: [String: String] = [:]
      if hasProfileNodes { doc["profile"] = profileText }
      if !yamlText.isEmpty { doc["yaml"] = yamlText }
      if !nodes.isEmpty, let data = try? JSONEncoder().encode(nodes) {
        doc["nodes"] = data.base64EncodedString()
      }
      if !profiles.isEmpty, let data = try? JSONEncoder().encode(profiles) {
        doc["profiles"] = data.base64EncodedString()
      }
      if let raw = selected?.raw { doc["selected"] = raw }
      if !doc.isEmpty,
        let data = try? JSONSerialization.data(withJSONObject: doc)
      {
        try? data.write(
          to: dir.appendingPathComponent("mao-backup.json"),
          options: [.atomic])
      }
    }
  }

  private func sharedBackup() -> [String: String] {
    guard let dir = Shared.sharedContainer,
      let data = try? Data(
        contentsOf: dir.appendingPathComponent("mao-backup.json")),
      let doc = (try? JSONSerialization.jsonObject(with: data))
        as? [String: String]
    else { return [:] }
    return doc
  }

  /// Node links inside a profile JSON text, read with plain
  /// JSONSerialization so a strict-decode failure elsewhere in
  /// the document cannot hide the nodes.
  private func linksInProfileJSON(_ text: String) -> [String] {
    guard let data = text.data(using: .utf8),
      let doc = (try? JSONSerialization.jsonObject(with: data))
        as? [String: Any],
      let links = doc["nodes"] as? [String]
    else { return [] }
    return links.filter { $0.contains("://") }
  }

  /// Adopt a candidate profile text (JSON or YAML) if it carries
  /// nodes. Returns true when adopted.
  private func adoptProfileCandidate(_ text: String) -> Bool {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return false }
    if trimmed.hasPrefix("{") {
      guard !linksInProfileJSON(trimmed).isEmpty else { return false }
      suppressYAMLRegen = true
      profileText = trimmed
      suppressYAMLRegen = false
      UserDefaults.standard.set(trimmed, forKey: profileKey)
      refreshYAMLFromProfile()
      return true
    }
    var err: NSError?
    let converted = CoreConvertClashYAML(trimmed, &err)
    guard err == nil, !linksInProfileJSON(converted).isEmpty else {
      return false
    }
    setProfilePreservingYAML(converted, yaml: text)
    return true
  }

  /// Run at load, before ensureProfile: if the live copies lost
  /// their nodes, restore from backup keys, config list entries,
  /// the YAML copy, the app-group file, iCloud, the selected
  /// link, in that order. The system VPN config is tried after
  /// the manager loads (recoverFromProviderConfig).
  private func recoverIfNeeded() {
    let defaults = UserDefaults.standard
    let shared = sharedBackup()
    if nodes.isEmpty {
      var restored: [NodeItem] = []
      if let data = defaults.data(forKey: "backup." + storeKey),
        let saved = try? JSONDecoder().decode([NodeItem].self, from: data)
      { restored = saved }
      if restored.isEmpty, let b64 = shared["nodes"],
        let data = Data(base64Encoded: b64),
        let saved = try? JSONDecoder().decode([NodeItem].self, from: data)
      { restored = saved }
      if restored.isEmpty,
        let raw = defaults.string(forKey: selectedKey)
          ?? defaults.string(forKey: "backup." + selectedKey)
          ?? shared["selected"],
        raw.contains("://")
      {
        var parseError: NSError?
        let json = CoreParseLinks(raw, &parseError)
        if parseError == nil, let data = json.data(using: .utf8),
          let parsed = try? JSONDecoder().decode([NodeItem].self, from: data)
        { restored = parsed }
      }
      if !restored.isEmpty {
        nodes = restored.filter { !$0.raw.isEmpty }
        if let data = try? JSONEncoder().encode(nodes) {
          defaults.set(data, forKey: storeKey)
        }
      }
    }
    if profiles.isEmpty {
      if let data = defaults.data(forKey: "backup.profiles.v1"),
        let saved = try? JSONDecoder().decode([ProfileEntry].self, from: data)
      { profiles = saved }
      if profiles.isEmpty, let b64 = shared["profiles"],
        let data = Data(base64Encoded: b64),
        let saved = try? JSONDecoder().decode([ProfileEntry].self, from: data)
      { profiles = saved }
      if !profiles.isEmpty {
        if currentProfileID.isEmpty {
          currentProfileID =
            defaults.string(forKey: "backup.profiles.current") ?? ""
        }
        persistProfiles()
      }
    }
    let liveLinks = linksInProfileJSON(profileText)
    if liveLinks.isEmpty {
      var candidates: [String] = []
      if let text = defaults.string(forKey: "backup." + profileKey) {
        candidates.append(text)
      }
      let ordered = profiles.sorted {
        ($0.id == currentProfileID ? 0 : 1) < ($1.id == currentProfileID ? 0 : 1)
      }
      candidates.append(contentsOf: ordered.map(\.text))
      if !yamlText.isEmpty { candidates.append(yamlText) }
      if let text = defaults.string(forKey: "backup." + yamlKey) {
        candidates.append(text)
      }
      if let text = shared["profile"] { candidates.append(text) }
      if let text = shared["yaml"] { candidates.append(text) }
      let store = NSUbiquitousKeyValueStore.default
      store.synchronize()
      if let text = store.string(forKey: "mao.backup.yaml") {
        candidates.append(text)
      }
      if let text = store.string(forKey: "mao.profile") {
        candidates.append(text)
      }
      for candidate in candidates where adoptProfileCandidate(candidate) {
        error = "已从备份恢复 \(profileNodes.count) 个节点"
        break
      }
    }
  }

  /// Last resort: the system still holds the last tunnel config
  /// in the VPN preferences even when the app container is gone.
  /// Rebuild the node links from it.
  private func recoverFromProviderConfig() {
    guard nodes.isEmpty, profileNodes.isEmpty,
      let proto = manager?.protocolConfiguration
        as? NETunnelProviderProtocol,
      let config = proto.providerConfiguration?[Shared.configKey]
        as? String,
      !config.isEmpty
    else { return }
    var err: NSError?
    let links = CoreRecoverLinks(config, &err)
    guard err == nil, !links.isEmpty else { return }
    addLinks(links)
    if !nodes.isEmpty || !profileNodes.isEmpty {
      error = "已从系统 VPN 配置恢复 \(nodes.count + profileNodes.count) 个节点"
    }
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
    tsubasaEngine = UserDefaults.standard.bool(forKey: "engine.tsubasa")
    onDemandEnabled = UserDefaults.standard.bool(forKey: "ondemand.enabled")
    onDemandSSIDs = UserDefaults.standard.string(forKey: "ondemand.ssids") ?? ""
    keepRunning = UserDefaults.standard.bool(forKey: "ondemand.keepRunning")
    onDemandWiFi = UserDefaults.standard.object(forKey: "ondemand.wifi") as? Bool ?? true
    onDemandCellular = UserDefaults.standard.object(forKey: "ondemand.cellular") as? Bool ?? true
    excludedSSIDs = UserDefaults.standard.stringArray(forKey: "ondemand.excludedSSIDs") ?? []
    externalAccess = UserDefaults.standard.bool(forKey: "external.access")
    delayMethod = UserDefaults.standard.string(forKey: "net.delay.method") ?? "get"
    let savedConcurrency = UserDefaults.standard.integer(forKey: "net.delay.concurrency")
    delayConcurrency = savedConcurrency > 0 ? savedConcurrency : 5
    switchBreaksConnections = UserDefaults.standard.bool(forKey: "net.switch.break")
    subscriptionURL = UserDefaults.standard.string(forKey: subscriptionKey) ?? ""
    recoverIfNeeded()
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
    repairOrphanNodes()
    Task { await fetchProviders() }
    startProviderSchedule()
    let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
    manager = all.first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
        == Shared.tunnelBundleID
    }
    recoverFromProviderConfig()
    if selected == nil {
      selected = profileNodes.first ?? nodes.first
    }
    writeBackup()
    refreshStatus()
    NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange, object: nil, queue: .main
    ) { [weak self] _ in Task { @MainActor in self?.refreshStatus() } }
  }

  private func refreshStatus() {
    let status = manager?.connection.status ?? .disconnected
    let wasConnected = connected
    connected = status == .connected
    if connected != wasConnected {
      FeatureStore.shared.recordEvent(
        connected ? "隧道已连接 \(selected?.name ?? "")" : "隧道已断开")
      if connected {
        liveSyncGeneration += 1
        let generation = liveSyncGeneration
        Task { @MainActor in
          await self.fetchEngine()
          // Providers fetch async in-kernel; poll a few times
          // so airport members appear without reopening the page.
          for delay in [1, 4, 10, 25] {
            try? await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000_000)
            await self.fetchLiveProxies()
            // Apply saved selector defaults on every poll pass:
            // airport proxy-providers load asynchronously and may
            // not be present yet at t=4s, so a one-shot restore
            // drops manual selections until the next user tap.
            var restoredAny = false
            for group in self.profile?.groups ?? []
            where group.type == "selector" {
              if let def = group.default,
                self.liveProxies[group.tag]?.now != def,
                self.groupMembers(group).contains(def)
              {
                await self.applyLiveSelection(
                  groupTag: group.tag, member: def)
                restoredAny = true
              }
            }
            if restoredAny {
              await self.fetchLiveProxies()
            }
          }
          // Keep live `now` in sync while connected: url-test /
          // fallback groups change their pick over time and the
          // home card + group subtitles must follow the kernel,
          // not the connect-time snapshot. fetchLiveProxies only
          // publishes on change, so this does not redraw the UI
          // when nothing moved.
          while self.connected, self.liveSyncGeneration == generation {
            try? await Task.sleep(nanoseconds: 15_000_000_000)
            if self.connected, self.liveSyncGeneration == generation {
              await self.fetchLiveProxies()
            }
          }
        }
      } else {
        liveProxies = [:]
      }
    }
    // While start() is polling, the system status lags (still
    // disconnected right after startVPNTunnel); do not let a
    // refresh flip the button back to 启动 mid-connect.
    let newConnecting = status == .connecting || status == .reasserting
      || (startInProgress && !connected)
    if connecting != newConnecting { connecting = newConnecting }
    let newStatus = connected ? "已连接" : (connecting ? "连接中…" : "未连接")
    if statusText != newStatus { statusText = newStatus }
  }

  func addLinks(_ blob: String) {
    var parseError: NSError?
    let json = CoreParseLinks(blob, &parseError)
    if let parseError { error = parseError.localizedDescription; return }
    guard let data = json.data(using: .utf8),
      let parsed = try? JSONDecoder().decode([NodeItem].self, from: data)
    else { error = "链接解析失败"; return }
    var added = false
    for node in parsed where !nodes.contains(node) {
      nodes.append(node)
      added = true
    }
    if selected == nil { selected = nodes.first }
    persist()
    // Merge into the profile (imported groups/rules survive) and
    // join main groups, tsubasa included: it is a sing-box socks
    // outbound now, not a separate engine.
    if added { regenerateProfile() }
    error = nil
  }

  func delete(at offsets: IndexSet) {
    let removed = Set(offsets.map { nodes[$0].raw })
    nodes.remove(atOffsets: offsets)
    if let selected, !nodes.contains(selected) { self.selected = nodes.first }
    persist(allowEmpty: true)
    if !removed.isEmpty { regenerateProfile(excluding: removed) }
  }

  func removeManualNode(_ node: NodeItem) {
    nodes.removeAll { $0.raw == node.raw }
    if let selected, !nodes.contains(selected) {
      self.selected = nodes.first
    }
    persist(allowEmpty: true)
    regenerateProfile(excluding: [node.raw])
  }
  func select(_ node: NodeItem) {
    selected = node
    tsubasaEngine = !node.isSingBox
    persist()
  }

  /// Nodes that live in the imported profile (config file), parsed
  /// for display. Their outbound tags follow the Go core's rule
  /// (link name, deduplicated with -2/-3 suffixes, direct/block
  /// pre-seeded), so group membership matches what BuildProfile
  /// compiles. Without this the imported nodes were invisible and
  /// only the tsubasa node showed in the list (真机反馈 2026-12-28).
  var profileNodes: [NodeItem] {
    refreshNodeCache()
    return nodesCache
  }

  private func refreshNodeCache() {
    guard nodesCacheSource != profileText else { return }
    nodesCacheSource = profileText
    let links = linksInProfileJSON(profileText).joined(separator: "\n")
    var parsed: [NodeItem] = []
    if !links.isEmpty {
      var parseError: NSError?
      let json = CoreParseLinks(links, &parseError)
      if parseError == nil, let data = json.data(using: .utf8),
        let nodes = try? JSONDecoder().decode([NodeItem].self, from: data)
      { parsed = nodes }
    }
    nodesCache = parsed
    var seen: Set<String> = ["direct", "block"]
    tagsCache = parsed.map { node in
      var tag = node.name.trimmingCharacters(in: .whitespaces)
      if tag.isEmpty { tag = "node" }
      let base = tag
      var i = 2
      while seen.contains(tag) { tag = "\(base)-\(i)"; i += 1 }
      seen.insert(tag)
      return tag
    }
    nodeByTagCache = Dictionary(
      zip(tagsCache, parsed), uniquingKeysWith: { first, _ in first })
  }

  /// Parse links one by one so result order always matches the
  /// link list (a bad link must not shift tag assignment).
  private func parsedNodes(_ links: [String]) -> [NodeItem] {
    links.map { link in
      var parseError: NSError?
      let json = CoreParseLinks(link, &parseError)
      if parseError == nil, let data = json.data(using: .utf8),
        let parsed = try? JSONDecoder().decode([NodeItem].self, from: data),
        let node = parsed.first
      { return node }
      return NodeItem(
        protocolName: "", name: "", server: "", port: 0, raw: link)
    }
  }

  /// Outbound tag per profile node, same order as profileNodes.
  var profileNodeTags: [String] {
    refreshNodeCache()
    return tagsCache
  }

  /// sing-box runs whenever the profile has sing-box nodes and
  /// the user has not explicitly tapped a tsubasa node.
  var useSingBoxEngine: Bool {
    // tsubasa nodes are sing-box socks outbounds now, so any
    // profile node runs the single sing-box kernel.
    !tsubasaEngine && !profileNodes.isEmpty
  }

  /// Node shown on home. Connected: resolve the kernel's live
  /// PROXY `now` recursively (PROXY -> group -> node), because
  /// the kernel is what actually dials; the saved profile
  /// default / locally selected node can disagree (真机:
  /// 首页显示 tsubasa-31.57.53.73, PROXY 实际 AnyTLS-14444).
  /// Offline: resolve the saved PROXY default the same way.
  /// A manually selected tsubasa node only wins when there is
  /// no PROXY group at all (pure tsubasa profile).
  var displayNode: NodeItem? {
    refreshNodeCache()
    if connected, !liveProxies.isEmpty,
      let mainKey = liveProxies.keys.first(where: {
        $0.lowercased() == "proxy"
      })
    {
      var tag: String? = mainKey
      var visited = Set<String>()
      while let current = tag, !visited.contains(current) {
        visited.insert(current)
        if let live = liveProxies[current], let now = live.now,
          now != current
        {
          tag = now
          continue
        }
        if let node = nodeByTagCache[current] { return node }
        // Airport/provider node: only exists in the kernel,
        // synthesize a display item from its live type.
        let type = liveProxies[current]?.type ?? ""
        return NodeItem(
          protocolName: type.isEmpty ? "proxy" : type.lowercased(),
          name: current, server: "", port: 0, raw: current)
      }
    }
    let groups = profile?.groups ?? []
    guard groups.contains(where: { $0.tag.lowercased() == "proxy" })
    else { return selected }
    var tag = groups.first {
      $0.tag.lowercased() == "proxy" && $0.type == "selector"
    }?.default ?? profile?.final
    var hops = 0
    while let current = tag, hops < 8 {
      if let node = nodeByTagCache[current] { return node }
      tag = groups.first { $0.tag == current }?.default
        ?? groups.first { $0.tag == current }?.outbounds.first
      hops += 1
    }
    return selected?.isSingBox == true ? selected
      : profileNodes.first { $0.isSingBox }
  }

  func tag(forProfileNode node: NodeItem) -> String? {
    let nodes = profileNodes
    guard let idx = nodes.firstIndex(where: { $0.raw == node.raw }) else { return nil }
    return profileNodeTags[idx]
  }

  /// Tap a profile node: select it for the next start and point the
  /// Proxy selector (if present) at it, so rules/final follow.
  /// Ask the extension to run the loopback tsubasa proxy for a
  /// tag (single instance): selecting a tsubasa group/node must
  /// bring that instance up or its socks outbound dials nothing.
  func requestTsubasaProxy(tag: String) {
    guard connected,
      let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "tsubasa", tag: tag))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
  }

  func selectProfileNode(_ node: NodeItem) {
    selected = node
    tsubasaEngine = false
    persist()
    if let tag = tag(forProfileNode: node),
      let main = (profile?.groups ?? []).first(where: {
        $0.tag.lowercased() == "proxy" && $0.type == "selector"
      })
    {
      setGroupDefault(main.tag, member: tag)
      if connected {
        selectGroupMember(groupTag: main.tag, member: tag)
      }
    }
  }

  /// Pull /proxies from the extension (app must not call
  /// 127.0.0.1:9090 itself, its traffic enters the tunnel).
  func fetchLiveProxies() async {
    guard connected,
      let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "proxies"))
    else { return }
    let reply: Data? = await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { cont.resume(returning: $0) }
      } catch {
        cont.resume(returning: nil)
      }
    }
    guard let reply,
      let doc = (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any],
      let proxies = doc["proxies"] as? [String: Any]
    else { return }
    var parsed: [String: LiveProxy] = [:]
    for (name, value) in proxies {
      guard let entry = value as? [String: Any] else { continue }
      parsed[name] = LiveProxy(
        type: entry["type"] as? String ?? "",
        now: entry["now"] as? String,
        all: entry["all"] as? [String] ?? [])
      if let history = entry["history"] as? [[String: Any]],
        let delay = (history.last?["delay"] as? NSNumber)?.intValue,
        delay > 0, delays[name] == nil
      {
        delays[name] = delay
      }
    }
    // Merge proxy-provider nodes from /providers/proxies so airport nodes
    // show their real protocol (VLESS / TROJAN / SS / etc.) and history delay
    // instead of falling back to generic "节点". Never overwrite top-level /proxies.
    if let provReq = try? JSONEncoder().encode(TunnelRequest(op: "providers")) {
      let provReply: Data? = await withCheckedContinuation { cont in
        do {
          try session.sendProviderMessage(provReq) { cont.resume(returning: $0) }
        } catch {
          cont.resume(returning: nil)
        }
      }
      if let provReply,
        let provDoc = (try? JSONSerialization.jsonObject(with: provReply)) as? [String: Any],
        let providers = provDoc["providers"] as? [String: Any]
      {
        for (_, value) in providers {
          guard let entry = value as? [String: Any],
            let items = entry["proxies"] as? [[String: Any]]
          else { continue }
          for item in items {
            guard let name = item["name"] as? String, !name.isEmpty else { continue }
            if parsed[name] == nil {
              parsed[name] = LiveProxy(
                type: item["type"] as? String ?? "",
                now: item["now"] as? String,
                all: item["all"] as? [String] ?? [])
            }
            if let history = item["history"] as? [[String: Any]],
              let delay = (history.last?["delay"] as? NSNumber)?.intValue,
              delay > 0, delays[name] == nil
            {
              delays[name] = delay
            }
          }
        }
      }
    }
    if !parsed.isEmpty, parsed != liveProxies { liveProxies = parsed }
  }

  /// Members to show for a group: live kernel list first
  /// (includes airport provider nodes, include-all and filter
  /// expansion), else profile outbounds expanded with profile
  /// nodes for use/include-all/filter groups.
  func groupMembers(_ group: ProfileDoc.Group) -> [String] {
    if let live = liveProxies[group.tag], !live.all.isEmpty {
      return live.all
    }
    var members = group.outbounds
    let expands = group.includeAll == true || !(group.use ?? []).isEmpty
      || !(group.filter ?? "").isEmpty
    if expands {
      var have = Set(members)
      for (tag, node) in zip(profileNodeTags, profileNodes)
      where !have.contains(tag) {
        if regexMatches(group.excludeFilter, node.name) { continue }
        if let filter = group.filter, !filter.isEmpty,
          !regexMatches(filter, node.name) { continue }
        members.append(tag)
        have.insert(tag)
      }
    }
    return members
  }

  /// Currently selected member: live `now` wins over the
  /// saved profile default.
  func groupCurrent(_ group: ProfileDoc.Group) -> String? {
    liveProxies[group.tag]?.now ?? group.default
      ?? groupMembers(group).first
  }

  /// Protocol label for a member card (TROJAN / VLESS / ...),
  /// Stash-style small caps under the name.
  func memberTypeLabel(_ member: String) -> String {
    if member == "DIRECT" || member == "direct" { return "DIRECT" }
    if member == "REJECT" || member == "block" { return "REJECT" }
    if let live = liveProxies[member], !live.type.isEmpty {
      switch live.type {
      case "Selector", "URLTest", "Fallback", "LoadBalance", "Relay":
        return "策略组"
      default:
        return live.type.uppercased()
      }
    }
    refreshNodeCache()
    if let node = nodeByTagCache[member] {
      return node.protocolName.uppercased()
    }
    if (profile?.groups ?? []).contains(where: { $0.tag == member }) {
      return "策略组"
    }
    // Offline (kernel not running): type from the YAML text
    // itself, so Snell and other Mihomo-only nodes still label
    // correctly before connecting.
    if let type = yamlProxyType(member) { return type.uppercased() }
    return "节点"
  }

  /// name -> type for proxies declared in the YAML text
  /// (flow style `- {name: x, type: snell, ...}` and block
  /// style), for offline member labels.
  private func yamlProxyType(_ member: String) -> String? {
    // Parse name->type once per YAML text; the old version
    // rescanned every line for every member card.
    if yamlTypeCacheSource != yamlText {
      yamlTypeCacheSource = yamlText
      yamlTypeCache = [:]
      for line in yamlText.split(separator: "\n") {
        let text = String(line)
        guard let nameRange = text.range(of: "name:"),
          let typeRange = text.range(of: "type:")
        else { continue }
        let name = text[nameRange.upperBound...]
          .split(whereSeparator: { ",}".contains($0) }).first?
          .trimmingCharacters(in: .whitespaces) ?? ""
        let type = text[typeRange.upperBound...]
          .split(whereSeparator: { ",} ".contains($0) }).first?
          .trimmingCharacters(in: .whitespaces) ?? ""
        if !name.isEmpty, !type.isEmpty, yamlTypeCache[name] == nil {
          yamlTypeCache[name] = type
        }
      }
    }
    return yamlTypeCache[member]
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
      tsubasaEngine = false
    } else {
      // Group/direct/block member: sing-box profile mode.
      tsubasaEngine = false
      if selected?.isSingBox != true,
        let first = profileNodes.first(where: { $0.isSingBox })
      {
        selected = first
      }
    }
    persist()
    if case .node(let nodeTag, let node) = resolveDelayTarget(tag: member),
      !node.isSingBox
    {
      requestTsubasaProxy(tag: nodeTag)
    }
    if var live = liveProxies[groupTag] {
      live.now = member
      liveProxies[groupTag] = live
    }
    Task {
      await applyLiveSelection(groupTag: groupTag, member: member)
      await fetchLiveProxies()
      if switchBreaksConnections, connected {
        await closeAllConnections()
      }
    }
  }

  /// 切换打断 / 断开全部: ask the extension to drop every live
  /// connection (it DELETEs its own clash API) so traffic
  /// re-dials through the newly selected node. The app process
  /// must not call 127.0.0.1:9090 directly: that API only exists
  /// inside the extension while sing-box runs.
  func closeAllConnections() async {
    guard connected else { return }
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "closeConnections"))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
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
    // Via provider message, not app->127.0.0.1:9090: the app's own
    // traffic enters the tunnel, so the direct PUT could silently
    // never land and final kept dialing the old node while the UI
    // showed the new one selected.
    guard connected,
      let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(
        TunnelRequest(op: "select", tag: groupTag, url: member))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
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
  func setDelayMethod(_ method: String) {
    delayMethod = method
    UserDefaults.standard.set(method, forKey: "net.delay.method")
  }

  func setDelayConcurrency(_ value: Int) {
    delayConcurrency = max(1, min(20, value))
    UserDefaults.standard.set(delayConcurrency, forKey: "net.delay.concurrency")
  }

  func setSwitchBreaksConnections(_ on: Bool) {
    switchBreaksConnections = on
    UserDefaults.standard.set(on, forKey: "net.switch.break")
  }


  // MARK: 节点进组 / 测速目标解析

  private func regexMatches(_ pattern: String?, _ text: String) -> Bool {
    guard let pattern, !pattern.isEmpty else { return false }
    let re: NSRegularExpression
    if let cached = regexCache[pattern] {
      re = cached
    } else if let compiled = try? NSRegularExpression(pattern: pattern) {
      if regexCache.count >= 64 { regexCache.removeAll() }
      regexCache[pattern] = compiled
      re = compiled
    } else { return false }
    return re.firstMatch(
      in: text, range: NSRange(text.startIndex..., in: text)) != nil
  }

  /// Groups a self/manual node must be visible and selectable in:
  /// the main selector (PROXY/Proxy, any case), Global and other
  /// include-all groups, and filter groups whose regex matches the
  /// node name (region/auto groups). Explicit service groups
  /// (YouTube, Gemini, ...) are left alone; the user picks there.
  private func isMainGroup(_ group: [String: Any], nodeName: String) -> Bool {
    let tag = group["tag"] as? String ?? ""
    if tag.lowercased() == "proxy" || tag == "Global" { return true }
    if group["include_all"] as? Bool == true {
      let filter = group["filter"] as? String
      let exclude = group["exclude_filter"] as? String
      if regexMatches(exclude, nodeName) { return false }
      return filter == nil || filter!.isEmpty
        || regexMatches(filter, nodeName)
    }
    return false
  }

  /// Insert a node tag into every main group in the document
  /// (before the direct/block tail), creating Proxy if none.
  /// Returns true when the document changed.
  @discardableResult
  private func joinMainGroups(
    _ doc: inout [String: Any], tag: String, nodeName: String
  ) -> Bool {
    var groups = doc["groups"] as? [[String: Any]] ?? []
    var changed = false
    var joinedMain = false
    for i in groups.indices where isMainGroup(groups[i], nodeName: nodeName) {
      joinedMain = true
      var members = groups[i]["outbounds"] as? [String] ?? []
      if !members.contains(tag) {
        let tail = members.firstIndex { $0 == "direct" || $0 == "block" }
        members.insert(tag, at: tail ?? members.endIndex)
        groups[i]["outbounds"] = members
        changed = true
      }
    }
    if !joinedMain {
      groups.insert(
        ["tag": "Proxy", "type": "selector",
         "outbounds": [tag, "direct"], "default": tag], at: 0)
      changed = true
    }
    if changed { doc["groups"] = groups }
    return changed
  }

  /// Self/manual nodes added before this fix (or via paths that
  /// only merged the node list) can sit in the profile without
  /// being in any group: invisible and unselectable in PROXY.
  /// Join every orphan node into the main groups once.
  func repairOrphanNodes() {
    let groups = profile?.groups ?? []
    guard !groups.isEmpty else { return }
    let memberTags = Set(groups.flatMap(\.outbounds))
    let tags = profileNodeTags
    let orphans = zip(tags, profileNodes).filter {
      !memberTags.contains($0.0)
    }
    guard !orphans.isEmpty else { return }
    mutateProfile { doc in
      for (tag, node) in orphans {
        joinMainGroups(&doc, tag: tag, nodeName: node.name)
      }
    }
  }

  /// Resolve a delay-test tag to the node it dials. Group members
  /// in PROXY are often groups themselves (Global, 德国节点,
  /// tsubasa, ...); testing the group name as a node failed with
  /// 找不到节点. Follow default, then members in order, then
  /// include-all/filter expansion, with a visited set for cycles.
  private func resolveDelayTarget(
    tag: String, visited: Set<String> = []
  ) -> DelayTarget {
    if tag == "direct" || tag == "DIRECT" { return .direct }
    if tag == "block" || tag == "REJECT" { return .block }
    if let idx = profileNodeTags.firstIndex(of: tag) {
      return .node(tag: tag, node: profileNodes[idx])
    }
    if let node = nodes.first(where: { $0.name == tag }) {
      return .node(tag: tag, node: node)
    }
    guard let group = (profile?.groups ?? []).first(where: { $0.tag == tag }),
      !visited.contains(tag)
    else { return .unknown }
    var seen = visited
    seen.insert(tag)
    var candidates: [String] = []
    if let now = liveProxies[tag]?.now { candidates.append(now) }
    if let def = group.default { candidates.append(def) }
    candidates.append(contentsOf: group.outbounds)
    candidates.append(contentsOf: liveProxies[tag]?.all ?? [])
    if group.includeAll == true || candidates.isEmpty {
      for (nodeTag, node) in zip(profileNodeTags, profileNodes) {
        if regexMatches(group.excludeFilter, node.name) { continue }
        if let filter = group.filter, !filter.isEmpty,
          !regexMatches(filter, node.name) { continue }
        candidates.append(nodeTag)
      }
    }
    var tried = Set<String>()
    for candidate in candidates where !tried.contains(candidate) {
      tried.insert(candidate)
      let resolved = resolveDelayTarget(tag: candidate, visited: seen)
      switch resolved {
      case .node, .direct:
        return resolved
      default:
        continue
      }
    }
    return .emptyGroup(tag)
  }

  /// Test every sing-box node with the configured concurrency.
  func testAllDelays() {
    testDelays(tags: profileNodeTags)
  }

  func testDelays(tags: [String]) {
    // Real bounded concurrency: the old version launched a
    // batch of fire-and-forget tests, slept 600 ms, then
    // launched the next, so testing PROXY (~60 members) dialed
    // almost everything at once inside the extension and most
    // timed out (真机 2026-12-29). Await each test; cap at 5.
    let limit = max(1, min(delayConcurrency, 5))
    Task {
      if connected, liveProxies.isEmpty {
        await fetchLiveProxies()
      }
      var index = 0
      while index < tags.count {
        let batch = Array(tags[index..<min(index + limit, tags.count)])
        await withTaskGroup(of: Void.self) { group in
          for tag in batch {
            group.addTask { @MainActor in
              await self.testDelayAsync(tag: tag)
            }
          }
        }
        index += limit
      }
    }
  }

  func testDelay(tag: String) {
    Task { await testDelayAsync(tag: tag) }
  }

  /// Ask the extension which engine is live. connectedEngine
  /// is only set by start() in this app session; after an app
  /// restart with the tunnel still up it is empty, and delay
  /// tests fell back to direct TCP (tsubasa/airport all
  /// "超时") even though the kernel was running.
  func fetchEngine() async {
    guard connected,
      let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "engine"))
    else { return }
    let reply: Data? = await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { cont.resume(returning: $0) }
      } catch {
        cont.resume(returning: nil)
      }
    }
    if let reply, let text = String(data: reply, encoding: .utf8),
      !text.isEmpty, connectedEngine != text
    {
      connectedEngine = text
    }
  }

  private func testDelayAsync(tag: String) async {
    guard !testingTags.contains(tag) else { return }
    if connected, connectedEngine.isEmpty {
      await fetchEngine()
    }
    if connected, liveProxies.isEmpty {
      await fetchLiveProxies()
    }
    // Connected with a kernel engine: test the tag as-is
    // through the clash API. Groups (region/url-test),
    // airport provider nodes and type: tsubasa nodes all
    // exist only in the kernel; resolving to a local profile
    // node first made region groups test a wrong/empty node
    // and tsubasa nodes test by direct TCP.
    if connected, connectedEngine != "tsubasa",
      delayMethod != "tcp"
    {
      if tag == "block" || tag == "REJECT" {
        delayStatus = "测速: \(tag) 是拦截，无需测速"
        return
      }
      let now = liveProxies[tag]?.now
      let label = (now != nil && now != tag) ? "\(tag) → \(now!)" : tag
      let isTsubasa = liveProxies[tag]?.type.lowercased() == "tsubasa"
        || profileNodes.contains {
          $0.name == tag && $0.protocolName == "tsubasa"
        }
      await kernelDelay(
        tag: tag, label: label, isTsubasa: isTsubasa)
      return
    }
    // Offline (or tsubasa engine / TCP method): resolve to a
    // local node and TCP-handshake it. UDP-only protocols
    // cannot answer TCP; say 连接后测 instead of fake 超时.
    let resolvedTag: String
    let node: NodeItem?
    switch resolveDelayTarget(tag: tag) {
    case .node(let nodeTag, let found):
      resolvedTag = nodeTag
      node = found
    case .direct:
      resolvedTag = "direct"
      node = nil
    case .block:
      delayStatus = "测速: \(tag) 是拦截，无需测速"
      return
    case .emptyGroup(let groupTag):
      delays.removeValue(forKey: tag)
      delayStatus = connected
        ? "测速失败: \(groupTag) 组内暂无节点，机场订阅可能还没拉到，看工具页日志 provider 行"
        : "测速: \(groupTag) 是机场/地区组，连接后测（节点在内核里）"
      return
    case .unknown:
      delays.removeValue(forKey: tag)
      delayStatus = connected
        ? "测速失败: 找不到节点或策略组 \(tag)"
        : "测速: \(tag) 连接后测（机场节点在内核里）"
      return
    }
    let label = resolvedTag == tag ? tag : "\(tag) → \(resolvedTag)"
    if let node,
      ["tsubasa", "hysteria2", "hysteria", "tuic", "wireguard"]
        .contains(node.protocolName.lowercased())
    {
      delays.removeValue(forKey: tag)
      delayStatus = "测速: \(label) 是 UDP 协议，连接后走内核测速"
      return
    }
    await directTCPDelay(
      tag: tag, resolvedTag: resolvedTag, node: node, label: label)
  }

  /// One clash-API delay test via the extension (127.0.0.1:9090
  /// only listens there). Awaits the reply or the timeout so
  /// batch tests stay bounded.
  private func kernelDelay(tag: String, label: String, isTsubasa: Bool) async {
    guard let session = manager?.connection as? NETunnelProviderSession
    else {
      delayStatus = "测速失败: 隧道会话不存在，先重连"
      error = delayStatus
      return
    }
    let testURL = profile?.node_meta?[tag]?.delay_test_url
      ?? "https://www.gstatic.com/generate_204"
    guard
      let data = try? JSONEncoder().encode(
        TunnelRequest(op: "delay", tag: tag, url: testURL))
    else {
      delayStatus = "测速失败: 请求编码错误"
      return
    }
    testingTags.insert(tag)
    delayStatus = "测速中: \(label)…"
    defer { testingTags.remove(tag) }
    // tsubasa handshake can take up to ~20 s on a cold start.
    let timeoutSeconds: UInt64 = isTsubasa ? 25 : 12
    let reply: Data? = await withTaskGroup(of: Data?.self) { group in
      group.addTask {
        await withCheckedContinuation { cont in
          do {
            try session.sendProviderMessage(data) {
              cont.resume(returning: $0)
            }
          } catch {
            cont.resume(returning: nil)
          }
        }
      }
      group.addTask {
        try? await Task.sleep(
          nanoseconds: timeoutSeconds * 1_000_000_000)
        return nil
      }
      let first = await group.next() ?? nil
      group.cancelAll()
      return first
    }
    if let reply, let text = String(data: reply, encoding: .utf8),
      text.hasPrefix("engine:")
    {
      delays.removeValue(forKey: tag)
      delayStatus = "测速: 当前是 tsubasa 引擎，\(label) 连接 Mihomo 后测"
      return
    }
    if let reply,
      let doc = (try? JSONSerialization.jsonObject(with: reply))
        as? [String: Any]
    {
      if let delay = (doc["delay"] as? NSNumber)?.intValue, delay >= 0 {
        delays[tag] = delay
        delayStatus = "测速完成: \(label) \(delay) ms"
        return
      }
      if let message = doc["message"] as? String, !message.isEmpty {
        delays[tag] = -1
        delayStatus = "测速失败: \(label) \(message)"
        return
      }
    }
    delays[tag] = -1
    delayStatus = "测速超时: \(label)（\(timeoutSeconds)秒）"
  }

  /// TCP handshake timing straight from the app; works before
  /// connecting for TCP protocols. A nil node means direct:
  /// handshake to the test host itself.
  private func directTCPDelay(
    tag: String, resolvedTag: String, node: NodeItem?, label: String
  ) async {
    let host = node?.server ?? "www.gstatic.com"
    let portNumber = node?.port ?? 443
    guard portNumber > 0, portNumber <= 65535,
      let port = NWEndpoint.Port(rawValue: UInt16(portNumber))
    else {
      delays[tag] = -1
      delayStatus = "测速失败: \(label) 端口无效"
      error = delayStatus
      return
    }
    testingTags.insert(tag)
    delayStatus = "直连测速中: \(label)…"
    defer { testingTags.remove(tag) }
    let start = Date()
    let conn = NWConnection(
      host: NWEndpoint.Host(host), port: port, using: .tcp)
    let delay: Int = await withCheckedContinuation { cont in
      let done = DoneFlag()
      let finish: (Int) -> Void = { value in
        guard done.claim() else { return }
        conn.cancel()
        cont.resume(returning: value)
      }
      conn.stateUpdateHandler = { state in
        switch state {
        case .ready:
          finish(Int(Date().timeIntervalSince(start) * 1000))
        case .failed, .cancelled:
          finish(-1)
        default:
          break
        }
      }
      conn.start(queue: .global(qos: .utility))
      DispatchQueue.global(qos: .utility).asyncAfter(
        deadline: .now() + 5
      ) {
        finish(-1)
      }
    }
    delays[tag] = delay
    delays[resolvedTag] = delay
    delayStatus = delay >= 0
      ? "直连测速: \(label) \(delay) ms（TCP 握手）"
      : "直连测速失败: \(label)（未连接时仅 TCP 握手，连接后走内核测）"
  }

  /// Rebuild the default profile from current sing-box nodes. Only
  /// called when nodes change or the user taps reset, so hand edits
  /// survive until then.
  func regenerateProfile(excluding: Set<String> = [], force: Bool = false) {
    // An imported config carries nodes that are not in the manual
    // list; rebuilding from manual nodes alone would delete them
    // (and the groups/rules). Merge instead: keep the document,
    // sync its node list with manual additions/removals.
    if !force {
      let oldLinks = linksInProfileJSON(profileText)
      let manualLinks = nodes.map(\.raw).filter { !excluding.contains($0) }
      let foreign = oldLinks.filter {
        !manualLinks.contains($0) && !excluding.contains($0)
      }
      if !foreign.isEmpty,
        let data = profileText.data(using: .utf8),
        var doc = (try? JSONSerialization.jsonObject(with: data))
          as? [String: Any]
      {
        var merged = oldLinks.filter { !excluding.contains($0) }
        for link in manualLinks where !merged.contains(link) {
          merged.append(link)
        }
        doc["nodes"] = merged
        // Manual/self nodes must be visible and selectable in
        // PROXY/Global/auto groups, not just present in the node
        // list (真机: 自选节点没放策略组).
        let manualSet = Set(manualLinks)
        var seenTags: Set<String> = ["direct", "block"]
        for (link, node) in zip(merged, parsedNodes(merged)) {
          var tag = node.name.trimmingCharacters(in: .whitespaces)
          if tag.isEmpty { tag = "node" }
          let baseTag = tag
          var i = 2
          while seenTags.contains(tag) { tag = "\(baseTag)-\(i)"; i += 1 }
          seenTags.insert(tag)
          if manualSet.contains(link) {
            joinMainGroups(&doc, tag: tag, nodeName: node.name)
          }
        }
        if let out = try? JSONSerialization.data(
          withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
          let text = String(data: out, encoding: .utf8)
        {
          profileText = text
          UserDefaults.standard.set(text, forKey: profileKey)
          writeBackup()
          return
        }
      }
    }
    let old = profile
    let links = nodes.map(\.raw)
      .filter { !excluding.contains($0) }
      .joined(separator: "\n")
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
      // Preserve the whole DNS section + hosts + node meta across
      // rebuilds; resetting them looks like controls don't stick.
      if let raw = profileText.data(using: .utf8),
        let oldDoc = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any]
      {
        for key in ["dns", "hosts", "node_meta"] {
          if let v = oldDoc[key] { doc[key] = v }
        }
      }
      if let out = try? JSONSerialization.data(
        withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
        let merged = String(data: out, encoding: .utf8)
      { text = merged }
    }
    profileText = text
    UserDefaults.standard.set(text, forKey: profileKey)
    writeBackup()
  }

  /// Editor save: Clash YAML is the format. Legacy JSON still
  /// accepted and immediately rendered back as YAML.
  /// Save-time校错: parse, duplicates, dangling refs, ports,
  /// with line numbers from CoreValidateConfig. Errors block,
  /// warnings are surfaced but allow saving.
  @discardableResult
  func validateConfigText(_ text: String) -> Bool {
    var err: NSError?
    let json = CoreValidateConfig(text, &err)
    if let err { error = "校错失败: \(err.localizedDescription)"; return false }
    struct Issue: Decodable { let line: Int; let severity: String; let message: String }
    let issues = (try? JSONDecoder().decode(
      [Issue].self, from: Data(json.utf8))) ?? []
    func fmt(_ i: Issue) -> String {
      i.line > 0 ? "第\(i.line)行: \(i.message)" : i.message
    }
    let errors = issues.filter { $0.severity == "error" }
    let warnings = issues.filter { $0.severity != "error" }
    validationWarning = warnings.isEmpty ? nil
      : "警告（已保存）:\n" + warnings.map(fmt).joined(separator: "\n")
    if !errors.isEmpty {
      error = "配置有 \(errors.count) 处错误，未保存:\n"
        + errors.map(fmt).joined(separator: "\n")
      return false
    }
    return true
  }

  func saveProfile(_ text: String) -> Bool {
    guard validateConfigText(text) else { return false }
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("{") {
      var err: NSError?
      _ = CoreBuildProfile(trimmed, &err)
      if let err { error = err.localizedDescription; return false }
      profileText = trimmed
      UserDefaults.standard.set(trimmed, forKey: profileKey)
      writeBackup()
      error = nil
      return true
    }
    var err: NSError?
    let converted = CoreConvertClashYAML(trimmed, &err)
    if let err { error = "Clash YAML 转换失败: \(err.localizedDescription)"; return false }
    _ = CoreBuildProfile(converted, &err)
    if let err, !text.contains("proxies:") {
      error = "配置校验失败: \(err.localizedDescription)"; return false
    }
    err = nil
    setProfilePreservingYAML(converted, yaml: text)
    if let i = profiles.firstIndex(where: { $0.id == currentProfileID }) {
      profiles[i].text = yamlText
      persistProfiles()
    }
    error = nil
    return true
  }

  func setMode(_ mode: String) {
    if mode == "global" { setGlobalProxy(); return }
    mutateProfile { $0["mode"] = mode }
    patchYAML(["mode": mode])
    FeatureStore.shared.recordEvent("出站模式切换为 \(mode)")
    if connected {
      stop()
      Task {
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        await start()
      }
    }
  }
  /// Global mode always sends everything through the PROXY
  /// group (用户定: 不再点进去选任意节点). The group's own
  /// manual selection decides the node.
  var globalOutbound: String { proxyGroupTag }
  var proxyGroupTag: String {
    (profile?.groups ?? []).first {
      $0.tag.lowercased() == "proxy" && $0.type == "selector"
    }?.tag ?? "PROXY"
  }
  func setGlobalProxy() {
    let tag = proxyGroupTag
    mutateProfile { doc in
      doc["mode"] = "global"
      doc["global_outbound"] = tag
    }
    patchYAML(["mode": "global"])
    FeatureStore.shared.recordEvent("全局代理走 \(tag) 组")
    if connected {
      stop()
      Task {
        try? await Task.sleep(nanoseconds: 1_200_000_000)
        await start()
      }
    }
  }
  func setFakeIP(_ on: Bool) {
    mutateProfile { doc in
      var dns = doc["dns"] as? [String: Any] ?? [:]
      dns["fake_ip"] = on
      dns["enhanced_mode"] = on ? "fake-ip" : "redir-host"
      doc["dns"] = dns
    }
    // Mirror into authoritative YAML or Mihomo never sees it.
    patchYAML(["dns": ["enhanced-mode": on ? "fake-ip" : "redir-host"]])
  }
  func setSniffer(_ on: Bool) {
    mutateProfile { $0["sniffer"] = on }
    patchYAML(["sniffer": on])
  }
  func setIPv6(_ on: Bool) {
    mutateProfile { $0["ipv6"] = on }
    patchYAML(["ipv6": on])
  }
  func setMixedPort(_ port: Int) {
    mutateProfile { $0["mixed_port"] = port }
    patchYAML(["mixed-port": port])
  }
  func setCNDirect(_ on: Bool) {
    mutateProfile { doc in
      var dns = doc["dns"] as? [String: Any] ?? [:]
      dns["cn_direct"] = on
      doc["dns"] = dns
    }
  }

  /// Generic DNS field edit from the DNS settings page. Every edit
  /// rewrites the internal profile, which regenerates the YAML the
  /// editor/export show (anchors/comments drop at that point, the
  /// known limitation noted in BUILD-LESSONS).
  func mutateDNS(_ change: (inout [String: Any]) -> Void) {
    mutateProfile { doc in
      var dns = doc["dns"] as? [String: Any] ?? [:]
      change(&dns)
      doc["dns"] = dns
    }
    // Mirror into the user YAML dns section (clash field names).
    guard let data = profileText.data(using: .utf8),
      let doc = (try? JSONSerialization.jsonObject(with: data))
        as? [String: Any],
      let dns = doc["dns"] as? [String: Any]
    else { return }
    var clashDNS: [String: Any] = [:]
    if let v = dns["enable"] { clashDNS["enable"] = v }
    if let v = dns["ipv6"] { clashDNS["ipv6"] = v }
    if let v = dns["use_hosts"] { clashDNS["use-hosts"] = v }
    if let v = dns["use_system_hosts"] { clashDNS["use-system-hosts"] = v }
    if let v = dns["respect_rules"] { clashDNS["respect-rules"] = v }
    if let v = dns["skip_cert_verify"] { clashDNS["skip-cert-verify"] = v }
    if let v = dns["direct_nameserver_follow_policy"] {
      clashDNS["direct-nameserver-follow-policy"] = v
    }
    if let v = dns["fake_ip_filter_mode"] {
      clashDNS["fake-ip-filter-mode"] = v
    }
    if let v = dns["listen"] { clashDNS["listen"] = v }
    if let v = dns["user_agent"] { clashDNS["user-agent"] = v }
    if let v = dns["enhanced_mode"] { clashDNS["enhanced-mode"] = v }
    if let v = dns["fake_ip_range"] { clashDNS["fake-ip-range"] = v }
    if let v = dns["fake_ip_filter"] { clashDNS["fake-ip-filter"] = v }
    if let v = dns["default_nameserver"] {
      clashDNS["default-nameserver"] = v
    }
    if let v = dns["nameserver"] { clashDNS["nameserver"] = v }
    if let v = dns["fallback"] { clashDNS["fallback"] = v }
    if let v = dns["proxy_server_nameserver"] {
      clashDNS["proxy-server-nameserver"] = v
    }
    if let v = dns["direct_nameserver"] {
      clashDNS["direct-nameserver"] = v
    }
    if let v = dns["nameserver_policy"] {
      clashDNS["nameserver-policy"] = v
    } else {
      clashDNS["nameserver-policy"] = NSNull()
    }
    for key in ["default-nameserver", "nameserver", "fallback",
                "proxy-server-nameserver", "direct-nameserver",
                "fake-ip-filter"] {
      if clashDNS[key] == nil { clashDNS[key] = NSNull() }
    }
    if let ff = dns["fallback_filter"] as? [String: Any] {
      var out: [String: Any] = [:]
      if let v = ff["ipcidr"] { out["ipcidr"] = v }
      if let v = ff["domain"] { out["domain"] = v }
      clashDNS["fallback-filter"] = out
    }
    patchYAML(["dns": clashDNS])
  }
  func setEnhancedMode(_ mode: String) {
    mutateDNS { dns in
      dns["enhanced_mode"] = mode
      dns["fake_ip"] = mode == "fake-ip"
    }
  }
  func setDNSBool(_ key: String, _ on: Bool) {
    mutateDNS { $0[key] = on }
  }
  func setDNSString(_ key: String, _ value: String) {
    mutateDNS { dns in
      if value.isEmpty { dns.removeValue(forKey: key) } else { dns[key] = value }
    }
  }
  func setDNSList(_ key: String, _ values: [String]) {
    mutateDNS { dns in
      let clean = values.map { $0.trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty }
      if clean.isEmpty { dns.removeValue(forKey: key) } else { dns[key] = clean }
    }
  }
  func setNameserverPolicy(_ policy: [String: [String]]) {
    mutateDNS { dns in
      if policy.isEmpty {
        dns.removeValue(forKey: "nameserver_policy")
      } else {
        dns["nameserver_policy"] = policy
      }
    }
  }
  func setFallbackFilter(geoip: Bool, code: String, ipcidr: [String], domain: [String]) {
    mutateDNS { dns in
      var ff: [String: Any] = ["geoip": geoip]
      if !code.isEmpty { ff["geoip_code"] = code }
      if !ipcidr.isEmpty { ff["ipcidr"] = ipcidr }
      if !domain.isEmpty { ff["domain"] = domain }
      dns["fallback_filter"] = ff
    }
  }
  func setHosts(_ hosts: [String: [String]]) {
    mutateProfile { doc in
      if hosts.isEmpty {
        doc.removeValue(forKey: "hosts")
      } else {
        doc["hosts"] = hosts
      }
    }
    patchYAML(["hosts": hosts.mapValues { $0.count == 1 ? $0[0] as Any : $0 as Any }])
  }

  // MARK: 规则增删改 (write back to YAML via profile regen)

  /// Build one profile rule dict from editor kind/value/outbound.
  static func ruleDict(kind: String, value: String, outbound: String) -> [String: Any]? {
    let values = value.split(separator: ",")
      .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    guard let first = values.first else { return nil }
    var rule: [String: Any] = ["outbound": outbound]
    switch kind {
    case "DOMAIN": rule["domain"] = values
    case "DOMAIN-SUFFIX":
      rule["domain_suffix"] = values.map {
        $0.hasPrefix("+.") ? String($0.dropFirst(2)) : $0
      }
    case "DOMAIN-KEYWORD": rule["domain_keyword"] = values
    case "DOMAIN-REGEX": rule["domain_regex"] = values
    case "IP-CIDR", "IP-CIDR6": rule["ip_cidr"] = values
    case "DST-PORT": rule["port"] = values.compactMap { Int($0) }
    case "GEOIP": rule["geoip"] = first.lowercased()
    case "GEOSITE": rule["geosite"] = first.lowercased()
    case "RULE-SET": rule["rule_set"] = values
    case "PROCESS-NAME": rule["process_name"] = values
    case "NETWORK": rule["network"] = first.lowercased()
    default: return nil
    }
    return rule
  }
  /// Mirror profile rules into authoritative YAML as Clash rule
  /// lines + MATCH final. Without this, rule edits only lived
  /// in internal JSON and Mihomo never saw them (审计 2026-12-29).
  func syncRulesToYAML() {
    guard yamlAuthoritative else { return }
    var lines: [String] = []
    for rule in profile?.rules ?? [] {
      let target = rule.outbound == "direct" ? "DIRECT"
        : (rule.outbound == "block" ? "REJECT" : rule.outbound)
      for value in rule.value.split(separator: ",") {
        let v = value.trimmingCharacters(in: .whitespaces)
        if !v.isEmpty { lines.append("\(rule.kind),\(v),\(target)") }
      }
    }
    let final = profile?.final ?? "PROXY"
    lines.append("MATCH,\(final == "direct" ? "DIRECT" : final)")
    patchYAML(["rules": lines])
  }
  func addRule(kind: String, value: String, outbound: String, atTop: Bool = false) {
    guard let rule = Self.ruleDict(kind: kind, value: value, outbound: outbound)
    else { error = "规则内容为空"; return }
    mutateProfile { doc in
      var rules = doc["rules"] as? [[String: Any]] ?? []
      if atTop { rules.insert(rule, at: 0) } else { rules.append(rule) }
      doc["rules"] = rules
    }
    syncRulesToYAML()
  }
  func updateRule(at index: Int, kind: String, value: String, outbound: String) {
    guard let rule = Self.ruleDict(kind: kind, value: value, outbound: outbound)
    else { error = "规则内容为空"; return }
    mutateProfile { doc in
      var rules = doc["rules"] as? [[String: Any]] ?? []
      guard rules.indices.contains(index) else { return }
      rules[index] = rule
      doc["rules"] = rules
    }
    syncRulesToYAML()
  }
  func deleteRules(at offsets: IndexSet) {
    mutateProfile { doc in
      var rules = doc["rules"] as? [[String: Any]] ?? []
      rules.remove(atOffsets: offsets)
      doc["rules"] = rules
    }
    syncRulesToYAML()
  }
  func moveRules(from source: IndexSet, to destination: Int) {
    mutateProfile { doc in
      var rules = doc["rules"] as? [[String: Any]] ?? []
      rules.move(fromOffsets: source, toOffset: destination)
      doc["rules"] = rules
    }
    syncRulesToYAML()
  }
  /// Outbound choices for rule/group editors.
  var outboundChoices: [String] {
    var out = ["direct", "block"]
    out += (profile?.groups ?? []).map(\.tag)
    out += profileNodeTags
    var seen = Set<String>()
    return out.filter { seen.insert($0).inserted }
  }

  // MARK: 应用分流 (service -> group/node, generates rules)

  /// One app/service row on the 分流 page. Matching is by GEOSITE
  /// category when sing-geosite has one, else by domain suffixes.
  /// iOS tunnels cannot see the source app, so this is the honest
  /// equivalent: pick where each service's traffic goes.
  struct ServiceRoute: Identifiable {
    let name: String
    let icon: String
    let geosite: String?
    let domains: [String]
    var id: String { name }
    var matchLabel: String {
      if let geosite { return "GEOSITE \(geosite)" }
      return domains.prefix(2).joined(separator: ", ")
    }
  }

  static let serviceCatalog: [ServiceRoute] = [
    ServiceRoute(name: "YouTube", icon: "play.rectangle.fill", geosite: "youtube", domains: []),
    ServiceRoute(name: "Telegram", icon: "paperplane.fill", geosite: "telegram", domains: []),
    ServiceRoute(name: "Twitter / X", icon: "at", geosite: "twitter", domains: []),
    ServiceRoute(name: "Instagram", icon: "camera.fill", geosite: "instagram", domains: []),
    ServiceRoute(name: "Meta / Facebook", icon: "person.2.fill", geosite: "facebook", domains: []),
    ServiceRoute(name: "WhatsApp", icon: "phone.fill", geosite: "whatsapp", domains: []),
    ServiceRoute(name: "TikTok", icon: "music.note", geosite: "tiktok", domains: []),
    ServiceRoute(name: "抖音", icon: "music.note.list", geosite: nil,
                 domains: ["douyin.com", "douyinvod.com", "amemv.com", "snssdk.com", "bytecdn.cn", "zijieapi.com"]),
    ServiceRoute(name: "BiliBili", icon: "play.tv.fill", geosite: "bilibili", domains: []),
    ServiceRoute(name: "Netflix", icon: "film.fill", geosite: "netflix", domains: []),
    ServiceRoute(name: "Disney+", icon: "play.tv.fill", geosite: "disney", domains: []),
    ServiceRoute(name: "Spotify", icon: "headphones", geosite: "spotify", domains: []),
    ServiceRoute(name: "GitHub", icon: "chevron.left.forwardslash.chevron.right", geosite: "github", domains: []),
    ServiceRoute(name: "Google", icon: "magnifyingglass", geosite: "google", domains: []),
    ServiceRoute(name: "Gemini", icon: "sparkles", geosite: "google-gemini", domains: []),
    ServiceRoute(name: "ChatGPT / AI", icon: "brain.head.profile", geosite: nil,
                 domains: ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "anthropic.com", "claude.ai"]),
    ServiceRoute(name: "Apple", icon: "apple.logo", geosite: "apple", domains: []),
    ServiceRoute(name: "Microsoft", icon: "square.grid.2x2.fill", geosite: "microsoft", domains: []),
    ServiceRoute(name: "Steam", icon: "gamecontroller.fill", geosite: "steam", domains: []),
    ServiceRoute(name: "国内站点", icon: "house.fill", geosite: "cn", domains: []),
  ]

  /// Current outbound for a service, from the first matching rule.
  /// nil means no dedicated rule: traffic follows the rest of the
  /// rule list / final.
  func serviceOutbound(_ service: ServiceRoute) -> String? {
    for rule in profile?.rules ?? [] {
      if let geosite = service.geosite,
        rule.geosite?.lowercased() == geosite { return rule.outbound }
      if !service.domains.isEmpty,
        let suffixes = rule.domain_suffix,
        !Set(suffixes).isDisjoint(with: service.domains) {
        return rule.outbound
      }
    }
    return nil
  }

  /// Point a service at a group/node/direct/block, or clear it
  /// (outbound nil = follow default). Old rules for the same
  /// service are removed and the new one goes to the top so it
  /// wins over broader rules below. Writes back to YAML through
  /// mutateProfile; reconnect applies it.
  func setServiceRoute(_ service: ServiceRoute, outbound: String?) {
    mutateProfile { doc in
      var rules = doc["rules"] as? [[String: Any]] ?? []
      rules.removeAll { rule in
        if let geosite = service.geosite,
          (rule["geosite"] as? String)?.lowercased() == geosite {
          return true
        }
        if !service.domains.isEmpty,
          let suffixes = rule["domain_suffix"] as? [String],
          !Set(suffixes).isDisjoint(with: service.domains) {
          return true
        }
        return false
      }
      if let outbound {
        var rule: [String: Any] = ["outbound": outbound]
        if let geosite = service.geosite {
          rule["geosite"] = geosite
        } else {
          rule["domain_suffix"] = service.domains
        }
        rules.insert(rule, at: 0)
      }
      doc["rules"] = rules
    }
    syncRulesToYAML()
  }

  // MARK: 节点增删改 (manual form / QR scan, write back to YAML)

  /// Add one node link (form-built or scanned) into the profile,
  /// join it to the Proxy selector, store its meta fields.
  func addProfileNode(link: String, meta: [String: String]) -> Bool {
    var parseError: NSError?
    let json = CoreParseLinks(link, &parseError)
    if let parseError { error = parseError.localizedDescription; return false }
    guard let data = json.data(using: .utf8),
      let parsed = try? JSONDecoder().decode([NodeItem].self, from: data),
      let node = parsed.first
    else { error = "节点链接解析失败"; return false }
    mutateProfile { doc in
      var links = doc["nodes"] as? [String] ?? []
      if !links.contains(link) { links.append(link) }
      doc["nodes"] = links
      // Tag follows the core dedupe rule over the final node list.
      var seenTags: Set<String> = ["direct", "block"]
      var tag = node.name
      for (existing, parsed) in zip(links, parsedNodes(links)) {
        var candidate = parsed.name.trimmingCharacters(in: .whitespaces)
        if candidate.isEmpty { candidate = "node" }
        let baseTag = candidate
        var i = 2
        while seenTags.contains(candidate) {
          candidate = "\(baseTag)-\(i)"; i += 1
        }
        seenTags.insert(candidate)
        if existing == link { tag = candidate }
      }
      joinMainGroups(&doc, tag: tag, nodeName: node.name)
      let cleanMeta = meta.filter { !$0.value.isEmpty }
      if !cleanMeta.isEmpty {
        var allMeta = doc["node_meta"] as? [String: [String: String]] ?? [:]
        allMeta[tag] = cleanMeta
        doc["node_meta"] = allMeta
      }
    }
    // Write the node into the user YAML as a real proxy
    // declaration (type: tsubasa included) and join main
    // groups there; profile-only nodes vanished from the
    // Mihomo runtime config.
    var proxy: [String: Any] = [
      "name": node.name, "type": node.protocolName,
      "server": node.server, "port": node.port,
    ]
    if let comps = URLComponents(string: link) {
      let query = Dictionary(
        uniqueKeysWithValues: (comps.queryItems ?? []).map {
          ($0.name, $0.value ?? "")
        })
      if node.protocolName == "tsubasa" {
        proxy["password"] = comps.user ?? ""
        if let obfs = query["obfs"], !obfs.isEmpty {
          proxy["obfs"] = obfs
        }
        if let sni = query["sni"], !sni.isEmpty { proxy["sni"] = sni }
        if let ip = query["ip"], !ip.isEmpty { proxy["ip"] = ip }
      }
    }
    if node.protocolName == "tsubasa" {
      patchYAML(["addProxy": proxy])
    } else {
      // Convert the share link to a real Clash proxy mapping
      // and write it into YAML; profile-only nodes never
      // reach Mihomo (审计 2026-12-29).
      var convError: NSError?
      let proxyJSON = CoreLinkToProxyJSON(link, &convError)
      if convError == nil,
        let data = proxyJSON.data(using: .utf8),
        let mapping = try? JSONSerialization.jsonObject(with: data)
          as? [String: Any] {
        patchYAML(["addProxy": mapping])
      } else if let convError {
        error = "节点已存入内部配置，但写 YAML 失败：\(convError.localizedDescription)"
      }
    }
    selected = profileNodes.first { $0.raw == link } ?? node
    persist()
    error = nil
    return true
  }

  /// Visual add/edit: write a full proxy mapping into YAML
  /// (replace same name) and join main groups.
  func addProxyYAML(_ proxy: [String: Any]) {
    patchYAML(["addProxy": proxy])
  }
  func deleteProfileNode(tag: String) {
    guard let idx = profileNodeTags.firstIndex(of: tag) else { return }
    let raw = profileNodes[idx].raw
    mutateProfile { doc in
      var links = doc["nodes"] as? [String] ?? []
      links.removeAll { $0 == raw }
      doc["nodes"] = links
      var groups = doc["groups"] as? [[String: Any]] ?? []
      for i in groups.indices {
        var members = groups[i]["outbounds"] as? [String] ?? []
        members.removeAll { $0 == tag }
        if members.isEmpty { members = ["direct"] }
        groups[i]["outbounds"] = members
        if (groups[i]["default"] as? String) == tag {
          groups[i]["default"] = members[0]
        }
      }
      doc["groups"] = groups
      var allMeta = doc["node_meta"] as? [String: [String: String]] ?? [:]
      allMeta.removeValue(forKey: tag)
      doc["node_meta"] = allMeta
    }
    patchYAML(["removeProxy": tag])
    if selected?.raw == raw { selected = profileNodes.first }
    persist()
  }

  /// User YAML is authoritative when it declares proxies:
  /// structured edits patch it in place (anchors, comments,
  /// snell/encryption/rule-providers survive) instead of
  /// regenerating YAML from the internal profile, which
  /// dropped every field mao does not model.
  var yamlAuthoritative: Bool { yamlText.contains("proxies:") }

  func patchYAML(_ patch: [String: Any]) {
    guard yamlAuthoritative,
      let data = try? JSONSerialization.data(withJSONObject: patch),
      let json = String(data: data, encoding: .utf8)
    else { return }
    var err: NSError?
    let patched = CorePatchClashYAML(yamlText, json, &err)
    if let err {
      error = "YAML 写入失败: \(err.localizedDescription)"
      return
    }
    if !patched.isEmpty, patched != yamlText {
      yamlText = patched
      UserDefaults.standard.set(patched, forKey: yamlKey)
      if let i = profiles.firstIndex(where: { $0.id == currentProfileID }) {
        profiles[i].text = patched
        persistProfiles()
      }
      writeBackup()
    }
  }

  /// Switch a group's type: select (manual) / url-test /
  /// fallback / load-balance / smart (degraded to url-test by
  /// PrepareMihomo on upstream). Applies on reconnect.
  func setGroupType(groupTag: String, type: String) {
    mutateProfile { doc in
      guard var groups = doc["groups"] as? [[String: Any]] else { return }
      for i in groups.indices
      where (groups[i]["tag"] as? String) == groupTag {
        groups[i]["type"] = type == "select" ? "selector" : "urltest"
      }
      doc["groups"] = groups
    }
    patchYAML(["groupType": ["group": groupTag, "type": type]])
    var types = UserDefaults.standard.dictionary(
      forKey: "groupTypes.v1") as? [String: String] ?? [:]
    types[groupTag] = type
    UserDefaults.standard.set(types, forKey: "groupTypes.v1")
    delayStatus = "\(groupTag) 已切换为 \(type)，重连生效"
  }

  func yamlGroupType(_ group: ProfileDoc.Group) -> String {
    let types = UserDefaults.standard.dictionary(
      forKey: "groupTypes.v1") as? [String: String] ?? [:]
    if let t = types[group.tag] { return t }
    if let live = liveProxies[group.tag]?.type.lowercased(), !live.isEmpty {
      switch live {
      case "selector": return "select"
      case "urltest": return "url-test"
      case "fallback": return "fallback"
      case "loadbalance": return "load-balance"
      case "smart": return "smart"
      default: break
      }
    }
    if let raw = yamlProxyType(group.tag)?.lowercased() {
      switch raw {
      case "select", "url-test", "fallback", "load-balance", "smart":
        return raw
      default: break
      }
    }
    return group.type == "urltest" ? "url-test" : "select"
  }
  func mutateProfile(_ change: (inout [String: Any]) -> Void) {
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
    if yamlAuthoritative { suppressYAMLRegen = true }
    profileText = text
    suppressYAMLRegen = false
    UserDefaults.standard.set(text, forKey: profileKey)
    writeBackup()
    error = nil
  }

  func fetchLogs() {
    // Shared-container log first: it survives a failed start that
    // killed the extension, which is exactly when logs matter.
    if let file = Shared.logFile,
      let text = try? String(contentsOf: file, encoding: .utf8), !text.isEmpty
    {
      logs = String(text.suffix(64_000))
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
          self?.logs = String(text.suffix(64_000))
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
    guard connected, let data = await connectionsData() else { return }
    // Parse large /connections JSON off the main thread to avoid UI jank.
    let parsed: (up: Int64, down: Int64, count: Int)? = await Task.detached(priority: .utility) {
      guard let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        return nil
      }
      let up = (doc["uploadTotal"] as? NSNumber)?.int64Value ?? 0
      let down = (doc["downloadTotal"] as? NSNumber)?.int64Value ?? 0
      let count = (doc["connections"] as? [Any])?.count ?? 0
      return (up, down, count)
    }.value
    guard let parsed else { return }
    let now = Date()
    if let last = lastStatsAt {
      let dt = max(now.timeIntervalSince(last), 0.1)
      let newUp = Int64(Double(max(parsed.up - uploadTotal, 0)) / dt)
      let newDown = Int64(Double(max(parsed.down - downloadTotal, 0)) / dt)
      if uploadSpeed != newUp { uploadSpeed = newUp }
      if downloadSpeed != newDown { downloadSpeed = newDown }
    }
    lastStatsAt = now
    if uploadTotal != parsed.up { uploadTotal = parsed.up }
    if downloadTotal != parsed.down { downloadTotal = parsed.down }
    if connectionCount != parsed.count { connectionCount = parsed.count }
  }

  /// Airports branch on User-Agent: Clash-like UA gets Clash
  /// YAML, a generic CFNetwork UA often gets base64 links, an
  /// HTML notice or 403. Always ask as Clash, check the HTTP
  /// status, and surface failures instead of swallowing them.
  func fetchSubscriptionBody(_ url: URL) async throws -> (body: String, traffic: String) {
    var req = URLRequest(url: url)
    req.setValue("clash-verge-rev/2.4.0", forHTTPHeaderField: "User-Agent")
    req.setValue("text/yaml, text/plain, */*", forHTTPHeaderField: "Accept")
    req.timeoutInterval = 30
    let (data, response) = try await URLSession.shared.data(for: req)
    if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
      throw NSError(domain: "mao.subscription", code: http.statusCode,
        userInfo: [NSLocalizedDescriptionKey:
          "服务器返回 HTTP \(http.statusCode)，链接可能过期或被机场拦截"])
    }
    var body = String(data: data, encoding: .utf8) ?? ""
    if body.isEmpty, !data.isEmpty {
      body = String(data: data, encoding: .isoLatin1) ?? ""
    }
    let traffic = (response as? HTTPURLResponse)?
      .value(forHTTPHeaderField: "subscription-userinfo") ?? ""
    return (Self.decodeSubscriptionBase64(body), traffic)
  }

  /// Wrapped lines / url-safe alphabet / missing padding all
  /// break Data(base64Encoded:) strict mode; normalise first.
  static func decodeSubscriptionBase64(_ body: String) -> String {
    let trimmed = body.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.contains("://") || trimmed.contains("proxies:") { return body }
    var compact = trimmed.filter { !$0.isWhitespace }
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    while compact.count % 4 != 0 { compact += "=" }
    if let decoded = Data(base64Encoded: compact),
      let plain = String(data: decoded, encoding: .utf8), !plain.isEmpty {
      return plain
    }
    return body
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
      let before = nodes.count
      let (body, _) = try await fetchSubscriptionBody(url)
      addLinks(body)
      if error == nil {
        providerStatus = "订阅更新完成：新增 \(max(nodes.count - before, 0)) 个节点，共 \(nodes.count) 个"
      }
    } catch {
      self.error = "订阅更新失败: \(error.localizedDescription)"
      providerStatus = self.error ?? ""
    }
  }

  private func persist(allowEmpty: Bool = false) {
    // Never let an empty in-memory list wipe the saved nodes:
    // that is how a bad decode turned into permanent loss. Only
    // an explicit user delete may clear them (and the backup).
    if !nodes.isEmpty, let data = try? JSONEncoder().encode(nodes) {
      UserDefaults.standard.set(data, forKey: storeKey)
    } else if allowEmpty {
      UserDefaults.standard.removeObject(forKey: storeKey)
      UserDefaults.standard.removeObject(forKey: "backup." + storeKey)
    }
    if let raw = selected?.raw, !raw.isEmpty {
      UserDefaults.standard.set(raw, forKey: selectedKey)
    } else if allowEmpty {
      UserDefaults.standard.removeObject(forKey: selectedKey)
      UserDefaults.standard.removeObject(forKey: "backup." + selectedKey)
    }
    UserDefaults.standard.set(tsubasaEngine, forKey: "engine.tsubasa")
    writeBackup()
  }

  // MARK: 多配置 / 导入 / 资源 / 连接

  func persistProfiles() {
    if !profiles.isEmpty {
      UserDefaults.standard.set(
        try? JSONEncoder().encode(profiles), forKey: "profiles.v1")
    }
    UserDefaults.standard.set(currentProfileID, forKey: "profiles.current")
    writeBackup()
  }

  func saveCurrentAsProfile(name: String) {
    let entry = ProfileEntry(name: name.isEmpty ? (profile?.name ?? "配置") : name,
                             text: yamlText,
                             updatedAt: ISO8601DateFormatter().string(from: Date()))
    profiles.append(entry)
    currentProfileID = entry.id
    persistProfiles()
  }

  private func savedSelectorDefaults() -> [String: String] {
    var map: [String: String] = [:]
    for g in profile?.groups ?? [] where g.type == "selector" {
      if let def = g.default, !def.isEmpty {
        map[g.tag] = def
      }
    }
    return map
  }

  private func mergingSelectorDefaults(_ saved: [String: String], into json: String) -> String {
    guard !saved.isEmpty,
      let data = json.data(using: .utf8),
      var doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      var groups = doc["groups"] as? [[String: Any]]
    else { return json }
    var changed = false
    for i in groups.indices {
      guard (groups[i]["type"] as? String) == "selector",
        let tag = groups[i]["tag"] as? String,
        let prev = saved[tag], !prev.isEmpty
      else { continue }
      let outbounds = groups[i]["outbounds"] as? [String] ?? []
      let expands = (groups[i]["include_all"] as? Bool) == true
        || !(groups[i]["use"] as? [String] ?? []).isEmpty
        || !(groups[i]["filter"] as? String ?? "").isEmpty
      if outbounds.contains(prev) || expands {
        if (groups[i]["default"] as? String) != prev {
          groups[i]["default"] = prev
          changed = true
        }
      }
    }
    guard changed else { return json }
    doc["groups"] = groups
    guard let out = try? JSONSerialization.data(
        withJSONObject: doc, options: [.prettyPrinted, .sortedKeys]),
      let text = String(data: out, encoding: .utf8)
    else { return json }
    return text
  }

  func switchProfile(_ entry: ProfileEntry) {
    // Keep the outgoing edits in its entry first.
    if let i = profiles.firstIndex(where: { $0.id == currentProfileID }) {
      profiles[i].text = yamlText
    }
    guard validateConfigText(entry.text) else { return }
    currentProfileID = entry.id
    let trimmed = entry.text.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("{") {
      // Legacy JSON entry: load it, YAML regenerates from it.
      profileText = entry.text
      UserDefaults.standard.set(profileText, forKey: profileKey)
    } else {
      var err: NSError?
      let prevDefaults = savedSelectorDefaults()
      let converted = CoreConvertClashYAML(trimmed, &err)
      if let err { error = "Clash YAML 转换失败: \(err.localizedDescription)"; return }
      let merged = mergingSelectorDefaults(prevDefaults, into: converted)
      setProfilePreservingYAML(merged, yaml: entry.text)
    }
    if let first = profileNodes.first { selected = first; persist() }
    persistProfiles()
    error = nil
    Task { await fetchProviders() }
  }

  func deleteProfile(_ entry: ProfileEntry) {
    let wasCurrent = entry.id == currentProfileID
    profiles.removeAll { $0.id == entry.id }
    if wasCurrent, let next = profiles.first {
      switchProfile(next)
    }
    if profiles.isEmpty {
      UserDefaults.standard.removeObject(forKey: "profiles.v1")
      UserDefaults.standard.removeObject(forKey: "backup.profiles.v1")
    }
    persistProfiles()
  }

  /// Empty starter config (one direct node so it compiles) the
  /// user then fills via visual editor / add-proxy form.
  func createEmptyProfile(name: String) {
    let yaml = """
      mode: rule
      dns:
        enable: true
        enhanced-mode: fake-ip
        fake-ip-range: 198.18.0.0/15
        fake-ip-filter: ["+.lan", "geosite:private"]
        default-nameserver: [223.5.5.5, 119.29.29.29]
        nameserver: ["https://223.5.5.5/dns-query"]
        fallback: ["https://1.1.1.1/dns-query"]
        proxy-server-nameserver: [223.5.5.5]
      proxies:
        - {name: DIRECT-A, type: direct}
      proxy-groups:
        - {name: Proxy, type: select, proxies: [DIRECT-A, DIRECT]}
      rules:
        - GEOSITE,CN,DIRECT
        - GEOIP,CN,DIRECT
        - MATCH,Proxy
      """
    _ = importAny(yaml, name: name.isEmpty ? "空配置" : name)
  }

  func duplicateProfile(_ entry: ProfileEntry) {
    var copy = entry
    copy.id = UUID().uuidString
    copy.name = entry.name + " 副本"
    copy.updatedAt = ISO8601DateFormatter().string(from: Date())
    profiles.append(copy)
    persistProfiles()
  }

  func renameProfile(_ entry: ProfileEntry, name: String) {
    guard let i = profiles.firstIndex(where: { $0.id == entry.id }),
      !name.isEmpty
    else { return }
    profiles[i].name = name
    profiles[i].updatedAt = ISO8601DateFormatter().string(from: Date())
    persistProfiles()
  }

  /// Import a config from a subscription/config URL.
  func importFromURL(_ urlText: String, name: String) async -> String {
    let trimmed = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let url = URL(string: trimmed), url.scheme?.hasPrefix("http") == true
    else { return "URL 无效" }
    do {
      let (body, _) = try await fetchSubscriptionBody(url)
      if body.contains("proxies:") || body.trimmingCharacters(in: .whitespaces).hasPrefix("{") {
        return importAny(body, name: name.isEmpty ? (url.host ?? "订阅配置") : name,
                         sourceURL: trimmed)
      }
      // Plain link subscription: merge nodes into current config.
      var added = 0
      for line in body.split(separator: "\n") {
        let link = line.trimmingCharacters(in: .whitespaces)
        if link.contains("://"), addProfileNode(link: link, meta: [:]) {
          added += 1
        }
      }
      return added > 0 ? "订阅节点已合并 \(added) 个，配置节点共 \(profileNodes.count) 个" : "订阅里没有支持的节点（响应 \(body.count) 字符）"
    } catch {
      return "下载失败: \(error.localizedDescription)"
    }
  }

  /// Re-download a subscription config in place, keeping its slot.
  func updateProfile(_ entry: ProfileEntry) async -> String {
    guard let source = entry.sourceURL, let url = URL(string: source)
    else { return "这个配置没有订阅链接" }
    do {
      let (body, _) = try await fetchSubscriptionBody(url)
      guard body.contains("proxies:") else {
        return "订阅内容不是 Clash YAML（响应 \(body.count) 字符）"
      }
      if let i = profiles.firstIndex(where: { $0.id == entry.id }) {
        profiles[i].text = body
        profiles[i].updatedAt = ISO8601DateFormatter().string(from: Date())
        persistProfiles()
        if entry.id == currentProfileID {
          switchProfile(profiles[i])
        }
      }
      return "已更新 \(entry.name)"
    } catch {
      return "更新失败: \(error.localizedDescription)"
    }
  }

  /// Import Clash YAML or mao profile JSON (file or pasted text).
  /// Clash YAML goes through the Go converter; skipped entries are
  /// reported, not hidden.
  func importAny(_ text: String, name: String, sourceURL: String? = nil) -> String {
    guard validateConfigText(text) else {
      return error ?? "配置校验失败，未导入"
    }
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
    if let err, !text.contains("proxies:") {
      return "配置校验失败: \(err.localizedDescription)"
    }
    let prevDefaults = savedSelectorDefaults()
    let mergedJSON = mergingSelectorDefaults(prevDefaults, into: profileJSON)
    if trimmed.hasPrefix("{") {
      profileText = mergedJSON
      UserDefaults.standard.set(profileText, forKey: profileKey)
    } else {
      setProfilePreservingYAML(mergedJSON, yaml: text)
    }
    let entry = ProfileEntry(
      name: name.isEmpty ? (profile?.name ?? "导入配置") : name,
      text: yamlText,
      updatedAt: ISO8601DateFormatter().string(from: Date()),
      sourceURL: sourceURL)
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
  /// Add an airport subscription as a Clash proxy-provider:
  /// writes proxy-providers + a Proxy selector using it + region
  /// url-test groups (filter regex on node names) into the
  /// profile, then fetches nodes into those groups.
  func addAirportProvider(name: String, url: String) {
    let provider = name.isEmpty ? "Airport1" : name
    mutateProfile { doc in
      var subs = doc["subscriptions"] as? [String] ?? []
      subs.removeAll { $0.hasPrefix(provider + "=") }
      subs.append("\(provider)=\(url)|3600")
      doc["subscriptions"] = subs
      var groups = doc["groups"] as? [[String: Any]] ?? []
      func ensure(_ group: [String: Any]) {
        if let i = groups.firstIndex(where: { ($0["tag"] as? String) == (group["tag"] as? String) }) {
          var use = groups[i]["use"] as? [String] ?? []
          if !use.contains(provider) { use.append(provider) }
          groups[i]["use"] = use
          if groups[i]["filter"] == nil { groups[i]["filter"] = group["filter"] }
        } else {
          groups.append(group)
        }
      }
      ensure(["tag": "Proxy", "type": "selector", "outbounds": ["direct"],
              "default": "direct", "use": [provider]])
      // Region groups; each filter is plain Clash YAML, editable
      // in the config file (proxy-groups -> filter) afterwards.
      for (tag, filter) in [("HK 香港", "(?i)香港|HK|Hong ?Kong"),
                            ("JP 日本", "(?i)日本|JP|Japan|东京|大阪"),
                            ("US 美国", "(?i)美国|US|USA|洛杉矶|纽约|西雅图|圣何塞|芝加哥"),
                            ("SG 新加坡", "(?i)新加坡|SG|Singapore|狮城"),
                            ("KR 韩国", "(?i)韩国|KR|Korea|首尔"),
                            ("DE 德国", "(?i)德国|DE|Germany|法兰克福|柏林"),
                            ("UK 英国", "(?i)英国|UK|GB|United Kingdom|伦敦")] {
        ensure(["tag": tag, "type": "urltest", "outbounds": [String](),
                "use": [provider], "filter": filter,
                "url": "https://www.gstatic.com/generate_204", "interval": "300s"])
      }
      doc["groups"] = groups
    }
    // Also declare it in authoritative YAML so Mihomo itself
    // pulls the airport (profile-only providers never reach
    // the kernel).
    patchYAML(["proxyProviders": [provider: [
      "type": "http", "url": url, "interval": 3600,
      "path": "./providers/\(provider).yaml",
      "health-check": ["enable": true,
                       "url": "https://www.gstatic.com/generate_204",
                       "interval": 300],
    ]]])
    startProviderSchedule()
    // Caller fetches and shows the result count/status.
  }

  private var providerFetchInProgress = false
  @discardableResult
  func fetchProviders() async -> String {
    if providerFetchInProgress { return providerStatus }
    providerFetchInProgress = true
    defer { providerFetchInProgress = false }
    guard let subs = profile?.subscriptions, !subs.isEmpty else {
      providerStatus = "还没有机场订阅"
      return providerStatus
    }
    var notes: [String] = []
    for sub in subs {
      let parts = sub.split(separator: "=", maxSplits: 1).map(String.init)
      guard parts.count == 2 else { continue }
      let name = parts[0]
      let urlText = String(parts[1].split(separator: "|").first ?? "")
      guard let url = URL(string: urlText), url.scheme?.hasPrefix("http") == true else {
        notes.append("\(name)：链接无效")
        continue
      }
      do {
        let before = profileNodes.count
        let (body, _) = try await fetchSubscriptionBody(url)
        var err: NSError?
        let merged = CoreMergeProviderNodes(profileText, name, body, &err)
        if let err {
          notes.append("\(name)：拉取成功（\(body.count) 字符）但解析失败 \(err.localizedDescription)")
          continue
        }
        if !merged.isEmpty, merged != profileText {
          suppressYAMLRegen = true
          profileText = merged
          suppressYAMLRegen = false
          UserDefaults.standard.set(merged, forKey: profileKey)
          writeBackup()
        }
        let regions = (profile?.groups ?? [])
          .filter { $0.type == "urltest" }
          .map { "\($0.tag) \($0.outbounds.count)" }
          .joined(separator: "、")
        notes.append(
          "\(name)：新增 \(max(profileNodes.count - before, 0)) 个，配置节点共 \(profileNodes.count) 个"
            + (regions.isEmpty ? "" : "；地区组 \(regions)"))
      } catch {
        notes.append("\(name)：拉取失败 \(error.localizedDescription)")
      }
    }
    providerStatus = notes.joined(separator: "\n")
    if notes.contains(where: { $0.contains("失败") || $0.contains("无效") }) {
      error = providerStatus
    }
    return providerStatus
  }
  private func startProviderSchedule() {
    providerTimer?.invalidate()
    // Shortest provider interval from the config, floor 5 minutes,
    // default hourly. App-process timer; iOS may defer in background.
    var interval: TimeInterval = 3600
    for sub in profile?.subscriptions ?? [] {
      let fields = sub.split(separator: "|").map(String.init)
      if fields.count > 1, let secs = TimeInterval(fields[1]), secs > 0 {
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
      let (body, traffic) = try await fetchSubscriptionBody(url)
      var message = ""
      if body.contains("proxies:") {
        message = importAny(body, name: item.name)
      } else {
        addLinks(body)
        message = error ?? "节点已合并"
      }
      let nodeTotal = nodes.count + profileNodes.count
      if let i = FeatureStore.shared.resources.firstIndex(where: { $0.id == item.id }) {
        FeatureStore.shared.resources[i].updatedAt =
          ISO8601DateFormatter().string(from: Date())
        FeatureStore.shared.resources[i].traffic = traffic
        FeatureStore.shared.resources[i].nodeCount = nodeTotal
        FeatureStore.shared.save()
      }
      return message
    } catch {
      return "更新失败: \(error.localizedDescription)"
    }
  }

  /// One live connection from the clash API, structured for
  /// capture rows and traffic aggregation.
  struct ConnItem: Sendable {
    var id: String
    var host: String
    var port: String
    var chains: [String]
    var network: String
    var upload: Int64
    var download: Int64
    var row: String {
      "\(host):\(port)  \(chains.joined(separator: " → "))  ↑\(upload) ↓\(download)"
    }
    /// Policy for grouping: first chain entry is the matched
    /// outbound/group in sing-box clash output.
    var policy: String { chains.first ?? "?" }
  }

  /// Raw clash /connections JSON via provider message: the API
  /// lives in the extension, app->127.0.0.1:9090 is unreliable.
  private func connectionsData() async -> Data? {
    guard connected,
      let session = manager?.connection as? NETunnelProviderSession,
      let request = try? JSONEncoder().encode(TunnelRequest(op: "connections"))
    else { return nil }
    return await withCheckedContinuation { continuation in
      let lock = NSLock()
      var resumed = false
      func resumeOnce(_ value: Data?) {
        lock.lock()
        defer { lock.unlock() }
        if !resumed {
          resumed = true
          continuation.resume(returning: value)
        }
      }
      do {
        try session.sendProviderMessage(request) { reply in
          resumeOnce(reply)
        }
      } catch {
        resumeOnce(nil)
        return
      }
      DispatchQueue.global().asyncAfter(deadline: .now() + 6) {
        resumeOnce(nil)
      }
    }
  }

  func fetchConnectionItems() async -> [ConnItem] {
    guard let data = await connectionsData() else { return [] }
    // Parse off the main actor: a busy tunnel returns hundreds
    // of connections and JSONSerialization on @MainActor was a
    // visible hitch every poll. Cap keeps memory bounded.
    return await Task.detached(priority: .utility) {
      guard let doc = (try? JSONSerialization.jsonObject(with: data))
          as? [String: Any],
        let conns = doc["connections"] as? [[String: Any]]
      else { return [ConnItem]() }
      return conns.prefix(1000).map { conn in
      let meta = conn["metadata"] as? [String: Any] ?? [:]
      return ConnItem(
        id: (conn["id"] as? String) ?? UUID().uuidString,
        host: (meta["host"] as? String)
          ?? (meta["destinationIP"] as? String) ?? "?",
        port: (meta["destinationPort"] as? String) ?? "",
        chains: (conn["chains"] as? [String]) ?? [],
        network: (meta["network"] as? String) ?? "",
        upload: (conn["upload"] as? NSNumber)?.int64Value ?? 0,
        download: (conn["download"] as? NSNumber)?.int64Value ?? 0)
      }
    }.value
  }

  /// Per-node traffic/speed for the long-press card preview:
  /// sum live connections whose chain passes through the node,
  /// sample twice 1 s apart for current speed, and keep a
  /// persisted per-node max speed.
  struct NodeStats {
    var upload: Int64 = 0
    var download: Int64 = 0
    var connections: Int = 0
    var speed: Int64 = 0
    var maxSpeed: Int64 = 0
  }

  func nodeStats(member: String) async -> NodeStats {
    func totals(_ items: [ConnItem]) -> (Int64, Int64, Int) {
      var up: Int64 = 0
      var down: Int64 = 0
      var count = 0
      for item in items where item.chains.contains(member) {
        up += item.upload
        down += item.download
        count += 1
      }
      return (up, down, count)
    }
    let first = totals(await fetchConnectionItems())
    var stats = NodeStats(
      upload: first.0, download: first.1, connections: first.2)
    if connected {
      try? await Task.sleep(nanoseconds: 1_000_000_000)
      let second = totals(await fetchConnectionItems())
      stats.upload = second.0
      stats.download = second.1
      stats.connections = second.2
      stats.speed = max(
        0, (second.0 - first.0) + (second.1 - first.1))
    }
    var maxMap = UserDefaults.standard.dictionary(
      forKey: "node.maxSpeed") as? [String: Int] ?? [:]
    if stats.speed > Int64(maxMap[member] ?? 0) {
      maxMap[member] = Int(stats.speed)
      UserDefaults.standard.set(maxMap, forKey: "node.maxSpeed")
    }
    stats.maxSpeed = Int64(maxMap[member] ?? 0)
    return stats
  }

  /// 编辑策略: set exactly which selector groups contain this
  /// member (profile groups; live kernel follows on reconnect,
  /// selector default saved separately).
  func setMemberGroups(member: String, groupTags: Set<String>) {
    mutateProfile { doc in
      guard var groups = doc["groups"] as? [[String: Any]] else { return }
      for i in groups.indices {
        if (groups[i]["type"] as? String) != "selector" { continue }
        let tag = groups[i]["tag"] as? String ?? ""
        var members = groups[i]["outbounds"] as? [String] ?? []
        if groupTags.contains(tag) {
          if !members.contains(member) { members.append(member) }
        } else {
          members.removeAll { $0 == member }
        }
        groups[i]["outbounds"] = members
      }
      doc["groups"] = groups
    }
    patchYAML(["groupMembers": [
      "member": member, "groups": Array(groupTags)]])
  }

  /// One recorded DNS result from the mihomo kernel
  /// (0002-dns-records patch): responding server, path,
  /// elapsed and expiry are real, recorded at resolve time.
  struct DNSRecordItem: Identifiable, Decodable {
    var domain: String
    var qtype: String
    var server: String
    var path: String
    var answers: [String]
    var ips: [String]
    var elapsedMs: Int64
    var at: Int64
    var expireAt: Int64
    var rcode: String
    var cached: Bool
    var id: String { domain + "|" + qtype + "|" + server }
  }

  func fetchDNSRecords() async -> (items: [DNSRecordItem], message: String) {
    guard connected else {
      return ([], "未连接：连接后这里显示内核实际解析记录")
    }
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "dnsRecords"))
    else { return ([], "隧道会话不可用") }
    let reply: Data? = await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { cont.resume(returning: $0) }
      } catch {
        cont.resume(returning: nil)
      }
    }
    guard let reply,
      let items = try? JSONDecoder().decode([DNSRecordItem].self, from: reply)
    else { return ([], "扩展没有返回 DNS 记录（旧版扩展？重连后再看）") }
    if items.isEmpty {
      return ([], "暂无记录：打开几个网页/App 产生解析后再刷新")
    }
    return (items, "共 \(items.count) 条")
  }

  func clearDNSRecords() {
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "dnsClear"))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
  }

  /// One recent request from the mihomo kernel history
  /// (0003-request-history patch): recorded at Join, stamped
  /// completed/blocked at Leave, speeds from total deltas.
  struct RequestItem: Identifiable, Decodable {
    var seq: Int64
    var id: String
    var host: String
    var port: Int
    var network: String
    var type: String
    var chains: [String]
    var rule: String
    var rulePayload: String
    var country: String
    var srcIP: String
    var dstIP: String
    var upload: Int64
    var download: Int64
    var upSpeed: Int64
    var downSpeed: Int64
    var status: String
    var start: Int64
    var end: Int64
    var policy: String { chains.last ?? "DIRECT" }
    var protoLabel: String {
      if network.lowercased() == "udp" {
        return port == 443 ? "QUIC" : "UDP"
      }
      if port == 443 { return "HTTPS" }
      if port == 80 { return "HTTP" }
      return "TCP"
    }
  }

  func fetchRequestHistory() async -> (items: [RequestItem], message: String) {
    guard connected else {
      return ([], "未连接：连接后这里自动记录最近请求")
    }
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "requestHistory"))
    else { return ([], "隧道会话不可用") }
    let reply: Data? = await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { cont.resume(returning: $0) }
      } catch {
        cont.resume(returning: nil)
      }
    }
    guard let reply,
      let items = try? JSONDecoder().decode([RequestItem].self, from: reply)
    else { return ([], connectedEngine == "singbox"
        ? "当前是 sing-box 回退引擎，不记录最近请求；切回 Mihomo 后有记录"
        : "扩展没有返回请求记录，重连后再看") }
    if items.isEmpty {
      return ([], "暂无记录：打开几个网页/App 产生流量后再看")
    }
    return (items, "")
  }

  /// Live MitM server counters from inside the extension (op=mitmStats).
  func fetchMitMStats() async -> [String: Any]? {
    guard let session = manager?.connection as? NETunnelProviderSession,
      connected,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "mitmStats"))
    else { return nil }
    return await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { reply in
          guard let reply,
            let doc = try? JSONSerialization.jsonObject(with: reply)
              as? [String: Any]
          else {
            cont.resume(returning: nil)
            return
          }
          cont.resume(returning: doc)
        }
      } catch {
        cont.resume(returning: nil)
      }
    }
  }

  /// Local decrypted MitM HTTP/HTTPS capture records (op=mitmCaptures).
  func fetchMitMCaptures() async -> [[String: Any]] {
    guard let session = manager?.connection as? NETunnelProviderSession,
      connected,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "mitmCaptures"))
    else { return [] }
    return await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(data) { reply in
          guard let reply,
            let list = try? JSONSerialization.jsonObject(with: reply)
              as? [[String: Any]]
          else {
            cont.resume(returning: [])
            return
          }
          cont.resume(returning: list)
        }
      } catch {
        cont.resume(returning: [])
      }
    }
  }

  /// Clear local in-memory MitM capture records (op=clearMitmCaptures).
  func clearMitMCaptures() {
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "clearMitmCaptures"))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
  }

  func clearRequestHistory() {
    guard let session = manager?.connection as? NETunnelProviderSession,
      let data = try? JSONEncoder().encode(TunnelRequest(op: "requestClear"))
    else { return }
    try? session.sendProviderMessage(data) { _ in }
  }

  func fetchConnections() async -> (rows: [String], message: String) {
    guard connected else {
      return ([], "先连接节点再看连接列表")
    }
    let items = await fetchConnectionItems()
    if items.isEmpty {
      return ([], "暂无活动连接（或先连接节点）")
    }
    return (items.map(\.row), "共 \(items.count) 条")
  }

  func setOnDemand(enabled: Bool, ssids: String) {
    onDemandEnabled = enabled
    onDemandSSIDs = ssids
    UserDefaults.standard.set(enabled, forKey: "ondemand.enabled")
    UserDefaults.standard.set(ssids, forKey: "ondemand.ssids")
    Task { await applyOnDemand() }
  }

  func updateOnDemand() {
    UserDefaults.standard.set(onDemandEnabled, forKey: "ondemand.enabled")
    UserDefaults.standard.set(keepRunning, forKey: "ondemand.keepRunning")
    UserDefaults.standard.set(onDemandWiFi, forKey: "ondemand.wifi")
    UserDefaults.standard.set(onDemandCellular, forKey: "ondemand.cellular")
    UserDefaults.standard.set(excludedSSIDs, forKey: "ondemand.excludedSSIDs")
    Task { await applyOnDemand() }
  }

  /// Real NEOnDemandRules, evaluated top-down by the system:
  /// excluded SSIDs disconnect first, then Wi-Fi/cellular connect
  /// per their toggles; keepRunning adds an any-interface connect
  /// rule (always back on) and clears disconnectOnSleep.
  func applyOnDemand() async {
    guard let manager else { return }
    let active = onDemandEnabled || keepRunning
    manager.isOnDemandEnabled = active
    if active {
      var rules: [NEOnDemandRule] = []
      let excluded = excludedSSIDs
        .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
      if onDemandWiFi, !excluded.isEmpty {
        let disconnect = NEOnDemandRuleDisconnect()
        disconnect.interfaceTypeMatch = .wiFi
        disconnect.ssidMatch = excluded
        rules.append(disconnect)
      }
      if onDemandWiFi {
        let wifi = NEOnDemandRuleConnect()
        wifi.interfaceTypeMatch = .wiFi
        rules.append(wifi)
      }
      if onDemandCellular {
        let cellular = NEOnDemandRuleConnect()
        cellular.interfaceTypeMatch = .cellular
        rules.append(cellular)
      }
      if keepRunning {
        let always = NEOnDemandRuleConnect()
        always.interfaceTypeMatch = .any
        rules.append(always)
      }
      manager.onDemandRules = rules
    } else {
      manager.onDemandRules = nil
    }
    if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
      proto.disconnectOnSleep = !keepRunning
    }
    try? await manager.saveToPreferences()
  }

  func setExternalAccess(_ on: Bool) {
    externalAccess = on
    UserDefaults.standard.set(on, forKey: "external.access")
    mutateProfile { $0["external_access"] = on }
  }


  func start() async {
    guard !startInProgress else { return }
    guard displayNode != nil else {
      error = "连接失败: 没有可用节点，先导入配置文件"
      return
    }
    let selected = displayNode!
    startInProgress = true
    defer { startInProgress = false }
    error = nil
    var engine = ""
    var config = ""
    var keys = ""
    var ruleSetsManifest = "{}"
    var tsubasaConfigs = "{}"
    var tsubasaKeys = "{}"
    var tsubasaInitial = ""
    var mitmRuntime = ""
    if willUseMihomo {
      // Mihomo kernel, YAML native: proxies (type: tsubasa
      // included), groups, providers and rule-providers go to
      // the kernel untouched. The extension injects tun + fd
      // via CorePrepareMihomo; here we only derive tsubasa keys
      // (64 MiB derivation belongs in the app process).
      // 临时规则 inject into the runtime YAML copy only (never
      // persisted): prepended so they win, engine stays Mihomo.
      var effectiveYAML = yamlText
      let overridesJSON = FeatureStore.shared.enabledOverridesJSON
      if overridesJSON != "[]" {
        var ovErr: NSError?
        let merged = CoreApplyMihomoOverrides(effectiveYAML, overridesJSON, &ovErr)
        if let ovErr {
          error = "覆写合并失败: \(ovErr.localizedDescription)"
          return
        }
        if !merged.isEmpty { effectiveYAML = merged }
      }
      // Prepend order: temp rules > ad whitelist > ad block >
      // module rules > user rules. Runtime copy only.
      var lines: [String] = []
      lines += FeatureStore.shared.activeTempRules.map { rule in
        let target = rule.outbound == "direct" ? "DIRECT"
          : (rule.outbound == "block" ? "REJECT" : rule.outbound)
        return "\(rule.kind),\(rule.value),\(target)"
      }
      if FeatureStore.shared.adBlockOn {
        lines += FeatureStore.shared.adWhitelist.map {
          "DOMAIN-SUFFIX,\($0),DIRECT"
        }
        // category-ads-all via Prepare's GEOSITE->.mrs rewrite
        // (async provider load: download failure never blocks
        // start), plus local suffix fallback.
        lines.append("GEOSITE,category-ads-all,REJECT")
        for suffix in ["doubleclick.net", "googlesyndication.com",
                       "googleadservices.com", "adservice.google.com",
                       "ads.yahoo.com", "advertising.com",
                       "adnxs.com", "criteo.com", "taboola.com",
                       "outbrain.com", "scorecardresearch.com",
                       "amazon-adsystem.com"] {
          lines.append("DOMAIN-SUFFIX,\(suffix),REJECT")
        }
      }
      lines += FeatureStore.shared.enabledModuleRules
      if !lines.isEmpty {
        if let data = try? JSONSerialization.data(
             withJSONObject: ["prependRules": lines]),
          let json = String(data: data, encoding: .utf8) {
          var patchErr: NSError?
          let patched = CorePatchClashYAML(effectiveYAML, json, &patchErr)
          if patchErr == nil, !patched.isEmpty { effectiveYAML = patched }
        }
      }
      let geoURL = (UserDefaults.standard.string(forKey: "geoip.customURL") ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
      let geoAuto = UserDefaults.standard.bool(forKey: "geoip.autoUpdate")
      if !geoURL.isEmpty || geoAuto {
        var geoError: NSError?
        let withGeo = CoreApplyMihomoGeoIP(effectiveYAML, geoURL, geoAuto, &geoError)
        if geoError == nil && !withGeo.isEmpty {
          effectiveYAML = withGeo
        }
      }
      var prepError: NSError?
      let prepared = CorePrepareMihomo(effectiveYAML, 0, &prepError)
      if let prepError {
        error = prepError.localizedDescription
        return
      }
      engine = "mihomo"
      // Hand the extension the PREPARED runtime YAML (marker
      // first line): it only injects the packetFlow fd via
      // CoreInjectTunFD instead of re-running full prepare
      // in the extension, where a stall left 连接中 with
      // only "start engine=mihomo" logged (真机 2026-12-29).
      config = effectiveYAML
      if let data = prepared.data(using: .utf8),
        let made = try? JSONDecoder().decode([String: String].self, from: data)
      {
        if let runtime = made["yaml"], !runtime.isEmpty {
          var finalRuntime = runtime
          if FeatureStore.shared.mitmReady {
            let section = FeatureStore.shared.mitmProfileSection
            if let sd = try? JSONSerialization.data(withJSONObject: section),
              let sj = String(data: sd, encoding: .utf8)
            {
              var mitmErr: NSError?
              let patched = CoreApplyMihomoMitM(runtime, sj, &mitmErr)
              if let mitmErr {
                error = "MitM 规则注入失败: \(mitmErr.localizedDescription)"
                return
              }
              if !patched.isEmpty {
                finalRuntime = patched
                mitmRuntime = FeatureStore.shared.mitmRuntimeJSON(upstreamPort: 18082)
                if mitmRuntime.isEmpty {
                  error = "MitM 运行配置生成失败（JSON 序列化为空）"
                  return
                }
              }
            }
          }
          config = "# mao-prepared\n" + finalRuntime
        }
        // Nodes the kernel cannot parse (e.g. Snell v4) are
        // dropped by Prepare so one bad node cannot fail the
        // whole startup; tell the user which ones.
        if let dropped = made["dropped"], !dropped.isEmpty {
          validationWarning = "内核不支持已剔除节点: \(dropped)"
        }
        if let tomlJSON = made["tsubasa"],
        let tomlData = tomlJSON.data(using: .utf8),
        let map = try? JSONDecoder().decode([String: String].self, from: tomlData),
        !map.isEmpty
      {
        var derived: [String: String] = [:]
        for (name, toml) in map {
          var kErr: NSError?
          let k = CoreDeriveKeys(toml, &kErr)
          if kErr == nil { derived[name] = k }
        }
        if let kd = try? JSONEncoder().encode(derived),
          let ks = String(data: kd, encoding: .utf8)
        { tsubasaKeys = ks }
        }
      }
    } else if useSingBoxEngine {
      // Clash-style profile path: groups + rules + DNS. Engine
      // follows explicit choice, not a stale tsubasa selection.
      ensureProfile()
      if (profile?.nodes ?? []).isEmpty { regenerateProfile() }
      var effectiveProfile = profileText
      let overridesJSON = FeatureStore.shared.enabledOverridesJSON
      if overridesJSON != "[]" {
        var oErr: NSError?
        let merged = CoreApplyOverrides(profileText, overridesJSON, &oErr)
        if oErr == nil, !merged.isEmpty { effectiveProfile = merged }
      }
      // 临时规则: live temp rules go to the very front so they
      // win over profile rules; expired ones are pruned by the
      // store and never reach the config.
      let tempRules = FeatureStore.shared.activeTempRules
      if !tempRules.isEmpty,
        let data = effectiveProfile.data(using: .utf8),
        var doc = (try? JSONSerialization.jsonObject(with: data))
          as? [String: Any]
      {
        let injected = tempRules.compactMap {
          Self.ruleDict(kind: $0.kind, value: $0.value,
                        outbound: $0.outbound)
        }
        let existing = doc["rules"] as? [[String: Any]] ?? []
        doc["rules"] = injected + existing
        if let merged = try? JSONSerialization.data(withJSONObject: doc),
          let text = String(data: merged, encoding: .utf8)
        {
          effectiveProfile = text
        }
      }
      // MitM: inject the section so BuildProfile compiles the
      // intercept route rules + loopback upstream inbound. Only
      // when the master switch is on, a CA exists and hostnames
      // are listed; otherwise traffic is never redirected to a
      // server that is not running.
      let mitmReady = FeatureStore.shared.mitmReady
      if !mitmReady,
        let data = effectiveProfile.data(using: .utf8),
        var doc = (try? JSONSerialization.jsonObject(with: data))
          as? [String: Any], doc["mitm"] != nil
      {
        // A mitm section carried in the config must not compile
        // intercept rules when no CA/hostnames are ready in the
        // app: the extension server would not be running and
        // listed hosts would black-hole.
        doc.removeValue(forKey: "mitm")
        if let merged = try? JSONSerialization.data(withJSONObject: doc),
          let text = String(data: merged, encoding: .utf8)
        {
          effectiveProfile = text
        }
      }
      if mitmReady,
        let data = effectiveProfile.data(using: .utf8),
        var doc = (try? JSONSerialization.jsonObject(with: data))
          as? [String: Any]
      {
        doc["mitm"] = FeatureStore.shared.mitmProfileSection
        if let merged = try? JSONSerialization.data(withJSONObject: doc),
          let text = String(data: merged, encoding: .utf8)
        {
          effectiveProfile = text
        }
      }
      var err: NSError?
      let json = CoreBuildProfile(effectiveProfile, &err)
      if let err { error = err.localizedDescription; return }
      guard let data = json.data(using: .utf8),
        let made = try? JSONDecoder().decode([String: String].self, from: data),
        let e = made["engine"], let c = made["config"]
      else { error = "配置生成失败"; return }
      engine = e; config = c
      if mitmReady, let upstream = Int(made["mitmUpstream"] ?? "") {
        mitmRuntime = FeatureStore.shared.mitmRuntimeJSON(
          upstreamPort: upstream)
      }
      ruleSetsManifest = made["rulesets"] ?? "{}"
      tsubasaConfigs = made["tsubasa"] ?? "{}"
      if let data = tsubasaConfigs.data(using: .utf8),
        let map = try? JSONDecoder().decode([String: String].self, from: data),
        !map.isEmpty
      {
        var derived: [String: String] = [:]
        for (tag, toml) in map {
          var kErr: NSError?
          let k = CoreDeriveKeys(toml, &kErr)
          if kErr == nil { derived[tag] = k }
        }
        if let kd = try? JSONEncoder().encode(derived),
          let ks = String(data: kd, encoding: .utf8)
        { tsubasaKeys = ks }
        // Initial proxy instance: whatever final/PROXY resolves
        // to, by outbound tag (node name may differ after dedupe).
        for startTag in [profile?.final ?? "", "PROXY", "Proxy"] {
          if case .node(let nodeTag, let node) =
            resolveDelayTarget(tag: startTag),
            !node.isSingBox, map[nodeTag] != nil
          {
            tsubasaInitial = nodeTag
            break
          }
        }
        if tsubasaInitial.isEmpty, let node = displayNode,
          !node.isSingBox, let nodeTag = tag(forProfileNode: node),
          map[nodeTag] != nil
        {
          tsubasaInitial = nodeTag
        }
      }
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
    connectedEngine = engine
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = Shared.tunnelBundleID
      proto.serverAddress = selected.server
      // Store large payloads (config YAML/JSON, keys, rulesets, tsubasa maps,
      // and MitM runtime JSON with cached JS scripts) in the App Group container
      // so providerConfiguration stays well under Apple's 512 KB limit.
      proto.providerConfiguration = [
        Shared.engineKey: engine,
        Shared.configKey: Shared.writePayload(config, name: "config.dat"),
        Shared.keysKey: Shared.writePayload(keys, name: "keys.dat"),
        Shared.ruleSetsKey: Shared.writePayload(ruleSetsManifest, name: "rulesets.json"),
        Shared.tsubasaKey: Shared.writePayload(tsubasaConfigs, name: "tsubasa.json"),
        Shared.tsubasaKeysKey: Shared.writePayload(tsubasaKeys, name: "tsubasa-keys.json"),
        Shared.tsubasaInitialKey: tsubasaInitial,
        Shared.mitmKey: Shared.writePayload(mitmRuntime, name: "mitm.json"),
      ]
      proto.disconnectOnSleep = !keepRunning
      manager.protocolConfiguration = proto
      manager.localizedDescription = "mao"
      manager.isEnabled = true
      manager.isOnDemandEnabled = onDemandEnabled || keepRunning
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
      connectCancelled = false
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
      for tick in 0..<60 {
        try await Task.sleep(nanoseconds: 500_000_000)
        refreshStatus()
        if connectCancelled {
          manager.connection.stopVPNTunnel()
          connecting = false
          statusText = "未连接"
          error = nil
          return
        }
        if connected { error = nil; return }
        if connecting { sawConnecting = true }
        // Startup error: disconnect and show it immediately,
        // never sit in 连接中. The extension writes last-error
        // (cleared above before start) and passes the error to
        // its completionHandler; either signal ends the attempt
        // here instead of waiting for the system status or the
        // 30 s poll timeout.
        if let extError = lastExtensionError() {
          manager.connection.stopVPNTunnel()
          connecting = false
          statusText = "未连接"
          error = extError
          fetchLogs()
          return
        }
        // Ignore the initial disconnected before the system picks
        // the request up; only a fall-back after connecting is
        // a failure.
        if manager.connection.status == .disconnected,
          sawConnecting || tick >= 4
        {
          connecting = false
          statusText = "未连接"
          error = "连接失败，工具页看日志"
          fetchLogs()
          return
        }
      }
      if !connected {
        manager.connection.stopVPNTunnel()
        connecting = false
        statusText = "未连接"
        error = lastExtensionError()
          ?? "连接超时（30秒）: \(selected.name)，已自动停止，工具页看日志"
        fetchLogs()
      }
    } catch {
      connecting = false
      refreshStatus()
      self.error = lastExtensionError() ?? error.localizedDescription
    }
  }

  func stop() {
    connectCancelled = true
    manager?.connection.stopVPNTunnel()
    connecting = false
    if !connected { statusText = "未连接" }
    refreshStatus()
    if !connected { connecting = false; statusText = "未连接" }
  }
}

/// One-shot claim for NWConnection callbacks (Features.swift has
/// its own; this one is file-local to the delay test).
private final class DoneFlag: @unchecked Sendable {
  private let lock = NSLock()
  private var claimed = false
  func claim() -> Bool {
    lock.lock(); defer { lock.unlock() }
    if claimed { return false }
    claimed = true
    return true
  }
}
