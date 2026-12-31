import AVFoundation
import Charts
import SwiftUI
import UIKit

// DNS settings / rules list / proxy list / add-proxy form / QR scan /
// speed test. Stash + Clash-Client style: every field edits the
// profile and writes back to the Clash YAML (TunnelModel mutators
// regenerate yamlText), reconnect applies.

// MARK: - Shared list editors

struct StringListEditor: View {
  let title: String
  let placeholder: String
  @Binding var values: [String]
  @State private var draft = ""
  var body: some View {
    Section {
      ForEach(Array(values.enumerated()), id: \.offset) { index, value in
        HStack {
          Text(value).font(.system(.footnote, design: .monospaced))
          Spacer()
          Button(role: .destructive) {
            values.remove(at: index)
          } label: { Image(systemName: "minus.circle.fill") }
          .buttonStyle(.borderless)
        }
      }
      HStack {
        TextField(placeholder, text: $draft)
          .autocapitalization(.none)
          .font(.system(.footnote, design: .monospaced))
        Button("添加") {
          let v = draft.trimmingCharacters(in: .whitespaces)
          if !v.isEmpty { values.append(v); draft = "" }
        }
        .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
      }
    } header: { MaoSectionHeader(title) }
  }
}

struct KeyValueListEditor: View {
  let title: String
  let keyPlaceholder: String
  let valuePlaceholder: String
  @Binding var pairs: [String: [String]]
  @State private var draftKey = ""
  @State private var draftValue = ""
  var body: some View {
    Section {
      ForEach(pairs.keys.sorted(), id: \.self) { key in
        HStack(alignment: .top) {
          VStack(alignment: .leading, spacing: 2) {
            Text(key).font(.system(.footnote, design: .monospaced))
            Text((pairs[key] ?? []).joined(separator: ", "))
              .font(.footnote).foregroundColor(.secondary)
          }
          Spacer()
          Button(role: .destructive) {
            pairs.removeValue(forKey: key)
          } label: { Image(systemName: "minus.circle.fill") }
          .buttonStyle(.borderless)
        }
      }
      TextField(keyPlaceholder, text: $draftKey)
        .autocapitalization(.none)
        .font(.system(.footnote, design: .monospaced))
      HStack {
        TextField(valuePlaceholder, text: $draftValue)
          .autocapitalization(.none)
          .font(.system(.footnote, design: .monospaced))
        Button("添加") {
          let k = draftKey.trimmingCharacters(in: .whitespaces)
          let v = draftValue.trimmingCharacters(in: .whitespaces)
          if !k.isEmpty, !v.isEmpty {
            pairs[k] = v.split(separator: ",")
              .map { $0.trimmingCharacters(in: .whitespaces) }
              .filter { !$0.isEmpty }
            draftKey = ""
            draftValue = ""
          }
        }
        .disabled(draftKey.isEmpty || draftValue.isEmpty)
      }
    } header: { MaoSectionHeader(title) }
  }
}

// MARK: - DNS 设置 (full Clash dns fields)

struct DNSSettingsView: View {
  @ObservedObject var model: TunnelModel
  @State private var loaded = false
  @State private var enable = true
  @State private var enhancedMode = "fake-ip"
  @State private var listen = ""
  @State private var ipv6 = true
  @State private var useHosts = true
  @State private var useSystemHosts = false
  @State private var respectRules = false
  @State private var cnDirect = true
  @State private var skipCertVerify = false
  @State private var userAgent = ""
  @State private var fakeIPRange = "198.18.0.0/15"
  @State private var fakeIPRange6 = "fc00::/18"
  @State private var filterMode = "blacklist"
  @State private var defaultNS: [String] = []
  @State private var nameserver: [String] = []
  @State private var fallback: [String] = []
  @State private var proxyServerNS: [String] = []
  @State private var directNS: [String] = []
  @State private var directFollow = false
  @State private var fakeIPFilter: [String] = []
  @State private var policy: [String: [String]] = [:]
  @State private var hosts: [String: [String]] = [:]
  @State private var ffGeoIP = true
  @State private var ffCode = "CN"
  @State private var ffIPCIDR: [String] = []
  @State private var ffDomain: [String] = []
  @State private var savedNote = ""

  var body: some View {
    Form {
      Section {
        Picker("增强模式 enhanced-mode", selection: $enhancedMode) {
          Text("Fake-IP").tag("fake-ip")
          Text("Redir-Host").tag("redir-host")
        }
        Toggle("IPv6", isOn: $ipv6)
        Toggle("遵守规则 respect-rules", isOn: $respectRules)
        Toggle("跳过证书验证 skip-cert-verify", isOn: $skipCertVerify)
        HStack {
          Text("监听 listen")
          Spacer()
          TextField("0.0.0.0:1053", text: $listen)
            .multilineTextAlignment(.trailing)
            .autocapitalization(.none)
        }
        HStack {
          Text("UA user-agent")
          Spacer()
          TextField("DoH 请求 UA，可空", text: $userAgent)
            .multilineTextAlignment(.trailing)
            .autocapitalization(.none)
        }
        Text("DNS 在隧道内恒启用。遵守规则时 nameserver 连接走代理出站；proxy-server-nameserver 负责解析节点服务器域名防环路。listen 仅写入 YAML 供其他客户端用，iOS 上由隧道劫持 DNS 代替。fake-ip-range 运行时固定 198.18.0.1/16，此处填的值只供导出。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("基本") }
      Section {
        HStack {
          Text("fake-ip-range")
          Spacer()
          TextField("198.18.0.0/15", text: $fakeIPRange)
            .multilineTextAlignment(.trailing).autocapitalization(.none)
        }
        HStack {
          Text("fake-ip-range6")
          Spacer()
          TextField("fc00::/18", text: $fakeIPRange6)
            .multilineTextAlignment(.trailing).autocapitalization(.none)
        }
        Picker("fake-ip-filter-mode", selection: $filterMode) {
          Text("黑名单（列表内真实解析）").tag("blacklist")
          Text("白名单（仅列表内 Fake-IP）").tag("whitelist")
        }
      } header: { MaoSectionHeader("Fake-IP") }
      StringListEditor(title: "default-nameserver（引导解析）",
                       placeholder: "223.5.5.5", values: $defaultNS)
      StringListEditor(title: "nameserver（主解析，国内直连）",
                       placeholder: "https://223.5.5.5/dns-query", values: $nameserver)
      StringListEditor(title: "fallback（国外，经代理）",
                       placeholder: "https://1.1.1.1/dns-query", values: $fallback)
      StringListEditor(title: "proxy-server-nameserver（解析节点域名）",
                       placeholder: "223.5.5.5", values: $proxyServerNS)
      StringListEditor(title: "direct-nameserver（直连域名解析）",
                       placeholder: "https://223.6.6.6/dns-query", values: $directNS)
      Section {
        Toggle("direct-nameserver-follow-policy", isOn: $directFollow)
      }
      KeyValueListEditor(title: "nameserver-policy（域名/GEOSITE 指定解析）",
                         keyPlaceholder: "+.apple.com 或 geosite:cn",
                         valuePlaceholder: "223.5.5.5（逗号分隔多个）",
                         pairs: $policy)
      StringListEditor(title: "fake-ip-filter",
                       placeholder: "+.lan 或 geosite:private", values: $fakeIPFilter)
      Section {
        Toggle("use-hosts", isOn: $useHosts)
        Toggle("use-system-hosts", isOn: $useSystemHosts)
      } header: { MaoSectionHeader("hosts") }
      KeyValueListEditor(title: "hosts 映射",
                         keyPlaceholder: "router.lan",
                         valuePlaceholder: "192.168.1.1",
                         pairs: $hosts)
      Section {
        Text("geoip 双路判定因扩展内存固定关闭；ipcidr/domain 列表真生效，domain 直达 fallback。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("fallback-filter") }
      StringListEditor(title: "fallback-filter ipcidr",
                       placeholder: "240.0.0.0/4", values: $ffIPCIDR)
      StringListEditor(title: "fallback-filter domain",
                       placeholder: "+.google.com", values: $ffDomain)
      Section {
        Button("保存 DNS 设置（写回 YAML）") { save() }
          .buttonStyle(.borderedProminent)
        if !savedNote.isEmpty {
          Text(savedNote).font(.footnote).foregroundColor(.secondary)
        }
        Text("纯 IP 的 nameserver 是 UDP DNS（Clash 语义）；防泄露请用 https:// DoH 条目。保存后断开重连生效。")
          .font(.footnote).foregroundColor(.secondary)
      }
    }
    .navigationTitle("DNS 设置")
    .onAppear { if !loaded { load(); loaded = true } }
  }

  private func load() {
    let dns = model.profile?.dns
    enable = dns?.enable ?? true
    enhancedMode = dns?.enhanced_mode ?? ((dns?.fake_ip ?? true) ? "fake-ip" : "redir-host")
    listen = dns?.listen ?? ""
    ipv6 = dns?.ipv6 ?? true
    useHosts = dns?.use_hosts ?? true
    useSystemHosts = dns?.use_system_hosts ?? false
    respectRules = dns?.respect_rules ?? false
    cnDirect = dns?.cn_direct ?? true
    skipCertVerify = dns?.skip_cert_verify ?? false
    userAgent = dns?.user_agent ?? ""
    fakeIPRange = dns?.fake_ip_range ?? "198.18.0.0/15"
    fakeIPRange6 = dns?.fake_ip_range6 ?? "fc00::/18"
    filterMode = dns?.fake_ip_filter_mode ?? "blacklist"
    defaultNS = dns?.default_nameserver ?? []
    nameserver = dns?.nameserver ?? ["https://\(dns?.local ?? "223.5.5.5")/dns-query"]
    fallback = dns?.fallback ?? ["https://\(dns?.remote ?? "1.1.1.1")/dns-query"]
    proxyServerNS = dns?.proxy_server_nameserver ?? []
    directNS = dns?.direct_nameserver ?? []
    directFollow = dns?.direct_nameserver_follow_policy ?? false
    fakeIPFilter = dns?.fake_ip_filter ?? []
    policy = (dns?.nameserver_policy ?? [:]).mapValues { $0.values }
    hosts = model.profile?.hosts ?? [:]
    ffGeoIP = dns?.fallback_filter?.geoip ?? true
    ffCode = dns?.fallback_filter?.geoip_code ?? "CN"
    ffIPCIDR = dns?.fallback_filter?.ipcidr ?? []
    ffDomain = dns?.fallback_filter?.domain ?? []
  }

  private func save() {
    model.mutateDNS { dns in
      dns["enable"] = enable
      dns["enhanced_mode"] = enhancedMode
      dns["fake_ip"] = enhancedMode == "fake-ip"
      dns["cn_direct"] = cnDirect
      dns["ipv6"] = ipv6
      dns["use_hosts"] = useHosts
      dns["use_system_hosts"] = useSystemHosts
      dns["respect_rules"] = respectRules
      dns["skip_cert_verify"] = skipCertVerify
      dns["direct_nameserver_follow_policy"] = directFollow
      dns["fake_ip_range"] = fakeIPRange
      dns["fake_ip_range6"] = fakeIPRange6
      dns["fake_ip_filter_mode"] = filterMode
      if listen.isEmpty { dns.removeValue(forKey: "listen") } else { dns["listen"] = listen }
      if userAgent.isEmpty {
        dns.removeValue(forKey: "user_agent")
      } else {
        dns["user_agent"] = userAgent
      }
    }
    model.setDNSList("default_nameserver", defaultNS)
    model.setDNSList("nameserver", nameserver)
    model.setDNSList("fallback", fallback)
    model.setDNSList("proxy_server_nameserver", proxyServerNS)
    model.setDNSList("direct_nameserver", directNS)
    model.setDNSList("fake_ip_filter", fakeIPFilter)
    model.setNameserverPolicy(policy)
    model.setFallbackFilter(geoip: ffGeoIP, code: ffCode,
                            ipcidr: ffIPCIDR, domain: ffDomain)
    model.setHosts(hosts)
    savedNote = "已保存并写回 YAML，断开重连生效"
  }
}

// MARK: - 规则列表 (search / add / edit / delete / reorder)

struct RulesListView: View {
  @ObservedObject var model: TunnelModel
  @State private var search = ""
  @State private var editing: RuleEditTarget?
  @State private var adding = false

  struct RuleEditTarget: Identifiable {
    let index: Int
    var id: Int { index }
  }

  private var rules: [ProfileDoc.Rule] { model.profile?.rules ?? [] }
  private var filteredIndices: [Int] {
    rules.indices.filter { i in
      search.isEmpty
        || rules[i].summary.localizedCaseInsensitiveContains(search)
        || rules[i].outbound.localizedCaseInsensitiveContains(search)
    }
  }
  /// Built-in CN rows only when the user rules do not already
  /// cover them (the GEOSITE cn twice screenshot).
  private var showBuiltinGeosite: Bool {
    model.mode == "rule" && (model.profile?.dns?.cn_direct ?? true)
      && !rules.contains {
        ($0.geosite?.lowercased() == "cn") && $0.outbound == "direct"
      }
  }
  private var showBuiltinGeoIP: Bool {
    model.mode == "rule" && (model.profile?.dns?.cn_direct ?? true)
      && !rules.contains {
        ($0.geoip?.lowercased() == "cn") && $0.outbound == "direct"
      }
  }

  var body: some View {
    List {
      Section {
        NavigationLink(destination: ServiceSplitView(model: model)) {
          HStack {
            Image(systemName: "arrow.triangle.branch").foregroundColor(.blue)
            VStack(alignment: .leading, spacing: 2) {
              Text("哪个应用走哪个节点")
              Text("点应用选策略组或节点，自动生成规则")
                .font(.footnote).foregroundColor(.secondary)
            }
          }
        }
      } header: { MaoSectionHeader("应用分流") }
      Section {
        NavigationLink(destination: DNSSettingsView(model: model)) {
          HStack {
            Image(systemName: "globe").foregroundColor(.green)
            VStack(alignment: .leading, spacing: 2) {
              Text("DNS 设置")
              Text(dnsSummary).font(.footnote).foregroundColor(.secondary)
            }
          }
        }
        Toggle("Fake-IP", isOn: Binding(
          get: { model.profile?.dns?.fake_ip ?? true },
          set: { model.setEnhancedMode($0 ? "fake-ip" : "redir-host") }))
      } header: { MaoSectionHeader("DNS") }
      Section {
        if showBuiltinGeosite {
          builtinRow("GEOSITE CN")
        }
        if showBuiltinGeoIP {
          builtinRow("GEOIP CN")
        }
        ForEach(filteredIndices, id: \.self) { i in
          Button {
            editing = RuleEditTarget(index: i)
          } label: {
            ruleRow(rules[i].summary, rules[i].outbound)
          }
          .foregroundColor(.primary)
        }
        .onDelete { offsets in
          let real = IndexSet(offsets.map { filteredIndices[$0] })
          model.deleteRules(at: real)
        }
        .onMove { source, destination in
          guard search.isEmpty else { return }
          model.moveRules(from: source, to: destination)
        }
        ruleRow("MATCH / FINAL", model.profile?.final ?? "Proxy")
      } header: { MaoSectionHeader("分流规则（\(rules.count) 条，点按编辑，左滑删除）") }
      Section {
        Text("规则写回 Clash YAML 的 rules；PROCESS-NAME/UID 可写可保留，但 iOS 隧道拿不到来源应用、不生效，应用分流请用域名/GEOSITE。改完断开重连生效。")
          .font(.footnote).foregroundColor(.secondary)
      }
    }
    .navigationTitle("规则")
    .searchable(text: $search, prompt: "搜索规则或策略")
    .toolbar {
      ToolbarItem(placement: .navigationBarTrailing) {
        HStack {
          EditButton()
          Button {
            adding = true
          } label: { Image(systemName: "plus") }
        }
      }
    }
    .sheet(isPresented: $adding) {
      NavigationView {
        RuleEditorView(model: model, index: nil)
      }
    }
    .sheet(item: $editing) { target in
      NavigationView {
        RuleEditorView(model: model, index: target.index)
      }
    }
  }

  private var dnsSummary: String {
    let dns = model.profile?.dns
    let mode = dns?.enhanced_mode ?? ((dns?.fake_ip ?? true) ? "fake-ip" : "redir-host")
    let ns = dns?.nameserver?.first ?? dns?.local ?? "223.5.5.5"
    let fb = dns?.fallback?.first ?? dns?.remote ?? "1.1.1.1"
    return "\(mode) · nameserver \(ns) · fallback \(fb)"
  }

  private func builtinRow(_ match: String) -> some View {
    HStack {
      ruleRow(match, "direct")
      Text("内置").font(.footnote).foregroundColor(.secondary)
    }
  }

  private func ruleRow(_ match: String, _ outbound: String) -> some View {
    HStack {
      Text(match).font(.system(.footnote, design: .monospaced))
        .lineLimit(1)
      Spacer()
      Text(outbound)
        .font(.caption)
        .padding(.horizontal, 8).padding(.vertical, 2)
        .background(outbound == "direct"
          ? Color.green.opacity(0.2) : Color.blue.opacity(0.2))
        .cornerRadius(6)
    }
  }
}

// MARK: - 应用分流 (service -> group/node picker)

struct ServiceSplitView: View {
  @ObservedObject var model: TunnelModel
  @State private var search = ""

  private var services: [TunnelModel.ServiceRoute] {
    TunnelModel.serviceCatalog.filter {
      search.isEmpty || $0.name.localizedCaseInsensitiveContains(search)
    }
  }

  var body: some View {
    List {
      Section {
        ForEach(services) { service in
          NavigationLink(destination: ServiceRoutePickerView(
            model: model, service: service)) {
            HStack(spacing: 12) {
              Image(systemName: maoSymbol(service.icon))
                .foregroundColor(.blue).frame(width: 26)
              VStack(alignment: .leading, spacing: 2) {
                Text(service.name)
                Text(service.matchLabel)
                  .font(.footnote).foregroundColor(.secondary).lineLimit(1)
              }
              Spacer()
              Text(model.serviceOutbound(service) ?? "跟随默认")
                .font(.caption)
                .padding(.horizontal, 8).padding(.vertical, 2)
                .background(model.serviceOutbound(service) == nil
                  ? Color.secondary.opacity(0.15)
                  : Color.blue.opacity(0.2))
                .cornerRadius(6)
            }
          }
        }
      } footer: {
        Text("点应用选策略组或节点，保存即生成规则写回配置（置于规则最前优先命中），断开重连生效。iOS 隧道拿不到来源应用，按服务域名/GEOSITE 分流。抖音与 TikTok 共用部分域名，两边都设时排在规则前面的先生效。")
          .font(.caption)
      }
    }
    .navigationTitle("应用分流")
    .searchable(text: $search, prompt: "搜索应用")
  }
}

struct ServiceRoutePickerView: View {
  @ObservedObject var model: TunnelModel
  let service: TunnelModel.ServiceRoute
  @Environment(\.dismiss) private var dismiss
  @State private var saved = ""

  private var current: String? { model.serviceOutbound(service) }
  private var groups: [String] { (model.profile?.groups ?? []).map(\.tag) }
  private var nodes: [String] { model.profileNodeTags }

  var body: some View {
    List {
      Section {
        choiceRow("跟随默认", detail: "不生成专属规则，走其余规则/兜底",
                  selected: current == nil) {
          pick(nil)
        }
        choiceRow("direct 直连", detail: "不走代理",
                  selected: current == "direct") { pick("direct") }
        choiceRow("block 阻止", detail: "拒绝连接",
                  selected: current == "block") { pick("block") }
      }
      if !groups.isEmpty {
        Section {
          ForEach(groups, id: \.self) { tag in
            choiceRow(tag, detail: groupDetail(tag),
                      selected: current == tag) { pick(tag) }
          }
        } header: { MaoSectionHeader("策略组") }
      }
      if !nodes.isEmpty {
        Section {
          ForEach(nodes, id: \.self) { tag in
            choiceRow(tag, detail: nodeDetail(tag),
                      selected: current == tag) { pick(tag) }
          }
        } header: { MaoSectionHeader("节点（直达该节点，不经策略组）") }
      }
      if groups.isEmpty && nodes.isEmpty {
        Section {
          Text("配置里还没有策略组和节点，先导入配置或添加节点。")
            .font(.footnote).foregroundColor(.secondary)
        }
      }
      if !saved.isEmpty {
        Section { Text(saved).font(.footnote).foregroundColor(.green) }
      }
    }
    .navigationTitle(service.name)
  }

  private func pick(_ outbound: String?) {
    model.setServiceRoute(service, outbound: outbound)
    saved = outbound == nil
      ? "已清除 \(service.name) 专属规则，断开重连生效"
      : "已保存：\(service.name) → \(outbound ?? "")，断开重连生效"
    dismiss()
  }

  private func groupDetail(_ tag: String) -> String {
    guard let group = (model.profile?.groups ?? []).first(where: { $0.tag == tag })
    else { return "" }
    let kind = group.type == "urltest" ? "自动测速" : "手动选择"
    let now = group.default.map { "，当前 \($0)" } ?? ""
    return "\(kind) · \(group.outbounds.count) 个成员\(now)"
  }

  private func nodeDetail(_ tag: String) -> String {
    guard let idx = model.profileNodeTags.firstIndex(of: tag) else { return "" }
    let node = model.profileNodes[idx]
    return "\(node.protocolName) · \(node.server):\(String(node.port))"
  }

  private func choiceRow(_ title: String, detail: String, selected: Bool,
                         action: @escaping () -> Void) -> some View {
    Button(action: action) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text(title).foregroundColor(.primary)
          if !detail.isEmpty {
            Text(detail).font(.footnote).foregroundColor(.secondary)
              .lineLimit(1)
          }
        }
        Spacer()
        if selected {
          Image(systemName: "checkmark").foregroundColor(.blue)
        }
      }
    }
  }
}

struct RuleEditorView: View {
  @ObservedObject var model: TunnelModel
  let index: Int?
  @Environment(\.dismiss) private var dismiss
  @State private var kind = "DOMAIN-SUFFIX"
  @State private var value = ""
  @State private var outbound = "Proxy"
  @State private var atTop = false
  @State private var loaded = false

  private let kinds = [
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
    "IP-CIDR", "DST-PORT", "GEOSITE", "GEOIP", "RULE-SET",
    "PROCESS-NAME", "NETWORK",
  ]

  var body: some View {
    Form {
      Section {
        Picker("类型", selection: $kind) {
          ForEach(kinds, id: \.self) { Text($0).tag($0) }
        }
        TextField(placeholder, text: $value)
          .autocapitalization(.none)
          .font(.system(.footnote, design: .monospaced))
        Picker("策略 / 出站", selection: $outbound) {
          ForEach(model.outboundChoices, id: \.self) { Text($0).tag($0) }
        }
        if index == nil {
          Toggle("插入到最前（优先命中）", isOn: $atTop)
        }
      } header: { MaoSectionHeader("规则") }
      Section {
        Button(index == nil ? "添加规则" : "保存规则") {
          if let index {
            model.updateRule(at: index, kind: kind, value: value, outbound: outbound)
          } else {
            model.addRule(kind: kind, value: value, outbound: outbound, atTop: atTop)
          }
          dismiss()
        }
        .buttonStyle(.borderedProminent)
        .disabled(value.trimmingCharacters(in: .whitespaces).isEmpty)
        if let index {
          Button("删除这条规则", role: .destructive) {
            model.deleteRules(at: IndexSet(integer: index))
            dismiss()
          }
        }
        Text("保存即写回 YAML，断开重连生效。多个值逗号分隔。")
          .font(.footnote).foregroundColor(.secondary)
      }
    }
    .navigationTitle(index == nil ? "添加规则" : "编辑规则")
    .toolbar {
      ToolbarItem(placement: .cancellationAction) {
        Button("取消") { dismiss() }
      }
    }
    .onAppear {
      guard !loaded else { return }
      loaded = true
      if let index, let rule = model.profile?.rules?[safe: index] {
        kind = rule.kind
        value = rule.value
        outbound = rule.outbound
      } else if let first = model.outboundChoices.first(where: { $0 != "direct" }) {
        outbound = first
      }
    }
  }

  private var placeholder: String {
    switch kind {
    case "DOMAIN": return "www.example.com"
    case "DOMAIN-SUFFIX": return "example.com"
    case "DOMAIN-KEYWORD": return "youtube"
    case "IP-CIDR": return "10.0.0.0/8"
    case "DST-PORT": return "443"
    case "GEOSITE", "GEOIP": return "cn"
    case "RULE-SET": return "规则集名称"
    case "PROCESS-NAME": return "WeChat（iOS 不生效）"
    case "NETWORK": return "tcp 或 udp"
    default: return "匹配内容"
    }
  }
}

extension Array {
  subscript(safe index: Int) -> Element? {
    indices.contains(index) ? self[index] : nil
  }
}

// MARK: - 代理列表 (home proxy card destination)

struct ProxyListView: View {
  @ObservedObject var model: TunnelModel
  @State private var editingNode: NodeItem?
  @State private var search = ""
  @State private var adding = false
  @State private var scanning = false
  @State private var pasteLink = ""
  @State private var message = ""
  @State private var airportName = "Airport1"
  @State private var airportURL = ""

  private var profileRows: [(tag: String, node: NodeItem)] {
    zip(model.profileNodeTags, model.profileNodes).map { (tag: $0.0, node: $0.1) }
      .filter { row in
        search.isEmpty
          || row.tag.localizedCaseInsensitiveContains(search)
          || row.node.protocolName.localizedCaseInsensitiveContains(search)
          || row.node.server.localizedCaseInsensitiveContains(search)
      }
  }
  private var manualRows: [NodeItem] {
    model.nodes.filter { node in
      search.isEmpty
        || node.name.localizedCaseInsensitiveContains(search)
        || node.protocolName.localizedCaseInsensitiveContains(search)
        || node.server.localizedCaseInsensitiveContains(search)
    }
  }
  // Airport (proxy-provider) nodes exist only in the kernel
  // while connected; list them from live proxies so the node
  // list shows everything actually selectable. Group types
  // and names already in the profile are excluded.
  private var airportRows: [(name: String, type: String)] {
    let known = Set(model.profileNodeTags)
      .union(model.nodes.map(\.name))
    let groupTypes: Set<String> = [
      "selector", "urltest", "fallback", "loadbalance",
      "smart", "direct", "reject", "compatible", "pass",
      "rematch",
    ]
    return model.liveProxies
      .filter { name, live in
        !known.contains(name)
          && !groupTypes.contains(live.type.lowercased())
          && (search.isEmpty
            || name.localizedCaseInsensitiveContains(search)
            || live.type.localizedCaseInsensitiveContains(search))
      }
      .map { (name: $0.key, type: $0.value.type) }
      .sorted { $0.name < $1.name }
  }

  var body: some View {
    List {
      if !model.delayStatus.isEmpty {
        Section {
          Text(model.delayStatus).font(.caption)
            .foregroundColor(.secondary)
        }
      }
      Section {
        ForEach(profileRows, id: \.tag) { row in
          nodeRow(tag: row.tag, node: row.node, inProfile: true)
        }
      } header: { MaoSectionHeader("配置节点（\(profileRows.count)）") }
      if !manualRows.isEmpty {
        Section {
          ForEach(manualRows) { node in
            nodeRow(tag: node.name, node: node, inProfile: false)
          }
        } header: { MaoSectionHeader("手动节点（\(manualRows.count)）") }
      }
      if !airportRows.isEmpty {
        Section {
          ForEach(airportRows, id: \.name) { row in
            HStack(spacing: 10) {
              Image(systemName: model.displayNode?.name == row.name
                ? "checkmark.circle.fill" : "circle")
                .foregroundColor(model.displayNode?.name == row.name
                  ? .green : .secondary)
              VStack(alignment: .leading, spacing: 3) {
                Text(row.name).lineLimit(1)
                protocolBadge(row.type)
              }
              Spacer()
              delayLabel(model: model, tag: row.name)
              Button(model.testingTags.contains(row.name)
                     ? "测速中…" : "测速") {
                model.testDelay(tag: row.name)
              }
              .disabled(model.testingTags.contains(row.name))
              .font(.caption)
              .buttonStyle(.borderless)
            }
            .contentShape(Rectangle())
            .onTapGesture {
              // Airport nodes live in the kernel; selecting one
              // points the main group at it live.
              let mainGroup = model.liveProxies.keys.first {
                $0.lowercased() == "proxy"
              } ?? "PROXY"
              model.selectGroupMember(groupTag: mainGroup,
                                      member: row.name)
            }
          }
        } header: {
          MaoSectionHeader("机场节点（\(airportRows.count)，点选进 PROXY）")
        }
      }
      Section {
        Text("填机场订阅链接添加：节点自动进 Proxy 组，并按名称正则分到 HK/JP/US/SG/KR/DE/UK 地区自动测速组，filter 可在配置文件 proxy-groups 里改。规则里把域名指向地区组即可按地区分流，如 DOMAIN-SUFFIX,example.jp,JP 日本。")
          .font(.footnote).foregroundColor(.secondary)
        TextField("机场名", text: $airportName).autocapitalization(.none)
        TextField("订阅链接 https://…", text: $airportURL)
          .autocapitalization(.none).font(.footnote)
        Button("添加机场并拉取节点") {
          model.addAirportProvider(
            name: airportName.trimmingCharacters(in: .whitespaces),
            url: airportURL.trimmingCharacters(in: .whitespaces))
          message = "已写入配置，正在拉取节点…"
          Task { message = await model.fetchProviders() }
          airportURL = ""
        }
        .disabled(airportURL.isEmpty)
        ForEach(model.profile?.subscriptions ?? [], id: \.self) { sub in
          Text(sub.split(separator: "=").first.map(String.init) ?? sub)
            .font(.caption)
        }
        if !(model.profile?.subscriptions ?? []).isEmpty {
          Button("重新拉取机场节点") {
            Task { message = await model.fetchProviders() }
          }
        }
        if !model.providerStatus.isEmpty {
          Text(model.providerStatus).font(.caption)
            .foregroundColor(.secondary)
        }
        if !message.isEmpty {
          Text(message).font(.footnote).foregroundColor(.secondary)
        }
      } header: { MaoSectionHeader("机场订阅（proxy-providers）") }
      Section {
        TextField("hysteria2:// / anytls:// / vless:// / ss:// / snell:// …", text: $pasteLink)
          .autocapitalization(.none)
          .font(.system(.footnote, design: .monospaced))
        Button("添加链接节点") {
          if model.addProfileNode(link: pasteLink.trimmingCharacters(in: .whitespaces),
                                  meta: [:]) {
            pasteLink = ""
            message = "已添加并写回 YAML"
          } else {
            message = model.error ?? "添加失败"
          }
        }
        .disabled(pasteLink.isEmpty)
        if !message.isEmpty {
          Text(message).font(.footnote).foregroundColor(.secondary)
        }
      } header: { MaoSectionHeader("粘贴链接添加") }
    }
    .navigationTitle("代理")
    .searchable(text: $search, prompt: "搜索名称 / 类型 / 服务器")
    .toolbar {
      ToolbarItemGroup(placement: .navigationBarTrailing) {
        Button {
          scanning = true
        } label: {
          Image(systemName: "qrcode.viewfinder")
        }
        Button {
          adding = true
        } label: {
          Image(systemName: "plus")
        }
      }
    }
    .sheet(isPresented: $adding) {
      NavigationView { AddProxyView(model: model) }
    }
    .sheet(item: $editingNode) { node in
      NavigationView { AddProxyView(model: model, editing: node) }
    }
    .sheet(isPresented: $scanning) {
      NavigationView {
        QRScannerView { code in
          scanning = false
          let link = code.trimmingCharacters(in: .whitespacesAndNewlines)
          if model.addProfileNode(link: link, meta: [:]) {
            message = "扫码节点已添加并写回 YAML"
          } else {
            message = model.error ?? "二维码不是支持的节点链接"
          }
        }
        .navigationTitle("扫码添加节点")
        .toolbar {
          ToolbarItem(placement: .cancellationAction) {
            Button("取消") { scanning = false }
          }
        }
      }
    }
  }

  private func protocolBadge(_ type: String) -> some View {
    Text(type)
      .font(.caption2).fontWeight(.semibold)
      .foregroundColor(.secondary)
      .padding(.horizontal, 6).padding(.vertical, 2)
      .background(Color.secondary.opacity(0.18))
      .cornerRadius(5)
  }

  @ViewBuilder
  private func nodeRow(tag: String, node: NodeItem, inProfile: Bool) -> some View {
    HStack(spacing: 10) {
      Image(systemName: model.selected?.raw == node.raw
        ? "checkmark.circle.fill" : "circle")
        .foregroundColor(model.selected?.raw == node.raw ? .green : .secondary)
      VStack(alignment: .leading, spacing: 3) {
        Text(tag).lineLimit(1)
        HStack(spacing: 6) {
          protocolBadge(node.protocolName)
          Text(node.server)
            .font(.footnote).foregroundColor(.secondary).lineLimit(1)
        }
        if let remark = model.profile?.node_meta?[tag]?.remark, !remark.isEmpty {
          Text(remark).font(.footnote).foregroundColor(.secondary)
        }
      }
      Spacer()
      delayLabel(model: model, tag: tag)
      Button(model.testingTags.contains(tag) ? "测速中…" : "测速") {
          model.testDelay(tag: tag)
        }
        .disabled(model.testingTags.contains(tag))
        .font(.caption)
        .buttonStyle(.borderless)
      if inProfile {
        Button {
          editingNode = node
        } label: {
          Image(systemName: "chevron.right")
            .font(.footnote).foregroundColor(.secondary)
        }
        .buttonStyle(.borderless)
      }
    }
    .contentShape(Rectangle())
    .onTapGesture {
      if inProfile {
        model.selectProfileNode(node)
      } else {
        model.select(node)
      }
    }
    .swipeActions(edge: .trailing) {
      if !inProfile {
        Button("删除", role: .destructive) {
          model.removeManualNode(node)
        }
      }
      if inProfile {
        Button("删除", role: .destructive) {
          model.deleteProfileNode(tag: tag)
        }
        Button("编辑") { editingNode = node }
          .tint(.blue)
      }
    }
    .contextMenu {
      if inProfile {
        Button {
          editingNode = node
        } label: {
          Label("编辑节点", systemImage: "pencil")
        }
      }
      Button {
        model.testDelay(tag: tag)
      } label: {
        Label("延迟测试", systemImage: "gauge")
      }
    }
  }
}

@MainActor
private func delayLabel(model: TunnelModel, tag: String) -> some View {
  Group {
    if model.testingTags.contains(tag) {
      ProgressView()
    } else if let delay = model.delays[tag] {
      Text(delay < 0 ? "超时" : "\(delay) ms")
        .font(.caption)
        .foregroundColor(delay < 0 ? .red : .green)
    }
  }
}

// MARK: - 添加代理 (type picker + dynamic fields + meta)

struct AddProxyView: View {
  @ObservedObject var model: TunnelModel
  var editing: NodeItem? = nil
  @State private var loaded = false
  @Environment(\.dismiss) private var dismiss
  @State private var type = "Hysteria2"
  @State private var name = ""
  @State private var server = ""
  @State private var port = "443"
  @State private var password = ""
  @State private var username = ""
  @State private var uuid = ""
  @State private var sni = ""
  @State private var skipCert = false
  @State private var cipher = "aes-256-gcm"
  @State private var alterID = "0"
  @State private var network = "tcp"
  @State private var path = ""
  @State private var hostHeader = ""
  @State private var tlsOn = true
  @State private var realityKey = ""
  @State private var realitySID = ""
  @State private var fingerprint = "chrome"
  @State private var flow = "xtls-rprx-vision"
  @State private var obfs = ""
  @State private var obfsPassword = ""
  @State private var look = ""
  @State private var upMbps = "50"
  @State private var downMbps = "100"
  @State private var congestion = "bbr"
  @State private var udpMode = "native"
  @State private var delayTestURL = "https://www.gstatic.com/generate_204"
  @State private var dialerProxy = ""
  @State private var interfaceName = ""
  @State private var remark = ""
  @State private var message = ""

  static let types = [
    "DIRECT", "HTTP", "SOCKS5", "Shadowsocks", "Trojan",
    "AnyTLS", "Hysteria", "Hysteria2", "VLESS",
    "VMess", "TUIC", "Snell", "tsubasa",
  ]

  var body: some View {
    Form {
      Section {
        Picker("代理类型", selection: $type) {
          ForEach(Self.types, id: \.self) { Text($0).tag($0) }
        }
      } header: { MaoSectionHeader("类型") }
      Section {
        TextField("名称", text: $name).autocapitalization(.none)
        if type != "DIRECT" {
          TextField("服务器", text: $server).autocapitalization(.none)
          TextField("端口", text: $port).keyboardType(.numberPad)
        }
      } header: { MaoSectionHeader("基本") }
      dynamicFields
      Section {
        TextField("延迟测试 URL", text: $delayTestURL)
          .autocapitalization(.none).font(.footnote)
        Picker("代理链 dialer-proxy", selection: $dialerProxy) {
          Text("无").tag("")
          Text("DIRECT").tag("DIRECT")
          ForEach(model.outboundChoices.filter { $0 != "direct" && $0 != "block" },
                  id: \.self) { Text($0).tag($0) }
        }
        TextField("接口 interface-name（en0/pdp_ip0，可空）", text: $interfaceName)
          .autocapitalization(.none)
        TextField("备注", text: $remark)
      } header: { MaoSectionHeader("高级") }
      Section {
        Button("添加代理（写回 YAML）") { save() }
          .buttonStyle(.borderedProminent)
          .disabled(name.isEmpty || (type != "DIRECT" && server.isEmpty))
        if !message.isEmpty {
          Text(message).font(.footnote).foregroundColor(.red)
        }
      }
    }
    .navigationTitle(editing == nil ? "添加代理" : "编辑代理")
    .toolbar {
      ToolbarItem(placement: .cancellationAction) {
        Button("取消") { dismiss() }
      }
    }
    .onAppear {
      guard !loaded, let editing else { return }
      loaded = true
      name = editing.name
      server = editing.server
      port = String(editing.port)
      type = Self.types.first {
        $0.lowercased() == editing.protocolName.lowercased()
      } ?? "Hysteria2"
      if let comps = URLComponents(string: editing.raw) {
        password = comps.user ?? ""
        let query = Dictionary(
          uniqueKeysWithValues: (comps.queryItems ?? []).map {
            ($0.name, $0.value ?? "")
          })
        obfs = query["obfs"] ?? ""
        look = query["look"] ?? ""
        sni = query["sni"] ?? query["look-name"] ?? ""
        if let v = query["version"] { alterID = v }
        hostHeader = query["obfs-host"] ?? query["host"] ?? ""
      }
    }
  }

  @ViewBuilder
  private var dynamicFields: some View {
    Section {
      switch type {
      case "DIRECT":
        Text("直连出站，无服务器字段。")
          .font(.footnote).foregroundColor(.secondary)
      case "HTTP", "SOCKS5":
        TextField("用户名", text: $username).autocapitalization(.none)
        SecureField("密码", text: $password)
        if type == "HTTP" {
          Toggle("TLS（https）", isOn: $tlsOn)
          TextField("SNI", text: $sni).autocapitalization(.none)
          Toggle("跳过证书验证", isOn: $skipCert)
        }
      case "Shadowsocks":
        Picker("加密 cipher", selection: $cipher) {
          ForEach(["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                   "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"],
                  id: \.self) { Text($0).tag($0) }
        }
        SecureField("密码", text: $password)
      case "Trojan", "AnyTLS":
        SecureField("密码", text: $password)
        TextField("SNI", text: $sni).autocapitalization(.none)
        Toggle("跳过证书验证", isOn: $skipCert)
        if type == "Trojan" {
          networkFields
        }
      case "Hysteria":
        SecureField("auth-str", text: $password)
        TextField("SNI / peer", text: $sni).autocapitalization(.none)
        TextField("上行 Mbps", text: $upMbps).keyboardType(.numberPad)
        TextField("下行 Mbps", text: $downMbps).keyboardType(.numberPad)
        TextField("obfs（可空）", text: $obfs).autocapitalization(.none)
        Toggle("跳过证书验证", isOn: $skipCert)
      case "Hysteria2":
        SecureField("密码", text: $password)
        TextField("SNI", text: $sni).autocapitalization(.none)
        TextField("obfs（salamander，可空）", text: $obfs).autocapitalization(.none)
        SecureField("obfs-password", text: $obfsPassword)
        Toggle("跳过证书验证", isOn: $skipCert)
      case "VLESS":
        TextField("UUID", text: $uuid).autocapitalization(.none)
        TextField("SNI / servername", text: $sni).autocapitalization(.none)
        TextField("flow", text: $flow).autocapitalization(.none)
        TextField("Reality public-key（可空）", text: $realityKey)
          .autocapitalization(.none).font(.footnote)
        TextField("Reality short-id", text: $realitySID).autocapitalization(.none)
        TextField("client-fingerprint", text: $fingerprint).autocapitalization(.none)
      case "VMess":
        TextField("UUID", text: $uuid).autocapitalization(.none)
        Picker("cipher", selection: $cipher) {
          ForEach(["auto", "aes-128-gcm", "chacha20-poly1305", "none"],
                  id: \.self) { Text($0).tag($0) }
        }
        TextField("alterId", text: $alterID).keyboardType(.numberPad)
        Toggle("TLS", isOn: $tlsOn)
        TextField("SNI", text: $sni).autocapitalization(.none)
        networkFields
      case "TUIC":
        TextField("UUID", text: $uuid).autocapitalization(.none)
        SecureField("密码", text: $password)
        TextField("SNI", text: $sni).autocapitalization(.none)
        Picker("拥塞控制", selection: $congestion) {
          ForEach(["bbr", "cubic", "new_reno"], id: \.self) { Text($0).tag($0) }
        }
        Picker("UDP 中继模式", selection: $udpMode) {
          ForEach(["native", "quic"], id: \.self) { Text($0).tag($0) }
        }
        Toggle("跳过证书验证", isOn: $skipCert)
      case "Snell":
        SecureField("psk", text: $password)
        Picker("version", selection: $alterID) {
          ForEach(["3", "4", "5"], id: \.self) { Text($0).tag($0) }
        }
        TextField("obfs mode（http/tls，可空）", text: $obfs)
          .autocapitalization(.none)
        TextField("obfs host", text: $hostHeader).autocapitalization(.none)
      case "tsubasa":
        SecureField("密码", text: $password)
        Picker("伪装模式（look）", selection: $look) {
          Text("默认（obfs）").tag("")
          Text("QUIC 伪装（quic）").tag("quic")
        }
        if look == "quic" {
          TextField("SNI / look-name（可空，留空自动选择内置域名）", text: $sni)
            .autocapitalization(.none)
        } else {
          TextField("obfs（tls，可空）", text: $obfs).autocapitalization(.none)
          TextField("SNI（可空）", text: $sni).autocapitalization(.none)
        }
      default:
        EmptyView()
      }
    } header: { MaoSectionHeader("协议字段") }
  }

  @ViewBuilder
  private var networkFields: some View {
    Picker("传输 network", selection: $network) {
      ForEach(["tcp", "ws", "grpc"], id: \.self) { Text($0).tag($0) }
    }
    if network == "ws" {
      TextField("ws path", text: $path).autocapitalization(.none)
      TextField("ws Host 头", text: $hostHeader).autocapitalization(.none)
    }
    if network == "grpc" {
      TextField("grpc service-name", text: $path).autocapitalization(.none)
    }
  }

  private func esc(_ value: String) -> String {
    value.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? value
  }

  private func buildLink() -> String {
    let frag = "#" + esc(name)
    let host = server.contains(":") && !server.hasPrefix("[")
      ? "[\(server)]" : server
    var query: [String] = []
    func add(_ key: String, _ value: String) {
      if !value.isEmpty { query.append("\(key)=\(esc(value))") }
    }
    let qs = { query.isEmpty ? "" : "?" + query.joined(separator: "&") }
    switch type {
    case "DIRECT":
      return "direct://direct" + frag
    case "HTTP":
      add("sni", sni)
      if tlsOn { add("tls", "1") }
      if skipCert { add("insecure", "1") }
      let auth = username.isEmpty ? "" : "\(esc(username)):\(esc(password))@"
      return "\(tlsOn ? "https" : "http")://\(auth)\(host):\(port)\(qs())\(frag)"
    case "SOCKS5":
      let auth = username.isEmpty ? "" : "\(esc(username)):\(esc(password))@"
      return "socks5://\(auth)\(host):\(port)\(frag)"
    case "Shadowsocks":
      add("method", cipher)
      return "ss://\(esc(cipher)):\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "Trojan":
      add("sni", sni)
      if skipCert { add("allowInsecure", "1") }
      if network != "tcp" {
        add("type", network)
        add("path", path)
        add("host", hostHeader)
      }
      return "trojan://\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "AnyTLS":
      add("sni", sni)
      if skipCert { add("insecure", "1") }
      return "anytls://\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "Hysteria":
      add("auth", password)
      add("peer", sni)
      add("upmbps", upMbps)
      add("downmbps", downMbps)
      add("obfs", obfs)
      if skipCert { add("insecure", "1") }
      return "hysteria://\(host):\(port)\(qs())\(frag)"
    case "Hysteria2":
      add("sni", sni)
      add("obfs", obfs)
      add("obfs-password", obfsPassword)
      if skipCert { add("insecure", "1") }
      return "hysteria2://\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "VLESS":
      add("sni", sni)
      add("flow", flow)
      add("fp", fingerprint)
      if !realityKey.isEmpty {
        add("security", "reality")
        add("pbk", realityKey)
        add("sid", realitySID)
      } else {
        add("security", "tls")
      }
      return "vless://\(uuid)@\(host):\(port)\(qs())\(frag)"
    case "VMess":
      add("security", cipher)
      add("alterId", alterID)
      if network != "tcp" {
        add("type", network)
        add("path", path)
        add("host", hostHeader)
      }
      if tlsOn { add("tls", "1") }
      add("sni", sni)
      return "vmess://\(uuid)@\(host):\(port)\(qs())\(frag)"
    case "TUIC":
      add("sni", sni)
      add("congestion_control", congestion)
      add("udp_relay_mode", udpMode)
      if skipCert { add("allow_insecure", "1") }
      return "tuic://\(esc(uuid)):\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "Snell":
      add("version", alterID)
      add("obfs", obfs)
      add("obfs-host", hostHeader)
      return "snell://\(esc(password))@\(host):\(port)\(qs())\(frag)"
    case "tsubasa":
      if look == "quic" {
        add("look", look)
      } else {
        add("obfs", obfs)
      }
      add("sni", sni)
      return "tsubasa://\(esc(password))@\(host):\(port)\(qs())\(frag)"
    default:
      return ""
    }
  }

  /// Full Clash proxy mapping written into the user YAML, so
  /// Mihomo dials exactly what the form shows (tsubasa and
  /// Snell included), joining main groups via PatchClashYAML.
  private func proxyMapping() -> [String: Any] {
    var proxy: [String: Any] = ["name": name]
    let portValue = Int(port) ?? 443
    switch type {
    case "DIRECT":
      proxy["type"] = "direct"
    case "tsubasa":
      proxy["type"] = "tsubasa"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["password"] = password
      if look == "quic" {
        proxy["look"] = "quic"
      } else if !obfs.isEmpty {
        proxy["obfs"] = obfs
      }
      if !sni.isEmpty { proxy["sni"] = sni }
    case "Snell":
      proxy["type"] = "snell"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["psk"] = password
      proxy["version"] = Int(alterID) ?? 4
      proxy["udp"] = true
      if !obfs.isEmpty {
        proxy["obfs-opts"] = ["mode": obfs, "host": hostHeader]
      }
    case "VLESS":
      proxy["type"] = "vless"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["uuid"] = uuid
      proxy["tls"] = true
      if !sni.isEmpty { proxy["servername"] = sni }
      if !flow.isEmpty { proxy["flow"] = flow }
      if !fingerprint.isEmpty {
        proxy["client-fingerprint"] = fingerprint
      }
      if !realityKey.isEmpty {
        proxy["reality-opts"] = [
          "public-key": realityKey, "short-id": realitySID]
      }
    case "VMess":
      proxy["type"] = "vmess"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["uuid"] = uuid
      proxy["alterId"] = Int(alterID) ?? 0
      proxy["cipher"] = cipher
      proxy["tls"] = tlsOn
      if !sni.isEmpty { proxy["servername"] = sni }
      if network != "tcp" {
        proxy["network"] = network
        if network == "ws" {
          proxy["ws-opts"] = ["path": path,
                              "headers": ["Host": hostHeader]]
        }
        if network == "grpc" {
          proxy["grpc-opts"] = ["grpc-service-name": path]
        }
      }
    case "Shadowsocks":
      proxy["type"] = "ss"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["cipher"] = cipher
      proxy["password"] = password
    case "TUIC":
      proxy["type"] = "tuic"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["uuid"] = uuid
      proxy["password"] = password
      if !sni.isEmpty { proxy["sni"] = sni }
      proxy["congestion-controller"] = congestion
      proxy["udp-relay-mode"] = udpMode
      proxy["skip-cert-verify"] = skipCert
    case "Hysteria":
      proxy["type"] = "hysteria"
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["auth-str"] = password
      proxy["up"] = Int(upMbps) ?? 50
      proxy["down"] = Int(downMbps) ?? 100
      if !sni.isEmpty { proxy["sni"] = sni }
      if !obfs.isEmpty { proxy["obfs"] = obfs }
      proxy["skip-cert-verify"] = skipCert
    case "HTTP":
      proxy["type"] = "http"
      proxy["server"] = server
      proxy["port"] = portValue
      if !username.isEmpty { proxy["username"] = username }
      if !password.isEmpty { proxy["password"] = password }
      proxy["tls"] = tlsOn
      if !sni.isEmpty { proxy["sni"] = sni }
      proxy["skip-cert-verify"] = skipCert
    case "SOCKS5":
      proxy["type"] = "socks5"
      proxy["server"] = server
      proxy["port"] = portValue
      if !username.isEmpty { proxy["username"] = username }
      if !password.isEmpty { proxy["password"] = password }
    default: // Trojan / AnyTLS / Hysteria2
      proxy["type"] = type.lowercased()
      proxy["server"] = server
      proxy["port"] = portValue
      proxy["password"] = password
      if !sni.isEmpty { proxy["sni"] = sni }
      proxy["skip-cert-verify"] = skipCert
      if type == "Hysteria2", !obfs.isEmpty {
        proxy["obfs"] = obfs
        proxy["obfs-password"] = obfsPassword
      }
      if type == "Trojan", network != "tcp" {
        proxy["network"] = network
        if network == "ws" {
          proxy["ws-opts"] = ["path": path,
                              "headers": ["Host": hostHeader]]
        }
        if network == "grpc" {
          proxy["grpc-opts"] = ["grpc-service-name": path]
        }
      }
    }
    if !dialerProxy.isEmpty { proxy["dialer-proxy"] = dialerProxy }
    if !interfaceName.isEmpty { proxy["interface-name"] = interfaceName }
    return proxy
  }

  private func save() {
    let link = buildLink()
    var meta: [String: String] = [:]
    if !delayTestURL.isEmpty { meta["delay_test_url"] = delayTestURL }
    if !dialerProxy.isEmpty { meta["dialer_proxy"] = dialerProxy }
    if !interfaceName.isEmpty { meta["interface_name"] = interfaceName }
    if !remark.isEmpty { meta["remark"] = remark }
    if model.addProfileNode(link: link, meta: meta) {
      model.addProxyYAML(proxyMapping())
      dismiss()
    } else {
      message = model.error ?? "添加失败"
    }
  }
}

// MARK: - QR 扫码

struct QRScannerView: UIViewControllerRepresentable {
  let onCode: (String) -> Void

  func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode) }

  func makeUIViewController(context: Context) -> QRScannerController {
    let controller = QRScannerController()
    controller.onCode = { code in context.coordinator.handle(code) }
    return controller
  }

  func updateUIViewController(_ controller: QRScannerController, context: Context) {}

  final class Coordinator {
    let onCode: (String) -> Void
    private var done = false
    init(onCode: @escaping (String) -> Void) { self.onCode = onCode }
    func handle(_ code: String) {
      guard !done else { return }
      done = true
      onCode(code)
    }
  }
}

final class QRScannerController: UIViewController,
  AVCaptureMetadataOutputObjectsDelegate
{
  var onCode: ((String) -> Void)?
  private let session = AVCaptureSession()
  private var preview: AVCaptureVideoPreviewLayer?
  private let hint = UILabel()

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    hint.text = "把节点二维码对准取景框"
    hint.textColor = .white
    hint.textAlignment = .center
    hint.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(hint)
    NSLayoutConstraint.activate([
      hint.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 16),
      hint.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -16),
      hint.bottomAnchor.constraint(
        equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24),
    ])
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      configure()
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        DispatchQueue.main.async {
          if granted {
            self?.configure()
          } else {
            self?.hint.text = "相机权限被拒绝，到系统设置里允许 mao 使用相机"
          }
        }
      }
    default:
      hint.text = "相机权限被拒绝，到系统设置里允许 mao 使用相机"
    }
  }

  private func configure() {
    guard let device = AVCaptureDevice.default(for: .video),
      let input = try? AVCaptureDeviceInput(device: device),
      session.canAddInput(input)
    else {
      hint.text = "无法打开相机"
      return
    }
    session.addInput(input)
    let output = AVCaptureMetadataOutput()
    guard session.canAddOutput(output) else { return }
    session.addOutput(output)
    output.setMetadataObjectsDelegate(self, queue: .main)
    output.metadataObjectTypes = [.qr]
    let layer = AVCaptureVideoPreviewLayer(session: session)
    layer.videoGravity = .resizeAspectFill
    layer.frame = view.bounds
    view.layer.insertSublayer(layer, at: 0)
    preview = layer
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      self?.session.startRunning()
    }
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    preview?.frame = view.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    if session.isRunning {
      DispatchQueue.global(qos: .userInitiated).async { [weak self] in
        self?.session.stopRunning()
      }
    }
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard let object = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
      let code = object.stringValue, !code.isEmpty
    else { return }
    onCode?(code)
  }
}

// MARK: - 网速测试 (Cloudflare, chart + latency/jitter/colo)

struct SpeedSample: Identifiable {
  let id = UUID()
  let second: Double
  let mbps: Double
  let phase: String
}

@MainActor
final class SpeedTester: NSObject, ObservableObject, URLSessionDataDelegate {
  @Published var samples: [SpeedSample] = []
  @Published var phase = "未开始"
  @Published var latencyMs: Double = 0
  @Published var jitterMs: Double = 0
  @Published var downloadMbps: Double = 0
  @Published var uploadMbps: Double = 0
  @Published var colo = "-"
  @Published var exitIP = "-"
  @Published var network = "-"
  @Published var busy = false

  private var received: Int64 = 0
  private var phaseStart = Date()
  private var lastSampleAt = Date()
  private var lastBytes: Int64 = 0
  private var continuation: CheckedContinuation<Void, Never>?

  func run() async {
    guard !busy else { return }
    busy = true
    samples = []
    downloadMbps = 0
    uploadMbps = 0
    defer { busy = false; phase = "完成" }
    await fetchMeta()
    await measureLatency()
    await measureDownload()
    await measureUpload()
  }

  private func fetchMeta() async {
    phase = "查询出口 / 机房…"
    guard let url = URL(string: "https://speed.cloudflare.com/meta"),
      let (data, _) = try? await URLSession.shared.data(from: url),
      let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else { return }
    exitIP = (doc["clientIp"] as? String) ?? "-"
    colo = (doc["colo"] as? String) ?? "-"
    let asn = (doc["asn"] as? NSNumber)?.stringValue ?? ""
    let org = (doc["asOrganization"] as? String) ?? ""
    let city = (doc["city"] as? String) ?? ""
    network = [asn.isEmpty ? "" : "AS" + asn, org, city]
      .filter { !$0.isEmpty }.joined(separator: " · ")
    if network.isEmpty { network = "-" }
  }

  private func measureLatency() async {
    phase = "延迟 / 抖动…"
    var times: [Double] = []
    for _ in 0..<10 {
      guard let url = URL(string: "https://speed.cloudflare.com/__down?bytes=0")
      else { break }
      let start = Date()
      if (try? await URLSession.shared.data(from: url)) != nil {
        times.append(Date().timeIntervalSince(start) * 1000)
      }
    }
    guard !times.isEmpty else { return }
    let sorted = times.sorted()
    latencyMs = sorted[sorted.count / 2]
    let mean = times.reduce(0, +) / Double(times.count)
    let variance = times.map { ($0 - mean) * ($0 - mean) }
      .reduce(0, +) / Double(times.count)
    jitterMs = variance.squareRoot()
  }

  private func measureDownload() async {
    phase = "下载测速…"
    received = 0
    lastBytes = 0
    phaseStart = Date()
    lastSampleAt = Date()
    guard let url = URL(string: "https://speed.cloudflare.com/__down?bytes=25000000")
    else { return }
    let config = URLSessionConfiguration.ephemeral
    let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
      continuation = cont
      session.dataTask(with: url).resume()
    }
    session.finishTasksAndInvalidate()
    let seconds = max(Date().timeIntervalSince(phaseStart), 0.01)
    downloadMbps = Double(received) * 8 / seconds / 1_000_000
  }

  private func measureUpload() async {
    phase = "上传测速…"
    let payload = Data(count: 10_000_000)
    guard let url = URL(string: "https://speed.cloudflare.com/__up") else { return }
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
    let start = Date()
    phaseStart = start
    lastSampleAt = start
    lastBytes = 0
    let config = URLSessionConfiguration.ephemeral
    let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
      continuation = cont
      session.uploadTask(with: request, from: payload).resume()
    }
    session.finishTasksAndInvalidate()
    let seconds = max(Date().timeIntervalSince(start), 0.01)
    uploadMbps = Double(payload.count) * 8 / seconds / 1_000_000
    samples.append(SpeedSample(
      second: Date().timeIntervalSince(start), mbps: uploadMbps, phase: "上传"))
  }

  nonisolated func urlSession(
    _ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data
  ) {
    Task { @MainActor in
      received += Int64(data.count)
      let now = Date()
      let dt = now.timeIntervalSince(lastSampleAt)
      if dt >= 0.25 {
        let mbps = Double(received - lastBytes) * 8 / dt / 1_000_000
        samples.append(SpeedSample(
          second: now.timeIntervalSince(phaseStart), mbps: mbps, phase: "下载"))
        lastBytes = received
        lastSampleAt = now
      }
    }
  }

  nonisolated func urlSession(
    _ session: URLSession, task: URLSessionTask,
    didSendBodyData bytesSent: Int64, totalBytesSent: Int64,
    totalBytesExpectedToSend: Int64
  ) {
    Task { @MainActor in
      let now = Date()
      let dt = now.timeIntervalSince(lastSampleAt)
      if dt >= 0.25 {
        let mbps = Double(totalBytesSent - lastBytes) * 8 / dt / 1_000_000
        samples.append(SpeedSample(
          second: now.timeIntervalSince(phaseStart), mbps: mbps, phase: "上传"))
        lastBytes = totalBytesSent
        lastSampleAt = now
      }
    }
  }

  nonisolated func urlSession(
    _ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?
  ) {
    Task { @MainActor in
      continuation?.resume()
      continuation = nil
    }
  }
}

struct SpeedTestFullView: View {
  @ObservedObject var model: TunnelModel
  @StateObject private var tester = SpeedTester()
  @State private var outbound = ""

  var body: some View {
    List {
      Section {
        LabeledContent("当前出站", value: model.displayNode?.name ?? "未选")
        Picker("测速出站", selection: $outbound) {
          Text("当前（\(model.displayNode?.name ?? "未选")）").tag("")
          ForEach(model.outboundChoices.filter { $0 != "block" }, id: \.self) {
            Text($0).tag($0)
          }
        }
        .onChange(of: outbound) { value in
          guard !value.isEmpty else { return }
          // Switch the Proxy selector (live via clash API when
          // connected, saved default otherwise), then test.
          let mainGroup = (model.profile?.groups ?? []).first {
            $0.tag.lowercased() == "proxy"
          }?.tag ?? "PROXY"
          model.selectGroupMember(groupTag: mainGroup, member: value)
        }
        Text(model.connected
          ? "经当前隧道测速；切换出站会真切换 PROXY 组选择并保存，测完不会自动切回。"
          : "未连接时测的是本地网络；先连接隧道再测节点速度。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("出站") }
      Section {
        Button(tester.busy ? "测速中… \(tester.phase)" : "开始测速") {
          Task { await tester.run() }
        }
        .buttonStyle(.borderedProminent)
        .disabled(tester.busy)
      }
      Section {
        Chart(tester.samples) { sample in
          LineMark(
            x: .value("秒", sample.second),
            y: .value("Mbps", sample.mbps)
          )
          .foregroundStyle(by: .value("阶段", sample.phase))
          .interpolationMethod(.catmullRom)
        }
        .chartForegroundStyleScale([
          "下载": Color.blue, "上传": Color.green,
        ])
        .frame(height: 180)
      } header: { MaoSectionHeader("速率曲线 Mbps（下载 / 上传）") }
      Section {
        LabeledContent("延迟", value: tester.latencyMs > 0
          ? String(format: "%.0f ms", tester.latencyMs) : "-")
        LabeledContent("抖动", value: tester.jitterMs > 0
          ? String(format: "%.0f ms", tester.jitterMs) : "-")
        LabeledContent("下载", value: tester.downloadMbps > 0
          ? String(format: "%.1f Mbps", tester.downloadMbps) : "-")
        LabeledContent("上传", value: tester.uploadMbps > 0
          ? String(format: "%.1f Mbps", tester.uploadMbps) : "-")
        LabeledContent("服务机房", value: tester.colo)
        LabeledContent("出口", value: tester.exitIP)
        LabeledContent("网络", value: tester.network)
      } header: { MaoSectionHeader("结果") }
    }
    .navigationTitle("网速测试")
  }
}

// MARK: - 配置列表 (multi-config, import ways, editors, export)

struct ConfigListView: View {
  @ObservedObject var model: TunnelModel
  @State private var message = ""
  @State private var newName = ""
  @State private var renaming: ProfileEntry?
  @State private var renameText = ""
  @State private var importURL = ""
  @State private var showURLImport = false
  @State private var showCreateEmpty = false
  @State private var showPasteSheet = false
  @State private var pasteText = ""
  @State private var importingFile = false
  @State private var scanning = false
  @State private var busy = false
  @State private var openTextEditor = false
  @State private var openVisualEditor = false

  private static let isoFormatter = ISO8601DateFormatter()
  private static let relativeFormatter: RelativeDateTimeFormatter = {
    let f = RelativeDateTimeFormatter()
    f.locale = Locale(identifier: "zh_CN")
    f.unitsStyle = .full
    return f
  }()

  private func hasRemoteSource(_ entry: ProfileEntry) -> Bool {
    guard let url = entry.sourceURL else { return false }
    return !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
  }

  private func switchIfNeeded(_ entry: ProfileEntry) -> Bool {
    if model.currentProfileID == entry.id { return true }
    model.switchProfile(entry)
    let ok = model.currentProfileID == entry.id
    message = ok
      ? "已切换到 \(entry.name)，重连生效"
      : (model.error ?? "切换失败，配置未通过校验")
    return ok
  }

  private func refreshAllSubscriptions() {
    let subs = model.profiles.filter { hasRemoteSource($0) }
    guard !subs.isEmpty else {
      message = "没有可更新的订阅配置"
      return
    }
    Task {
      busy = true
      var okCount = 0
      var lastMsg = ""
      for entry in subs {
        let res = await model.updateProfile(entry)
        lastMsg = res
        if !res.contains("失败") { okCount += 1 }
      }
      busy = false
      message = subs.count == 1
        ? lastMsg
        : "已刷新 \(okCount)/\(subs.count) 个订阅配置"
    }
  }

  private func rowIcon(_ systemName: String, color: Color) -> some View {
    Image(systemName: systemName)
      .font(.system(size: 14, weight: .semibold))
      .foregroundColor(.white)
      .frame(width: 28, height: 28)
      .background(color)
      .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
  }

  private func actionRow(_ title: String, icon: String, color: Color) -> some View {
    HStack(spacing: 12) {
      rowIcon(icon, color: color)
      Text(title)
        .foregroundColor(.accentColor)
      Spacer()
    }
    .contentShape(Rectangle())
  }

  var body: some View {
    List {
      // MARK: - 配置文件
      Section {
        if model.profiles.isEmpty {
          Text("还没有保存的配置，用下面方式创建或导入。")
            .font(.footnote).foregroundColor(.secondary)
        }
        ForEach(model.profiles) { entry in
          let isCurrent = entry.id == model.currentProfileID
          let isSub = hasRemoteSource(entry)
          HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
              Text(entry.name)
                .font(.body)
                .foregroundColor(.primary)
                .lineLimit(1)
              Text((isSub ? "最后更新：" : "最后修改：") + formattedRelative(entry.updatedAt))
                .font(.footnote)
                .foregroundColor(.secondary)
            }
            Spacer()
            if isCurrent {
              Image(systemName: "checkmark")
                .font(.body.weight(.semibold))
                .foregroundColor(.accentColor)
            }
          }
          .contentShape(Rectangle())
          .onTapGesture {
            _ = switchIfNeeded(entry)
          }
          .swipeActions(edge: .trailing) {
            Button("删除", role: .destructive) {
              model.deleteProfile(entry)
            }
            Button("复制") { model.duplicateProfile(entry) }
              .tint(.blue)
            Button("重命名") {
              renaming = entry
              renameText = entry.name
            }.tint(.orange)
          }
          .contextMenu {
            Button {
              if switchIfNeeded(entry) { openTextEditor = true }
            } label: {
              Label("编辑", systemImage: "pencil")
            }
            Button {
              if switchIfNeeded(entry) { openVisualEditor = true }
            } label: {
              Label("可视化编辑器", systemImage: "face.smiling")
            }
            Button {
              renaming = entry
              renameText = entry.name
            } label: {
              Label("重命名", systemImage: "character.cursor.ibeam")
            }
            if isSub {
              Button {
                Task {
                  busy = true
                  message = await model.updateProfile(entry)
                  busy = false
                }
              } label: {
                Label("更新订阅", systemImage: "arrow.clockwise")
              }
            }
            Button {
              model.duplicateProfile(entry)
            } label: {
              Label("复制", systemImage: "doc.on.doc")
            }
            ShareLink(item: entry.text) {
              Label("导出 YAML", systemImage: "square.and.arrow.up")
            }
            Divider()
            Button(role: .destructive) {
              model.deleteProfile(entry)
            } label: {
              Label("删除", systemImage: "trash")
            }
          }
        }
      } header: {
        MaoSectionHeader("配置文件")
      }

      // MARK: - 导入
      Section {
        Button {
          importURL = ""
          newName = ""
          showURLImport = true
        } label: {
          actionRow("从 URL 下载", icon: "arrow.down.doc.fill", color: .indigo)
        }
        Button {
          scanning = true
        } label: {
          actionRow("从二维码下载", icon: "qrcode.viewfinder", color: .indigo)
        }
        Button {
          importingFile = true
        } label: {
          actionRow("从文件中导入", icon: "square.and.arrow.down.fill", color: .indigo)
        }
        Button {
          pasteText = ""
          newName = ""
          showPasteSheet = true
        } label: {
          actionRow("粘贴导入", icon: "doc.on.clipboard.fill", color: .purple)
        }
      } header: {
        MaoSectionHeader("导入")
      }

      // MARK: - 编辑
      Section {
        NavigationLink(destination: ConfigTextEditorView(model: model)) {
          actionRow("编辑", icon: "square.and.pencil", color: .blue)
        }
        NavigationLink(destination: VisualEditorView(model: model)) {
          actionRow("可视化编辑器", icon: "face.smiling.fill", color: .blue)
        }
      } header: {
        MaoSectionHeader("编辑")
      }

      // MARK: - 创建
      Section {
        Button {
          importURL = ""
          newName = ""
          showURLImport = true
        } label: {
          actionRow("从服务提供商链接创建", icon: "link.badge.plus", color: .teal)
        }
        Button {
          newName = ""
          showCreateEmpty = true
        } label: {
          actionRow("创建一个空的配置文件", icon: "doc.badge.plus", color: .teal)
        }
        Button {
          model.saveCurrentAsProfile(name: "")
          message = "已复制当前配置"
        } label: {
          actionRow("复制当前配置", icon: "plus.square.on.square.fill", color: .green)
        }
      } header: {
        MaoSectionHeader("创建")
      }

      // MARK: - 导出
      Section {
        ShareLink(item: model.yamlText) {
          actionRow("导出", icon: "square.and.arrow.up.fill", color: .orange)
        }
      } header: {
        MaoSectionHeader("导出")
      }

      if !message.isEmpty {
        Section {
          Text(message)
            .font(.caption)
            .foregroundColor(.secondary)
        }
      }
    }
    .navigationTitle("配置列表")
    .toolbar {
      ToolbarItem(placement: .navigationBarTrailing) {
        Button {
          refreshAllSubscriptions()
        } label: {
          if busy {
            ProgressView()
          } else {
            Image(systemName: "arrow.clockwise")
          }
        }
        .disabled(busy)
        .accessibilityLabel("更新全部订阅配置")
      }
    }
    .background(
      Group {
        NavigationLink(
          destination: ConfigTextEditorView(model: model),
          isActive: $openTextEditor
        ) { EmptyView() }
        NavigationLink(
          destination: VisualEditorView(model: model),
          isActive: $openVisualEditor
        ) { EmptyView() }
      }
      .hidden()
    )
    .alert("从 URL 下载配置", isPresented: $showURLImport) {
      TextField("https://… 订阅或配置链接", text: $importURL)
        .autocapitalization(.none)
      TextField("配置名称（可选）", text: $newName)
      Button("下载") {
        let url = importURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !url.isEmpty else { return }
        Task {
          busy = true
          message = await model.importFromURL(url, name: name)
          busy = false
        }
      }
      Button("取消", role: .cancel) {}
    }
    .alert("创建空配置", isPresented: $showCreateEmpty) {
      TextField("配置名称（可选）", text: $newName)
      Button("创建") {
        model.createEmptyProfile(name: newName)
        newName = ""
        message = "空配置已创建并切换，可用可视化编辑器加节点"
      }
      Button("取消", role: .cancel) {}
    }
    .alert("重命名配置", isPresented: Binding(
      get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
      TextField("名称", text: $renameText)
      Button("保存") {
        if let renaming {
          model.renameProfile(renaming, name: renameText)
        }
        renaming = nil
      }
      Button("取消", role: .cancel) { renaming = nil }
    }
    .sheet(isPresented: $showPasteSheet) {
      NavigationView {
        Form {
          Section {
            TextField("配置名称（可选）", text: $newName)
          }
          Section {
            TextEditor(text: $pasteText)
              .font(.system(.footnote, design: .monospaced))
              .frame(minHeight: 240)
          } header: {
            Text("YAML 或 JSON 内容")
          }
        }
        .navigationTitle("粘贴导入")
        .toolbar {
          ToolbarItem(placement: .cancellationAction) {
            Button("取消") { showPasteSheet = false }
          }
          ToolbarItem(placement: .confirmationAction) {
            Button("导入") {
              message = model.importAny(pasteText, name: newName)
              pasteText = ""
              newName = ""
              showPasteSheet = false
            }
            .disabled(pasteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
          }
        }
      }
    }
    .fileImporter(isPresented: $importingFile,
                  allowedContentTypes: [.json, .plainText, .yaml]) { result in
      if case .success(let url) = result,
        url.startAccessingSecurityScopedResource(),
        let text = try? String(contentsOf: url, encoding: .utf8)
      {
        message = model.importAny(
          text, name: url.deletingPathExtension().lastPathComponent)
        url.stopAccessingSecurityScopedResource()
      }
    }
    .sheet(isPresented: $scanning) {
      NavigationView {
        QRScannerView { code in
          scanning = false
          let text = code.trimmingCharacters(in: .whitespacesAndNewlines)
          if text.hasPrefix("http://") || text.hasPrefix("https://") {
            Task {
              busy = true
              message = await model.importFromURL(text, name: newName)
              busy = false
            }
          } else if text.contains("://") {
            message = model.addProfileNode(link: text, meta: [:])
              ? "扫码节点已加入当前配置" : (model.error ?? "节点添加失败")
          } else {
            message = model.importAny(text, name: newName)
          }
        }
        .navigationTitle("二维码导入")
        .toolbar {
          ToolbarItem(placement: .cancellationAction) {
            Button("取消") { scanning = false }
          }
        }
      }
    }
  }

  private func formattedRelative(_ iso: String) -> String {
    guard let date = Self.isoFormatter.date(from: iso) else {
      return iso.isEmpty ? "未知" : iso
    }
    return Self.relativeFormatter.localizedString(for: date, relativeTo: Date())
  }
}

/// Text editor for the current YAML (same save path as 设置→配置文件).
struct ConfigTextEditorView: View {
  @ObservedObject var model: TunnelModel
  @State private var draft = ""
  @State private var message = ""
  var body: some View {
    VStack(spacing: 8) {
      TextEditor(text: $draft)
        .font(.system(.footnote, design: .monospaced))
        .border(Color.secondary.opacity(0.3))
      if !message.isEmpty {
        Text(message).font(.footnote).foregroundColor(.secondary)
      }
      if let error = model.error {
        Text(error).font(.footnote).foregroundColor(.red)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
      if let warning = model.validationWarning {
        Text(warning).font(.footnote).foregroundColor(.orange)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
      HStack {
        Button("保存并校验") {
          message = model.saveProfile(draft) ? "已保存，重连生效" : ""
        }
        .buttonStyle(.borderedProminent)
        ShareLink(item: draft) { Text("导出") }
          .buttonStyle(.bordered)
      }
    }
    .padding()
    .navigationTitle("文本编辑")
    .onAppear { if draft.isEmpty { draft = model.yamlText } }
  }
}

/// Visual editor: mode/final plus entry points to the structured
/// editors (proxy / rules / DNS), all writing back to YAML.
struct VisualEditorView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    List {
      Section {
        LabeledContent("配置名", value: model.profile?.name ?? "mao")
        Picker("模式", selection: Binding(
          get: { model.mode },
          set: { model.setMode($0) }
        )) {
          Text("规则").tag("rule")
          Text("全局").tag("global")
          Text("直连").tag("direct")
        }
        Picker("兜底 MATCH", selection: Binding(
          get: { model.profile?.final ?? "Proxy" },
          set: { value in
            model.mutateProfile { $0["final"] = value }
            model.syncRulesToYAML()
          }
        )) {
          ForEach(model.outboundChoices, id: \.self) { Text($0).tag($0) }
        }
      } header: { MaoSectionHeader("基本") }
      Section {
        NavigationLink(destination: ProxyListView(model: model)) {
          Label("代理节点（\(model.profileNodes.count)）", systemImage: "paperplane.fill")
        }
        NavigationLink(destination: RulesListView(model: model)) {
          Label("分流规则（\(model.profile?.rules?.count ?? 0)）",
                systemImage: "arrow.triangle.branch")
        }
        NavigationLink(destination: DNSSettingsView(model: model)) {
          Label("DNS 设置", systemImage: "globe")
        }
        NavigationLink(destination: ConfigTextEditorView(model: model)) {
          Label("YAML 文本", systemImage: "doc.text")
        }
      } header: { MaoSectionHeader("结构化编辑") }
      Section {
        Text("可视化编辑保存即写回 YAML；YAML 锚点/注释在结构化编辑后会被重新生成覆盖，纯文本编辑则完整保留。")
          .font(.footnote).foregroundColor(.secondary)
      }
    }
    .navigationTitle("可视化编辑器")
  }
}

// MARK: - 网络设置 (Stash network settings)

struct NetworkSettingsView: View {
  @ObservedObject var model: TunnelModel
  @State private var mixedPortText = ""

  var body: some View {
    Form {
      Section {
        HStack {
          Text("mixed-port")
          Spacer()
          TextField("7890", text: $mixedPortText)
            .keyboardType(.numberPad)
            .multilineTextAlignment(.trailing)
            .frame(width: 90)
            .onSubmit { saveMixedPort() }
        }
        Text("混合端口仅监听本机 127.0.0.1（不开放局域网），自动避开保留端口 9090 / 18081–18083。重连生效。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("混合端口") }
      Section {
        Toggle("切换时打断连接", isOn: Binding(
          get: { model.switchBreaksConnections },
          set: { model.setSwitchBreaksConnections($0) }))
        Text("开启后切换节点会断开全部现有连接，流量立即走新节点；关闭则旧连接继续走旧节点直到自然结束。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("节点切换") }
      Section {
        Picker("测试方法", selection: Binding(
          get: { model.delayMethod },
          set: { model.setDelayMethod($0) }
        )) {
          Text("HTTP GET（经代理）").tag("get")
          Text("TCP 连接（直连节点）").tag("tcp")
        }
        Stepper("并发数 \(model.delayConcurrency)", value: Binding(
          get: { model.delayConcurrency },
          set: { model.setDelayConcurrency($0) }
        ), in: 1...5)
        Button("测试全部节点延迟") { model.testAllDelays() }
          .disabled(!model.connected)
        if !model.connected {
          Text("连接后可测速。").font(.footnote).foregroundColor(.secondary)
        }
      } header: { MaoSectionHeader("延迟测试") }
      Section {
        Toggle("启用 fallback", isOn: Binding(
          get: { !(model.profile?.dns?.fallback ?? []).isEmpty },
          set: { on in
            model.setDNSList("fallback",
              on ? ["https://1.1.1.1/dns-query"] : [])
          }))
        NavigationLink(destination: DNSSettingsView(model: model)) {
          Text("编辑 fallback / fallback-filter")
        }
      } header: { MaoSectionHeader("Fallback DNS") }
      Section {
        Toggle("域名嗅探（sniffer）", isOn: Binding(
          get: { model.profile?.sniffer ?? true },
          set: { model.setSniffer($0) }))
        Toggle("IPv6", isOn: Binding(
          get: { model.profile?.ipv6 ?? true },
          set: { model.setIPv6($0) }))
        Text("嗅探识别 TLS/HTTP 域名用于分流；IPv6 关闭后内核只走 IPv4。改后重连生效。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("嗅探与协议") }
    }
    .navigationTitle("网络设置")
    .onAppear {
      mixedPortText = model.profile?.mixed_port.map(String.init) ?? ""
    }
  }

  private func saveMixedPort() {
    let port = Int(mixedPortText) ?? 0
    model.setMixedPort(port)
  }
}
