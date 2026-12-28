import SwiftUI
import UniformTypeIdentifiers

/// Stash-style shell: 首页 / 策略组 / 工具 / 设置 (2026-12-28 按
/// 用户发的 Stash 截图重排)。覆写/改写/MitM/脚本先占位可点，
/// 功能分阶段补齐，进度见 README 路线清单。
struct ContentView: View {
  @StateObject private var model = TunnelModel()

  var body: some View {
    TabView {
      HomeView(model: model)
        .tabItem { Label("首页", systemImage: "house.fill") }
      GroupsView(model: model)
        .tabItem { Label("策略组", systemImage: "list.bullet.rectangle.fill") }
      ToolsView(model: model)
        .tabItem { Label("工具", systemImage: "briefcase.fill") }
      SettingsView(model: model)
        .tabItem { Label("设置", systemImage: "gearshape.fill") }
    }
    .task { await model.load() }
  }
}

private struct Card<Content: View>: View {
  @ViewBuilder var content: Content
  var body: some View {
    content
      .padding(16)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(Color.secondary.opacity(0.12))
      .cornerRadius(16)
  }
}

private func formatBytes(_ value: Int64) -> String {
  let units = ["B", "KB", "MB", "GB", "TB"]
  var v = Double(value)
  var i = 0
  while v >= 1024, i < units.count - 1 { v /= 1024; i += 1 }
  return i == 0 ? "\(value) B" : String(format: "%.1f %@", v, units[i])
}

private func modeName(_ mode: String) -> String {
  switch mode {
  case "global": return "全局"
  case "direct": return "直连"
  default: return "规则"
  }
}

// MARK: 首页

private struct HomeView: View {
  @ObservedObject var model: TunnelModel
  @State private var featureSheet: String?
  @State private var exitIP = ""
  @State private var fetchingIP = false

  var body: some View {
    NavigationView {
      ScrollView {
        VStack(spacing: 14) {
          header
          connectCard
          featureGrid
          subscriptionCard
          exitCard
          networkCard
          if let error = model.error {
            Text(error).font(.footnote).foregroundColor(.red)
              .frame(maxWidth: .infinity, alignment: .leading)
          }
        }
        .padding()
      }
      .navigationBarHidden(true)
      .sheet(isPresented: Binding(
        get: { featureSheet != nil },
        set: { if !$0 { featureSheet = nil } }
      )) {
        FeaturePlaceholderView(title: featureSheet ?? "")
      }
      .task {
        while !Task.isCancelled {
          await model.fetchStats()
          try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
      }
    }
  }

  private var header: some View {
    HStack {
      Image(systemName: "doc.on.doc")
      Text(model.profile?.name ?? "mao")
        .font(.headline).lineLimit(1)
      Spacer()
      Menu {
        Button("规则") { model.setMode("rule") }
        Button("全局") { model.setMode("global") }
        Button("直连") { model.setMode("direct") }
      } label: {
        HStack(spacing: 2) {
          Text(modeName(model.mode))
          Image(systemName: "chevron.down").font(.caption)
        }
        .foregroundColor(.primary)
      }
    }
  }

  private var connectCard: some View {
    Button {
      Task { if model.connected { model.stop() } else { await model.start() } }
    } label: {
      VStack(alignment: .leading, spacing: 6) {
        Text(model.statusText)
          .font(.system(size: 30, weight: .bold))
          .foregroundColor(model.connected ? .green : .primary)
        if let node = model.selected {
          Text("\(node.name) · \(node.protocolName) · \(node.server):\(String(node.port))")
            .font(.subheadline).foregroundColor(.secondary)
        } else {
          Text("先到「策略组」页添加节点")
            .font(.subheadline).foregroundColor(.secondary)
        }
        Text(model.connected ? "轻点断开" : "轻点连接")
          .font(.subheadline).foregroundColor(.secondary)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(20)
      .background(Color.secondary.opacity(0.12))
      .cornerRadius(16)
    }
    .disabled(model.selected == nil || model.connecting)
  }

  private var featureGrid: some View {
    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 14) {
      FeatureTile(title: "覆写", icon: "star.fill", color: .purple,
                  storageKey: "feature.override") { featureSheet = "覆写" }
      FeatureTile(title: "改写", icon: "hammer.fill", color: .purple,
                  storageKey: "feature.rewrite") { featureSheet = "改写" }
      FeatureTile(title: "MitM", icon: "lock.fill", color: .blue,
                  storageKey: "feature.mitm") { featureSheet = "MitM" }
      FeatureTile(title: "脚本", icon: "function", color: .blue,
                  storageKey: "feature.script") { featureSheet = "脚本" }
    }
  }

  private var subscriptionCard: some View {
    Card {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Image(systemName: "bell.badge.fill").foregroundColor(.red)
          Text("订阅").font(.headline)
          Spacer()
          Text(model.subscriptionURL.isEmpty ? "未配置" : "已配置")
            .font(.caption).foregroundColor(.secondary)
        }
        if model.subscriptionURL.isEmpty {
          Text("到「设置」页填订阅链接远程更新节点")
            .font(.caption).foregroundColor(.secondary)
        } else {
          Text(URL(string: model.subscriptionURL)?.host ?? "订阅")
            .font(.subheadline)
          HStack {
            Text("本次流量 \(formatBytes(model.uploadTotal + model.downloadTotal))")
            Spacer()
            Text("节点 \(model.nodes.count + model.profileNodes.count)")
          }
          .font(.caption).foregroundColor(.secondary)
          ProgressView(value: min(Double(model.uploadTotal + model.downloadTotal), 1),
                       total: 1)
            .tint(.red)
        }
      }
    }
  }

  private var exitCard: some View {
    Card {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Image(systemName: "globe.asia.australia.fill").foregroundColor(.pink)
          Text("代理").font(.headline)
          Spacer()
          Button(fetchingIP ? "查询中…" : "查出口 IP") { fetchExitIP() }
            .font(.caption)
            .disabled(fetchingIP)
        }
        Text(exitIP.isEmpty ? "未查询" : exitIP)
          .font(.title3).fontWeight(.semibold)
        Text(model.connected
          ? "当前出口（经隧道查询）"
          : "未连接，查到的是本地出口")
          .font(.caption).foregroundColor(.secondary)
      }
    }
  }

  private var networkCard: some View {
    Card {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Image(systemName: "arrow.up.arrow.down.square.fill")
            .foregroundColor(.orange)
          Text("网络").font(.headline)
          Spacer()
          Text("连接数 \(model.connectionCount)")
            .font(.caption).foregroundColor(.secondary)
        }
        HStack {
          VStack(alignment: .leading, spacing: 2) {
            Text("↓ \(formatBytes(model.downloadSpeed))/s").font(.headline)
            Text("下载 \(formatBytes(model.downloadTotal))")
              .font(.caption).foregroundColor(.secondary)
          }
          Spacer()
          VStack(alignment: .leading, spacing: 2) {
            Text("↑ \(formatBytes(model.uploadSpeed))/s").font(.headline)
            Text("上传 \(formatBytes(model.uploadTotal))")
              .font(.caption).foregroundColor(.secondary)
          }
        }
        Text("sing-box 引擎连接后每 2 秒刷新。")
          .font(.caption).foregroundColor(.secondary)
      }
    }
  }

  private func fetchExitIP() {
    fetchingIP = true
    Task {
      defer { fetchingIP = false }
      if let url = URL(string: "https://api.ipify.org"),
        let (data, _) = try? await URLSession.shared.data(from: url),
        let text = String(data: data, encoding: .utf8)
      {
        exitIP = text.trimmingCharacters(in: .whitespacesAndNewlines)
      } else {
        exitIP = "查询失败"
      }
    }
  }
}

/// One of the four Stash home tiles. The switch state persists;
/// tapping the tile opens the (placeholder) feature page. Real
/// override/rewrite/MitM/script engines land in later phases.
private struct FeatureTile: View {
  let title: String
  let icon: String
  let color: Color
  let onTap: () -> Void
  @AppStorage var on: Bool
  init(title: String, icon: String, color: Color, storageKey: String,
       onTap: @escaping () -> Void) {
    self.title = title
    self.icon = icon
    self.color = color
    self.onTap = onTap
    _on = AppStorage(wrappedValue: false, storageKey)
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      HStack {
        Image(systemName: icon)
          .foregroundColor(.white)
          .frame(width: 36, height: 36)
          .background(color)
          .clipShape(Circle())
        Spacer()
        Toggle("", isOn: $on).labelsHidden()
      }
      Text(title).font(.headline)
    }
    .padding(16)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Color.secondary.opacity(0.12))
    .cornerRadius(16)
    .contentShape(Rectangle())
    .onTapGesture { onTap() }
  }
}

private struct FeaturePlaceholderView: View {
  let title: String
  @Environment(\.presentationMode) private var presentation
  private var detail: String {
    switch title {
    case "覆写": return "覆写（Override）模块：远程/本地模块合并进配置。规划中，分阶段补齐。"
    case "改写": return "HTTP 改写：URL 改写、头部改写、正文改写、模拟响应。规划中，需 MitM 先落地。"
    case "MitM": return "MitM CA 证书：生成、安装、信任、主机名列表。规划中。"
    case "脚本": return "脚本：脚本集、脚本改写、面板、定时脚本。规划中，需 MitM 先落地。"
    default: return "规划中，分阶段补齐。"
    }
  }
  var body: some View {
    NavigationView {
      VStack(alignment: .leading, spacing: 12) {
        Text(detail)
        Text("开关状态已保存，功能上线后直接生效。进度见仓库 README 路线清单。")
          .font(.caption).foregroundColor(.secondary)
        Spacer()
      }
      .padding()
      .frame(maxWidth: .infinity, alignment: .leading)
      .navigationTitle(title)
      .toolbar {
        Button("关闭") { presentation.wrappedValue.dismiss() }
      }
    }
  }
}

// MARK: 策略组

private func groupIcon(_ tag: String) -> (String, Color) {
  let lower = tag.lowercased()
  if lower.contains("direct") || tag.contains("直连") { return ("target", .teal) }
  if lower.contains("proxy") || tag.contains("代理") { return ("paperplane.fill", .orange) }
  if lower.contains("youtube") { return ("play.rectangle.fill", .red) }
  if lower.contains("gemini") || lower.contains("ai") || lower.contains("chatgpt") {
    return ("sparkles", .purple)
  }
  if lower.contains("meta") || lower.contains("facebook") || lower.contains("instagram") {
    return ("person.2.fill", .blue)
  }
  if lower.contains("telegram") { return ("paperplane.circle.fill", .blue) }
  if lower.contains("apple") { return ("apple.logo", .gray) }
  if lower.contains("google") { return ("magnifyingglass.circle.fill", .red) }
  if lower.contains("auto") || tag.contains("自动") { return ("arrow.triangle.2.circlepath", .green) }
  if lower.contains("bank") || tag.contains("银行") { return ("building.columns.fill", .indigo) }
  if lower.contains("steam") || lower.contains("game") { return ("gamecontroller.fill", .indigo) }
  if lower.contains("tiktok") { return ("music.note", .pink) }
  if lower.contains("netflix") || lower.contains("disney") { return ("film.fill", .red) }
  if lower.contains("spotify") { return ("music.note.list", .green) }
  if lower.contains("github") { return ("chevron.left.forwardslash.chevron.right", .gray) }
  return ("circle.circle.fill", .blue)
}

private struct GroupsView: View {
  @ObservedObject var model: TunnelModel
  @State private var pasted = ""
  @State private var showingPaste = false
  var body: some View {
    NavigationView {
      List {
        if let groups = model.profile?.groups, !groups.isEmpty {
          Section("策略组") {
            ForEach(groups) { group in
              NavigationLink(destination: GroupDetailView(model: model, groupTag: group.tag)) {
                HStack(spacing: 12) {
                  let (icon, color) = groupIcon(group.tag)
                  Image(systemName: icon)
                    .foregroundColor(color)
                    .font(.title3)
                    .frame(width: 32)
                  VStack(alignment: .leading, spacing: 2) {
                    Text(group.tag).font(.headline)
                    Text(group.type == "urltest"
                      ? "自动测速 · \(group.outbounds.count) 个成员"
                      : "\(group.default ?? group.outbounds.first ?? "") · \(group.outbounds.count) 个成员")
                      .font(.caption).foregroundColor(.secondary)
                  }
                }
                .padding(.vertical, 6)
              }
              .listRowBackground(Color.secondary.opacity(0.12))
            }
          }
        }
        if !model.profileNodes.isEmpty {
          Section("配置节点") {
            ForEach(Array(model.profileNodes.enumerated()), id: \.element.id) { idx, node in
              Button { model.selectProfileNode(node) } label: {
                nodeRow(node, tag: model.profileNodeTags[idx])
              }
            }
          }
        }
        Section("手动节点") {
          ForEach(model.nodes) { node in
            Button { model.select(node) } label: { nodeRow(node, tag: nil) }
          }
          .onDelete { model.delete(at: $0) }
          if model.nodes.isEmpty {
            Text("点右上 + 粘贴链接添加（tsubasa / Hy2 / AnyTLS / Reality）")
              .font(.caption).foregroundColor(.secondary)
          }
        }
      }
      .navigationTitle("策略组")
      .toolbar {
        Button { showingPaste = true } label: {
          Image(systemName: "plus.circle")
        }
      }
      .sheet(isPresented: $showingPaste) {
        NavigationView {
          VStack {
            TextEditor(text: $pasted)
              .font(.system(.footnote, design: .monospaced))
              .border(Color.secondary.opacity(0.3))
            Text("支持 tsubasa://、hysteria2://、anytls://、vless://（Reality），一行一条")
              .font(.caption).foregroundColor(.secondary)
          }
          .padding()
          .navigationTitle("添加节点")
          .toolbar {
            ToolbarItem(placement: .cancellationAction) {
              Button("取消") { showingPaste = false }
            }
            ToolbarItem(placement: .confirmationAction) {
              Button("添加") {
                model.addLinks(pasted)
                pasted = ""
                showingPaste = false
              }
            }
          }
        }
      }
    }
  }

  private func nodeRow(_ node: NodeItem, tag: String?) -> some View {
    HStack {
      Image(systemName: node.isSingBox ? "bolt.horizontal.circle" : "waveform.circle")
        .foregroundColor(.accentColor)
      VStack(alignment: .leading) {
        Text(node.name).foregroundColor(.primary)
        Text("\(node.protocolName) · \(node.server):\(String(node.port))")
          .font(.caption).foregroundColor(.secondary)
      }
      Spacer()
      if let tag { delayLabel(model, tag: tag) }
      if model.selected?.id == node.id {
        Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
      }
    }
  }
}

/// Latency badge from the clash API delay test. @MainActor because
/// TunnelModel is main-actor-isolated; a free function is nonisolated
/// by default and cannot read its @Published properties.
@MainActor
private func delayLabel(_ model: TunnelModel, tag: String) -> some View {
  Group {
    if model.testingTags.contains(tag) {
      ProgressView()
    } else if let delay = model.delays[tag] {
      Text(delay < 0 ? "超时" : "\(delay) ms")
        .font(.caption)
        .foregroundColor(delay < 0 ? .red : (delay < 300 ? .green : .orange))
    }
  }
}

/// One policy group: selector members are tappable (saved as the
/// group default, live-switched when connected); urltest members
/// are display-only because the engine picks the fastest itself.
private struct GroupDetailView: View {
  @ObservedObject var model: TunnelModel
  let groupTag: String
  var group: ProfileDoc.Group? {
    model.profile?.groups?.first { $0.tag == groupTag }
  }
  var body: some View {
    List {
      if let group {
        Section {
          ForEach(group.outbounds, id: \.self) { member in
            memberRow(group: group, member: member)
          }
        } header: {
          Text(group.type == "urltest" ? "自动测速，引擎选最快" : "点选成员，重连生效")
        } footer: {
          Text("测速需要先连接 sing-box 节点。")
        }
      } else {
        Text("策略组不存在").foregroundColor(.secondary)
      }
    }
    .navigationTitle(groupTag)
  }

  @ViewBuilder
  private func memberRow(group: ProfileDoc.Group, member: String) -> some View {
    let isCurrent = group.type == "selector"
      && (group.default ?? group.outbounds.first) == member
    HStack {
      VStack(alignment: .leading, spacing: 2) {
        Text(member)
        Text(memberKind(member)).font(.caption).foregroundColor(.secondary)
      }
      Spacer()
      delayLabel(model, tag: member)
      Button("测速") { model.testDelay(tag: member) }
        .font(.caption)
        .buttonStyle(.bordered)
      if isCurrent {
        Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
      }
    }
    .contentShape(Rectangle())
    .onTapGesture {
      if group.type == "selector" {
        model.selectGroupMember(groupTag: group.tag, member: member)
      }
    }
  }

  private func memberKind(_ member: String) -> String {
    if member == "direct" { return "直连" }
    if member == "block" { return "拦截" }
    if let idx = model.profileNodeTags.firstIndex(of: member) {
      let node = model.profileNodes[idx]
      return "\(node.protocolName) · \(node.server):\(String(node.port))"
    }
    if (model.profile?.groups ?? []).contains(where: { $0.tag == member }) {
      return "策略组"
    }
    return "出站"
  }
}

// MARK: 工具

private struct ToolRow: View {
  let title: String
  let icon: String
  let color: Color
  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: icon)
        .foregroundColor(.white)
        .frame(width: 30, height: 30)
        .background(color)
        .cornerRadius(7)
      Text(title)
    }
  }
}

private struct ToolsView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
      List {
        Section("实用") {
          NavigationLink(destination: LogsView(model: model)) {
            ToolRow(title: "日志", icon: "doc.text.magnifyingglass", color: .blue)
          }
          NavigationLink(destination: DNSLookupView()) {
            ToolRow(title: "检视 DNS", icon: "list.clipboard", color: .green)
          }
          NavigationLink(destination: SpeedTestView()) {
            ToolRow(title: "网速测试", icon: "gauge", color: .teal)
          }
          NavigationLink(destination: RulesView(model: model)) {
            ToolRow(title: "规则与 DNS", icon: "arrow.triangle.branch", color: .indigo)
          }
        }
        Section("诊断") {
          NavigationLink(destination: SystemInfoView(model: model)) {
            ToolRow(title: "系统信息", icon: "info.circle.fill", color: .cyan)
          }
          ToolRow(title: "HTTP 抓包（规划中）", icon: "camera.viewfinder", color: .red)
            .foregroundColor(.secondary)
          ToolRow(title: "终端（规划中）", icon: "terminal.fill", color: .purple)
            .foregroundColor(.secondary)
          ToolRow(title: "网络诊断（规划中）", icon: "stethoscope", color: .red)
            .foregroundColor(.secondary)
          ToolRow(title: "路由追踪（规划中）", icon: "point.3.connected.trianglepath.dotted", color: .orange)
            .foregroundColor(.secondary)
        }
      }
      .navigationTitle("工具")
    }
  }
}

private struct DNSLookupView: View {
  @State private var domain = "www.google.com"
  @State private var result = ""
  @State private var busy = false
  var body: some View {
    Form {
      Section("域名") {
        TextField("域名", text: $domain)
          .autocapitalization(.none)
          .keyboardType(.URL)
        Button(busy ? "查询中…" : "查询（DoH）") { lookup() }
          .disabled(busy || domain.isEmpty)
      }
      if !result.isEmpty {
        Section("结果") {
          Text(result)
            .font(.system(.caption, design: .monospaced))
            .textSelection(.enabled)
        }
      }
    }
    .navigationTitle("检视 DNS")
  }
  private func lookup() {
    busy = true
    Task {
      defer { busy = false }
      var lines: [String] = []
      for type in ["A", "AAAA"] {
        var components = URLComponents(string: "https://dns.google/resolve")
        components?.queryItems = [
          URLQueryItem(name: "name", value: domain),
          URLQueryItem(name: "type", value: type),
        ]
        guard let url = components?.url,
          let (data, _) = try? await URLSession.shared.data(from: url),
          let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
          lines.append("\(type): 查询失败")
          continue
        }
        let answers = (doc["Answer"] as? [[String: Any]]) ?? []
        if answers.isEmpty {
          lines.append("\(type): 无记录")
        } else {
          for answer in answers {
            let value = answer["data"] as? String ?? ""
            let ttl = (answer["TTL"] as? NSNumber)?.intValue ?? 0
            lines.append("\(type) \(value) TTL \(ttl)")
          }
        }
      }
      result = lines.joined(separator: "\n")
    }
  }
}

private struct SpeedTestView: View {
  @State private var result = ""
  @State private var busy = false
  var body: some View {
    Form {
      Section {
        Button(busy ? "测速中…" : "开始测速（下载 10 MB）") { run() }
          .disabled(busy)
        if !result.isEmpty { Text(result) }
        Text("经当前网络（连隧道时测的是隧道速度），用 Cloudflare 测速端点。")
          .font(.caption).foregroundColor(.secondary)
      }
    }
    .navigationTitle("网速测试")
  }
  private func run() {
    busy = true
    result = ""
    Task {
      defer { busy = false }
      guard let url = URL(string: "https://speed.cloudflare.com/__down?bytes=10000000") else { return }
      let started = Date()
      if let (data, _) = try? await URLSession.shared.data(from: url) {
        let seconds = max(Date().timeIntervalSince(started), 0.01)
        let mbps = Double(data.count) * 8 / seconds / 1_000_000
        result = String(format: "下载 %.1f Mbps（%.1f MB，%.1f 秒）",
                        mbps, Double(data.count) / 1_000_000, seconds)
      } else {
        result = "测速失败"
      }
    }
  }
}

private struct SystemInfoView: View {
  @ObservedObject var model: TunnelModel
  private var deviceModel: String {
    var systemInfo = utsname()
    uname(&systemInfo)
    let mirror = Mirror(reflecting: systemInfo.machine)
    return String(mirror.children.compactMap { child in
      (child.value as? Int8).flatMap { $0 == 0 ? nil : Character(UnicodeScalar(UInt8($0))) }
    })
  }
  var body: some View {
    List {
      Section("设备") {
        LabeledContent("机型", value: deviceModel)
        LabeledContent("系统", value: "iOS \(UIDevice.current.systemVersion)")
        LabeledContent("应用", value: "mao")
      }
      Section("隧道") {
        LabeledContent("状态", value: model.statusText)
        LabeledContent("模式", value: modeName(model.mode))
        LabeledContent("当前节点", value: model.selected?.name ?? "无")
        LabeledContent("手动节点", value: "\(model.nodes.count)")
        LabeledContent("配置节点", value: "\(model.profileNodes.count)")
        LabeledContent("连接数", value: "\(model.connectionCount)")
      }
    }
    .navigationTitle("系统信息")
  }
}

// MARK: 规则 + DNS

private struct RulesView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    List {
      Section("DNS") {
        Toggle("Fake-IP", isOn: Binding(
          get: { model.profile?.dns?.fake_ip ?? true },
          set: { model.setFakeIP($0) }))
        Toggle("国内域名直连解析", isOn: Binding(
          get: { model.profile?.dns?.cn_direct ?? true },
          set: { model.setCNDirect($0) }))
        LabeledContent("国外 DoH（经代理）", value: model.profile?.dns?.remote ?? "1.1.1.1")
        LabeledContent("国内 DoH（直连）", value: model.profile?.dns?.local ?? "223.5.5.5")
        Text("国外域名走代理 DoH + Fake-IP，不泄露到本地运营商；国内域名走国内 DoH 直连，CDN 调度不跑偏。")
          .font(.caption).foregroundColor(.secondary)
      }
      Section("分流规则") {
        if model.mode == "rule" {
          ruleRow("GEOSITE CN", "direct")
          ruleRow("GEOIP CN", "direct")
        }
        ForEach(model.profile?.rules ?? []) { rule in
          ruleRow(rule.summary, rule.outbound)
        }
        ruleRow("FINAL", model.profile?.final ?? "Proxy")
      }
      Section {
        Text("规则在「设置 → 配置文件」编辑（rules 数组），支持 domain / domain_suffix / domain_keyword / ip_cidr / port / geoip / geosite / rule_set。")
          .font(.caption).foregroundColor(.secondary)
      }
    }
    .navigationTitle("规则")
  }
  private func ruleRow(_ match: String, _ outbound: String) -> some View {
    HStack {
      Text(match).font(.system(.footnote, design: .monospaced))
      Spacer()
      Text(outbound)
        .font(.caption)
        .padding(.horizontal, 8).padding(.vertical, 2)
        .background(outbound == "direct" ? Color.green.opacity(0.2) : Color.blue.opacity(0.2))
        .cornerRadius(6)
    }
  }
}

// MARK: 配置

private struct ConfigView: View {
  @ObservedObject var model: TunnelModel
  @State private var draft = ""
  @State private var lastSynced = ""
  @State private var importing = false
  @State private var message: String?
  var body: some View {
    VStack(spacing: 8) {
      TextEditor(text: $draft)
        .font(.system(.footnote, design: .monospaced))
        .border(Color.secondary.opacity(0.3))
      if let message {
        Text(message).font(.footnote).foregroundColor(.secondary)
      }
      if let error = model.error {
        Text(error).font(.footnote).foregroundColor(.red)
      }
      HStack {
        Button("保存并校验") {
          if model.saveProfile(draft) {
            lastSynced = draft
            message = "已保存，重连生效"
          } else {
            message = nil
          }
        }
        .buttonStyle(.borderedProminent)
        Button("导入") { importing = true }
          .buttonStyle(.bordered)
        ShareLink(item: draft) { Text("导出") }
          .buttonStyle(.bordered)
        Button("重置默认") {
          model.regenerateProfile()
          draft = model.profileText
          lastSynced = draft
          message = "已按当前节点重置"
        }
        .buttonStyle(.bordered)
      }
      Text("JSON 配置：nodes 节点链接、groups 策略组、dns、rules 分流、mode 模式、final 兜底。")
        .font(.caption).foregroundColor(.secondary)
    }
    .padding()
    .navigationTitle("配置文件")
    .onAppear {
      if draft.isEmpty || draft == lastSynced {
        draft = model.profileText
        lastSynced = draft
      }
    }
    .onChange(of: model.profileText) { text in
      if draft == lastSynced {
        draft = text
        lastSynced = text
      }
    }
    .fileImporter(isPresented: $importing,
                  allowedContentTypes: [.json, .plainText]) { result in
      if case .success(let url) = result,
        url.startAccessingSecurityScopedResource(),
        let text = try? String(contentsOf: url, encoding: .utf8)
      {
        draft = text
        message = "已导入，点保存并校验"
        url.stopAccessingSecurityScopedResource()
      }
    }
  }
}

// MARK: 日志

private struct LogsView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    ScrollView {
      Text(model.logs.isEmpty ? "点右上刷新拉取核心日志" : model.logs)
        .font(.system(.caption, design: .monospaced))
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .textSelection(.enabled)
    }
    .navigationTitle("日志")
    .toolbar { Button("刷新") { model.fetchLogs() } }
    .onAppear { model.fetchLogs() }
  }
}

// MARK: 设置

private struct SettingsView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
      List {
        Section("配置文件") {
          NavigationLink(destination: ConfigView(model: model)) {
            ToolRow(title: "配置文件", icon: "doc.fill", color: .green)
          }
          ToolRow(title: "配置同步（规划中）", icon: "icloud.fill", color: .blue)
            .foregroundColor(.secondary)
        }
        Section("外观") {
          ToolRow(title: "界面样式（跟随系统）", icon: "square.dashed", color: .cyan)
            .foregroundColor(.secondary)
          ToolRow(title: "应用图标（规划中）", icon: "app.fill", color: .purple)
            .foregroundColor(.secondary)
        }
        Section("隧道") {
          LabeledContent("连接", value: model.statusText)
          Picker("模式", selection: Binding(
            get: { model.mode },
            set: { model.setMode($0) }
          )) {
            Text("规则").tag("rule")
            Text("全局").tag("global")
            Text("直连").tag("direct")
          }
          ToolRow(title: "按需连接（规划中）", icon: "bolt.fill", color: .green)
            .foregroundColor(.secondary)
        }
        Section("网络") {
          NavigationLink(destination: RulesView(model: model)) {
            ToolRow(title: "规则与 DNS", icon: "globe", color: .green)
          }
          Toggle("Fake-IP", isOn: Binding(
            get: { model.profile?.dns?.fake_ip ?? true },
            set: { model.setFakeIP($0) }))
          Toggle("国内域名直连解析", isOn: Binding(
            get: { model.profile?.dns?.cn_direct ?? true },
            set: { model.setCNDirect($0) }))
        }
        Section("资源") {
          TextField("订阅链接 https://…", text: $model.subscriptionURL)
            .autocapitalization(.none)
            .font(.footnote)
          Button("更新订阅") { Task { await model.updateSubscription() } }
          Text("规则集（geosite-cn / geoip-cn）远程下载、每 7 天自动更新，经代理下载。")
            .font(.caption).foregroundColor(.secondary)
        }
        Section("功能路线") {
          Text("覆写 / HTTP 改写 / MitM CA / 脚本·面板·定时 / 抓包·终端·诊断：分阶段补齐，开关与入口已在首页和工具页占位。")
            .font(.caption).foregroundColor(.secondary)
        }
        Section("关于") {
          LabeledContent("应用", value: "mao")
          LabeledContent("引擎", value: "tsubasa + sing-box")
          Text("个人自用。tsubasa/yamabiko 为 PolyForm Noncommercial，sing-box 为 GPL-3.0。")
            .font(.caption).foregroundColor(.secondary)
        }
      }
      .navigationTitle("设置")
    }
  }
}
