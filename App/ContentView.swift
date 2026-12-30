import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 分组标题: small, regular weight, never uppercased. The system
/// List/Form header (semibold, ALL-CAPS for latin) read ugly on
/// titles like default-nameserver（引导解析）(真机反馈 2026-12-28).
struct MaoSectionHeader: View {
  let title: String
  init(_ title: String) { self.title = title }
  var body: some View {
    Text(title)
      .font(.footnote)
      .fontWeight(.regular)
      .foregroundColor(.secondary)
      .textCase(nil)
  }
}

/// SF Symbol fallback: a name newer than the running iOS renders as
/// a blank (dot.scope on iOS 16.6, 2026-12-29真机). Validate at
/// runtime so no icon slot can ever show an empty block again.
/// Shared date formatters: creating DateFormatter per row is a
/// known scroll hitch; reuse these everywhere.
enum MaoDate {
  static let time: DateFormatter = {
    let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; return f
  }()
  static let full: DateFormatter = {
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"; return f
  }()
  static let chinese: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "zh_CN")
    f.dateFormat = "yyyy年M月d日 ah:mm:ss"; return f
  }()
  static let iso = ISO8601DateFormatter()
}

func maoSymbol(_ name: String) -> String {
  UIImage(systemName: name) != nil ? name : "circle.fill"
}

/// Stash-style shell: 首页 / 策略组 / 工具 / 设置。覆写/改写/
/// 脚本为真实功能页 (Features.swift)，不放占位入口。
struct ContentView: View {
  @StateObject private var model = TunnelModel()
  @ObservedObject private var store = FeatureStore.shared
  @Environment(\.scenePhase) private var scenePhase
  @AppStorage("appearance.theme") private var theme = "system"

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
    .task {
      // App-level recording poll (was home-only: capture and
      // traffic stats silently stopped on other tabs).
      var tick = 0
      while !Task.isCancelled {
        if scenePhase == .active {
          await model.fetchStats()
          if model.connected, tick % 2 == 0 {
            let items = await model.fetchConnectionItems()
            store.recordTraffic(items)
            if store.captureOn {
              store.recordCaptured(items.map(\.row))
            }
          }
          tick += 1
        }
        try? await Task.sleep(nanoseconds: 5_000_000_000)
      }
    }
    .tint(Color(red: 0.0, green: 0.72, blue: 0.72))
    // 白天/黑夜/跟随系统, persisted via @AppStorage above.
    .preferredColorScheme(theme == "dark" ? .dark : (theme == "light" ? .light : nil))
  }
}

private struct Card<Content: View>: View {
  @ViewBuilder var content: Content
  var body: some View {
    content
      .padding(16)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(Color.secondary.opacity(0.10))
      .cornerRadius(20)
      .overlay(
        RoundedRectangle(cornerRadius: 20)
          .stroke(Color.secondary.opacity(0.15), lineWidth: 1))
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
  @ObservedObject var store = FeatureStore.shared
  @AppStorage("feature.script") private var scriptOn = true
  @State private var exitCity = ""
  @State private var exitISP = ""
  @State private var exitIP = ""
  @State private var exitError = ""
  @State private var fetchingExit = false
  @State private var exitForNode = ""
  @State private var homeTab = 0
  @Environment(\.scenePhase) private var scenePhase

  var body: some View {
    NavigationView {
      VStack(spacing: 0) {
        header
          .padding(.horizontal, 14)
          .padding(.top, 10)
          .padding(.bottom, 6)
        homeTabBar
        Divider()
        TabView(selection: $homeTab) {
          generalTabPage.tag(0)
          captureTabPage.tag(1)
          modifyTabPage.tag(2)
        }
        .tabViewStyle(.page(indexDisplayMode: .never))
      }
      .background(Color(uiColor: .systemGroupedBackground))
      .navigationBarHidden(true)
    }
  }

  private var homeTabBar: some View {
    let titles = ["通用", "捕获", "修改"]
    return HStack(spacing: 22) {
      ForEach(titles.indices, id: \.self) { idx in
        Button {
          withAnimation(.easeInOut(duration: 0.2)) { homeTab = idx }
        } label: {
          VStack(spacing: 7) {
            Text(titles[idx])
              .font(.subheadline.weight(homeTab == idx ? .semibold : .regular))
              .foregroundColor(homeTab == idx ? .accentColor : .secondary)
            Rectangle()
              .fill(homeTab == idx ? Color.accentColor : Color.clear)
              .frame(height: 2)
          }
          .fixedSize(horizontal: true, vertical: false)
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
      }
      Spacer()
    }
    .padding(.horizontal, 16)
    .padding(.top, 4)
  }

  private var generalTabPage: some View {
    ScrollView {
      LazyVStack(spacing: 10) {
        connectCard
        outboundModeCard
        dnsCard
        meshCard
        subscriptionCard
        exitCard
        networkCard
        if let error = model.error {
          Text(error).font(.footnote).foregroundColor(.red)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
      }
      .padding(.horizontal, 14)
      .padding(.vertical, 10)
    }
  }

  private var captureTabPage: some View {
    ScrollView {
      LazyVStack(spacing: 10) {
        captureCard
        mitmCard
      }
      .padding(.horizontal, 14)
      .padding(.vertical, 10)
    }
  }

  private var modifyTabPage: some View {
    ScrollView {
      LazyVStack(spacing: 10) {
        rewriteCard
        modulesCard
        scriptCard
      }
      .padding(.horizontal, 14)
      .padding(.vertical, 10)
    }
  }

  private var header: some View {
    HStack {
      NavigationLink(destination: ProfilesView(model: model)) {
        HStack(spacing: 6) {
          Image(systemName: "doc.on.doc")
          Text(model.profile?.name ?? "mao")
            .font(.headline).lineLimit(1)
          Image(systemName: "chevron.down").font(.caption)
        }
        .foregroundColor(.primary)
      }
      Spacer()
      Button {
        Task { if model.connected || model.connecting { model.stop() } else { await model.start() } }
      } label: {
        Text(model.connected ? "停止" : (model.connecting ? "取消" : "启动"))
          .font(.headline)
          .foregroundColor(model.connected ? .white : .primary)
          .padding(.horizontal, 26).padding(.vertical, 9)
          .background(model.connected
            ? Color.green : Color.secondary.opacity(0.18))
          .cornerRadius(22)
      }
      .disabled(model.displayNode == nil)
    }
  }

  private var connectCard: some View {
    // Status card only; the header 启动/停止/取消 button is the
    // single connect control (轻点连接 duplicated it).
    VStack(alignment: .leading, spacing: 6) {
        Text(model.statusText)
          .font(.system(.largeTitle, design: .default).weight(.semibold))
          .foregroundColor(model.connected ? .green : .primary)
        if let node = model.displayNode {
          Text(node.server.isEmpty
            ? "\(node.name) · \(node.protocolName)"
            : "\(node.name) · \(node.protocolName) · \(node.server):\(String(node.port))")
            .font(.subheadline).foregroundColor(.secondary)
        } else {
          Text("先到「策略组」页添加节点")
            .font(.subheadline).foregroundColor(.secondary)
        }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
      .padding(16)
      .background(
        LinearGradient(
          colors: model.connected
            ? [Color.teal.opacity(0.28), Color.indigo.opacity(0.22)]
            : [Color(uiColor: .secondarySystemGroupedBackground),
               Color(uiColor: .secondarySystemGroupedBackground)],
          startPoint: .topLeading, endPoint: .bottomTrailing))
      .cornerRadius(14)
      .overlay(
        RoundedRectangle(cornerRadius: 14)
          .stroke(Color.primary.opacity(0.06), lineWidth: 0.5))
  }

  // MARK: Surge-style module cards. Every switch and button lands
  // on a real page or flips real state; 数据包捕获 (raw pcap) is
  // not supported by the kernel, so no card for it.

  private var outboundModeCard: some View {
    ModuleCard(icon: "arrow.triangle.branch", title: "出站模式",
               color: .blue, desc: nil, toggle: nil) {
      VStack(alignment: .leading, spacing: 0) {
        modeRow("direct", "直接连接")
        modeRow("global", "全局代理") { model.setGlobalProxy() }
        modeRow("rule", "规则模式")
      }
      ModuleButtons {
        ModuleLink("代理服务器") { ProxyListView(model: model) }
        ModuleLink("代理规则") { RulesListView(model: model) }
      }
    }
  }

  private func modeRow(_ mode: String, _ title: String, action: (() -> Void)? = nil) -> some View {
    Button {
      if let action { action() } else { model.setMode(mode) }
    } label: {
      HStack(spacing: 10) {
        Image(systemName: "checkmark")
          .font(.system(size: 13, weight: .semibold)).foregroundColor(.primary)
          .opacity(model.mode == mode ? 1 : 0)
          .frame(width: 18)
        Text(title)
          .font(.subheadline.weight(model.mode == mode ? .semibold : .medium))
        Spacer()
      }
      .padding(.vertical, 9)
      .padding(.horizontal, 12)
      .background(model.mode == mode
        ? Color.primary.opacity(0.07) : Color.clear)
      .cornerRadius(10)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }

  private var dnsCard: some View {
    ModuleCard(icon: "safari.fill", title: "DNS", color: .green,
               desc: "覆盖系统 DNS 设置，加密 DNS 和配置本地 DNS 映射记录",
               toggle: nil) {
      ModuleButtons {
        ModuleLink("DNS 设置") { DNSSettingsView(model: model) }
        ModuleLink("本地 DNS 映射") { LocalDNSHostsView(model: model) }
      }
    }
  }

  private var modulesCard: some View {
    ModuleCard(icon: "puzzlepiece.extension.fill", title: "模块",
               color: .purple,
               desc: "模块里的规则连接时排在分流规则前面生效。已启用 \(store.overrides.filter(\.enabled).count) / 共 \(store.overrides.count) 个，连接时合并进配置",
               toggle: nil) {
      ModuleButtons {
        ModuleLink("模块") { OverridesView() }
      }
    }
  }

  private var captureCard: some View {
    ModuleCard(icon: "scope", title: "捕获流量", color: .orange,
               desc: "记录活动连接的主机、策略链与字节数并保存，也可查看全部 TCP 和 UDP 会话。已记录 \(store.capturedRequests.count) 条",
               toggle: Binding(get: { store.captureOn },
                               set: { store.setCapture($0) })) {
      ModuleButtons {
        ModuleLink("最近请求") { CaptureRequestsView(model: model) }
        ModuleLink("设置") { CaptureSettingsView() }
      }
    }
  }

  private var scriptCard: some View {
    let modScripts = store.overrides.filter(\.enabled).flatMap { store.parseModuleScripts($0.body) }
    let cachedCount = modScripts.filter {
      let path = ($0["script_path"] as? String) ?? ""
      return store.cachedScriptCode(for: path) != nil
    }.count
    return ModuleCard(icon: "chevron.left.forwardslash.chevron.right",
                      title: "脚本", color: .teal,
                      desc: "模块 HTTP 脚本：已缓存 \(cachedCount) / 共 \(modScripts.count) 个，本地脚本 \(store.scripts.count) 个。\(scriptOn ? "已开启" : "已暂停")",
                      toggle: $scriptOn) {
      ModuleButtons {
        ModuleLink("脚本") { ScriptsView() }
      }
    }
  }

  private var mitmCard: some View {
    ModuleCard(icon: "lock.shield.fill", title: "MitM",
               color: .teal,
               desc: store.mitmReady
                 ? "已就绪，主机名 \(store.effectiveMitMHosts.count) 个。Mihomo + tsubasa 原生运行本地 HTTPS 解密"
                 : "本地 CA 证书、HTTPS 解密与抓包详情，配合 HTTP 重写调试流量",
               toggle: Binding(get: { store.mitmMasterOn },
                               set: { store.setMitM($0) })) {
      ModuleButtons {
        ModuleLink("配置") { MitMView(model: model) }
      }
    }
  }

  private var rewriteCard: some View {
    ModuleCard(icon: "arrow.triangle.2.circlepath", title: "HTTP 重写",
               color: .indigo,
               desc: "已启用 \(store.rewrites.filter(\.enabled).count) / 共 \(store.rewrites.count) 条规则，支持 URL/Header/Body/Mock 与本地测试",
               toggle: Binding(get: { store.rewriteMasterOn },
                               set: { store.setRewrite($0) })) {
      ModuleButtons {
        ModuleLink("规则") { RewriteView() }
      }
    }
  }

  private var adBlockCard: some View {
    ModuleCard(icon: "hand.raised.fill", title: "拦截广告",
               color: .red,
               desc: store.adBlockOn
                 ? "已开启，广告域名连接时命中 REJECT，白名单 \(store.adWhitelist.count) 个。重连生效"
                 : "域名级广告拦截，不用解密。开启后重连生效",
               toggle: Binding(get: { store.adBlockOn },
                               set: { store.adBlockOn = $0; store.save() })) {
      ModuleButtons {
        ModuleLink("设置") { AdBlockView(model: model) }
      }
    }
  }

  private var meshCard: some View {
    let tsubasaCount = model.nodes.filter { !$0.isSingBox }.count
      + model.profileNodes.filter { !$0.isSingBox }.count
    return ModuleCard(icon: "globe", title: "tsubasa mesh",
               color: .orange,
               desc: "tsubasa 节点组成的私有 Mesh 网络，FEC 纠错隧道互联。共 \(tsubasaCount) 个节点，在策略组里像普通节点一样选",
               toggle: nil) {
      ModuleButtons {
        ModuleLink("配置") { MeshView(model: model) }
      }
    }
  }

  private var subscriptionCard: some View {
    // Whole card is the NavigationLink label (same fix as
    // exitCard): tapping anywhere opens the subscription
    // page to add/update/delete links. No hidden EmptyView
    // link — that has a zero-size hit area in a ScrollView
    // (真机 2026-12-29: 首页的订阅那里应该也是，点击应该
    // 可以进去添加链接才对).
    let resourceCount = store.resources.count
    let desc: String
    if resourceCount > 0 {
      desc = "已添加 \(resourceCount) 个订阅，点这里添加、更新或删除"
    } else if !model.subscriptionURL.isEmpty {
      desc = "已配置 · \(URL(string: model.subscriptionURL)?.host ?? "订阅")，点这里添加或更新"
    } else {
      desc = "未配置，点这里添加订阅链接远程更新节点"
    }
    return NavigationLink(destination: ResourcesView(model: model)) {
      ModuleCard(icon: "bell.badge.fill", title: "订阅", color: .red,
                 desc: desc,
                 toggle: nil) {
        if !model.subscriptionURL.isEmpty || resourceCount > 0 {
          HStack {
            Text("本次流量 \(formatBytes(model.uploadTotal + model.downloadTotal))")
            Spacer()
            Text("节点 \(model.nodes.count + model.profileNodes.count)")
            Image(systemName: "chevron.right").font(.subheadline)
          }
          .font(.subheadline).foregroundColor(.secondary)
          ProgressView(value: min(Double(model.uploadTotal + model.downloadTotal), 1),
                       total: 1)
            .tint(.red)
        }
      }
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
  }

  // Stash-style proxy card: exit city + ISP up top, tap the
  // card into the node list. The exit lookup runs from the app,
  // so while connected it travels through the tunnel and shows
  // the real egress; disconnected it shows the local egress and
  // says so. Failure is shown, never silently blank.
  private var exitCard: some View {
    // The whole card is the NavigationLink label. The old
    // ZStack + NavigationLink { EmptyView() }.opacity(0) trick
    // has a zero-size hit area outside a List row, so the card
    // looked tappable (chevron and all) but never pushed
    // (真机 2026-12-29: 代理应该是可以点击进去的). The refresh
    // button sits in an overlay above the link so it only
    // re-queries the exit and never navigates.
    NavigationLink(destination: ProxyListView(model: model)) {
      VStack(alignment: .leading, spacing: 10) {
        HStack(alignment: .top) {
          Image(systemName: "globe.asia.australia.fill")
            .font(.title2).foregroundColor(.pink)
          Spacer()
          // No placeholder words: only the real exit city
          // shows; while querying a spinner, on failure the
          // red reason line below.
          if fetchingExit && exitCity.isEmpty {
            ProgressView()
          } else if !exitCity.isEmpty {
            Text(exitCity)
              .font(.title2).fontWeight(.semibold)
              .foregroundColor(.primary)
              .lineLimit(1)
          }
        }
        if !exitISP.isEmpty {
          Text(exitISP)
            .font(.subheadline).foregroundColor(.secondary)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .center)
        }
        if !exitError.isEmpty {
          Text("出口查询失败：\(exitError)，点刷新重试")
            .font(.footnote).foregroundColor(.red)
            .lineLimit(2)
        }
        HStack {
          Text("代理").font(.title3).fontWeight(.semibold)
            .foregroundColor(.primary)
          Spacer()
          Text(model.connected
               ? "经隧道出口\(exitIP.isEmpty ? "" : " · \(exitIP)")"
               : "未连接 · 本地出口\(exitIP.isEmpty ? "" : " · \(exitIP)")")
            .font(.subheadline).foregroundColor(.secondary)
            .lineLimit(1)
          // Slot the overlay refresh button sits in.
          Color.clear.frame(width: 28, height: 28)
          Image(systemName: "chevron.right").font(.subheadline)
            .foregroundColor(.secondary)
        }
      }
      .padding(16)
      .frame(maxWidth: .infinity, alignment: .leading)
      .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .background(Color.secondary.opacity(0.12))
    .cornerRadius(20)
    .overlay(
      RoundedRectangle(cornerRadius: 20)
        .stroke(Color.secondary.opacity(0.18), lineWidth: 1))
    .overlay(alignment: .bottomTrailing) {
      Button {
        fetchExitInfo(force: true)
      } label: {
        if fetchingExit {
          ProgressView()
        } else {
          Image(systemName: "arrow.clockwise")
            .font(.subheadline).foregroundColor(.secondary)
        }
      }
      .buttonStyle(.borderless)
      .disabled(fetchingExit)
      .frame(width: 36, height: 36)
      .contentShape(Rectangle())
      .padding(.trailing, 30)
      .padding(.bottom, 9)
    }
    .task { fetchExitInfo(force: false) }
    .onChange(of: model.connected) { _ in fetchExitInfo(force: true) }
    .onChange(of: model.displayNode?.name ?? "") { _ in
      if model.connected { fetchExitInfo(force: false) }
    }
  }

  private var networkCard: some View {
    ModuleCard(icon: "arrow.up.arrow.down.square.fill", title: "网络",
               color: .orange,
               desc: "Mihomo 引擎连接后每 5 秒刷新 · 连接数 \(model.connectionCount)",
               toggle: nil) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text("↓ \(formatBytes(model.downloadSpeed))/s")
            .font(.headline.monospacedDigit())
          Text("下载 \(formatBytes(model.downloadTotal))")
            .font(.caption.monospacedDigit()).foregroundColor(.secondary)
        }
        Spacer()
        VStack(alignment: .trailing, spacing: 2) {
          Text("↑ \(formatBytes(model.uploadSpeed))/s")
            .font(.headline.monospacedDigit())
          Text("上传 \(formatBytes(model.uploadTotal))")
            .font(.caption.monospacedDigit()).foregroundColor(.secondary)
        }
      }
    }
  }

  private func fetchExitInfo(force: Bool) {
    // Re-query when the egress node changes; the same node
    // keeps its cached city/ISP so scrolling home does not
    // hammer the lookup service.
    let key = model.connected ? (model.displayNode?.name ?? "connected")
                              : "local"
    if fetchingExit { return }
    if !force, key == exitForNode, !exitCity.isEmpty { return }
    fetchingExit = true
    Task {
      defer { fetchingExit = false }
      let config = URLSessionConfiguration.ephemeral
      config.timeoutIntervalForRequest = 8
      let session = URLSession(configuration: config)
      var lastError = "无响应"
      // Two independent HTTPS sources; the first that answers
      // with a city wins. Both requests go through the tunnel
      // while connected (system-wide NE), so this is the real
      // egress, not the local address.
      for source in ["https://ipwho.is/?lang=zh-CN",
                     "https://ipapi.co/json/"] {
        guard let url = URL(string: source) else { continue }
        do {
          let (data, response) = try await session.data(from: url)
          if let http = response as? HTTPURLResponse,
            !(200..<300).contains(http.statusCode) {
            lastError = "HTTP \(http.statusCode)"
            continue
          }
          guard let obj = try JSONSerialization.jsonObject(with: data)
                  as? [String: Any] else {
            lastError = "响应无法解析"
            continue
          }
          if let success = obj["success"] as? Bool, !success {
            lastError = (obj["message"] as? String) ?? "查询被拒"
            continue
          }
          if let failed = obj["error"] as? Bool, failed {
            lastError = (obj["reason"] as? String) ?? "查询被拒"
            continue
          }
          let city = (obj["city"] as? String) ?? ""
          let region = (obj["region"] as? String) ?? ""
          let country = (obj["country"] as? String)
            ?? (obj["country_name"] as? String) ?? ""
          let place = [city, region, country]
            .first { !$0.isEmpty } ?? ""
          if place.isEmpty {
            lastError = "响应无位置"
            continue
          }
          let connection = obj["connection"] as? [String: Any]
          exitCity = city.isEmpty ? place : city
          exitISP = (connection?["isp"] as? String)
            ?? (connection?["org"] as? String)
            ?? (obj["org"] as? String) ?? ""
          exitIP = (obj["ip"] as? String) ?? ""
          exitError = ""
          exitForNode = key
          return
        } catch {
          lastError = error.localizedDescription
        }
      }
      exitError = lastError
    }
  }
}

/// Surge-style home module card: big colored title, description,
/// optional master switch, pill buttons into the real feature page.
private struct ModuleCard<Content: View>: View {
  let icon: String
  let title: String
  let color: Color
  let desc: String?
  let toggle: Binding<Bool>?
  @ViewBuilder var content: Content
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 10) {
        Image(systemName: maoSymbol(icon))
          .font(.system(size: 14, weight: .semibold))
          .foregroundColor(.white)
          .frame(width: 28, height: 28)
          .background(color)
          .cornerRadius(7)
        Text(title)
          .font(.headline).foregroundColor(.primary)
        Spacer()
        if let toggle {
          Toggle("", isOn: toggle).labelsHidden()
        }
      }
      if let desc {
        Text(desc).font(.footnote).foregroundColor(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
      content
    }
    .padding(14)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Color(uiColor: .secondarySystemGroupedBackground))
    .cornerRadius(14)
    .overlay(
      RoundedRectangle(cornerRadius: 14)
        .stroke(Color.primary.opacity(0.06), lineWidth: 0.5))
  }
}

private struct ModuleButtons<Content: View>: View {
  @ViewBuilder var content: Content
  var body: some View {
    HStack(spacing: 12) {
      Spacer()
      content
    }
  }
}

private struct ModuleLink<Destination: View>: View {
  let title: String
  @ViewBuilder var destination: Destination
  init(_ title: String, @ViewBuilder destination: () -> Destination) {
    self.title = title
    self.destination = destination()
  }
  var body: some View {
    NavigationLink(destination: destination) {
      Text(title)
        .font(.subheadline.weight(.medium))
        .foregroundColor(.primary)
        .padding(.horizontal, 14).padding(.vertical, 7)
        .background(Color(uiColor: .tertiarySystemFill))
        .cornerRadius(10)
    }
    .buttonStyle(.plain)
  }
}

/// 本地 DNS 映射: profile hosts, written back via setHosts and
/// compiled into the sing-box hosts DNS server on reconnect.
private struct LocalDNSHostsView: View {
  @ObservedObject var model: TunnelModel
  @State private var hosts: [String: [String]] = [:]
  @State private var loaded = false
  @State private var message = ""
  var body: some View {
    List {
      KeyValueListEditor(title: "hosts 映射",
                         keyPlaceholder: "域名，如 router.local",
                         valuePlaceholder: "IP，多个逗号分隔",
                         pairs: $hosts)
      Section {
        Button("保存") {
          model.setHosts(hosts)
          message = "已保存，重连生效"
        }
        .buttonStyle(.borderedProminent)
        if !message.isEmpty {
          Text(message).font(.footnote).foregroundColor(.secondary)
        }
      } footer: {
        Text("映射在连接时编译进 DNS hosts 服务器，优先于上游解析。")
      }
    }
    .navigationTitle("本地 DNS 映射")
    .onAppear {
      if !loaded {
        hosts = model.profile?.hosts ?? [:]
        loaded = true
      }
    }
  }
}

/// tsubasa mesh: every tsubasa node (manual + profile), tap to
/// select it as the tunnel node; paste a tsubasa:// link to join.
private struct MeshView: View {
  @ObservedObject var model: TunnelModel
  @State private var pasted = ""
  private var manual: [NodeItem] { model.nodes.filter { !$0.isSingBox } }
  private var profileNodes: [NodeItem] {
    model.profileNodes.filter { !$0.isSingBox }
  }
  var body: some View {
    List {
      Section {
        Text("tsubasa 节点在策略组里像普通节点一样选，连接后走 FEC 纠错隧道。mesh 出口由服务端组网决定。")
          .font(.footnote).foregroundColor(.secondary)
        LabeledContent("状态", value: model.statusText)
        LabeledContent("当前节点", value: model.selected?.name ?? "无")
      }
      if !manual.isEmpty {
        Section {
          ForEach(manual) { node in
            Button { model.select(node) } label: { meshRow(node) }
          }
        } header: { MaoSectionHeader("手动节点") }
      }
      if !profileNodes.isEmpty {
        Section {
          ForEach(profileNodes) { node in
            Button { model.selectProfileNode(node) } label: { meshRow(node) }
          }
        } header: { MaoSectionHeader("配置节点") }
      }
      if manual.isEmpty, profileNodes.isEmpty {
        Section {
          Text("还没有 tsubasa 节点，粘贴 tsubasa:// 链接加入。")
            .font(.footnote).foregroundColor(.secondary)
        }
      }
      Section {
        TextEditor(text: $pasted)
          .font(.system(.footnote, design: .monospaced))
          .frame(minHeight: 70)
        Button("添加 tsubasa 链接") {
          model.addLinks(pasted)
          pasted = ""
        }
        .disabled(pasted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        if let error = model.error {
          Text(error).font(.footnote).foregroundColor(.red)
        }
      } header: { MaoSectionHeader("加入 mesh") }
    }
    .navigationTitle("tsubasa mesh")
  }

  private func meshRow(_ node: NodeItem) -> some View {
    HStack {
      Image(systemName: "waveform.circle").foregroundColor(.orange)
      VStack(alignment: .leading, spacing: 2) {
        Text(node.name).foregroundColor(.primary)
        Text("\(node.server):\(String(node.port))")
          .font(.footnote).foregroundColor(.secondary)
      }
      Spacer()
      if model.selected?.id == node.id {
        Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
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


/// Group icon with a bounded memory cache: NSCache capped at
/// 64 images / 4 MB, downsampled to 72 px, SF Symbol fallback.
/// The old rows only drew SF Symbols; config icon URLs (Stash
/// style) now show without re-downloading on every scroll.
private struct GroupIconView: View {
  let model: TunnelModel
  let tag: String
  var size: CGFloat = 32
  @State private var image: UIImage?
  private static let cache: NSCache<NSString, UIImage> = {
    let c = NSCache<NSString, UIImage>()
    c.countLimit = 64
    c.totalCostLimit = 4 * 1024 * 1024
    return c
  }()
  var body: some View {
    Group {
      if let image {
        Image(uiImage: image).resizable().scaledToFit()
      } else {
        let (icon, color) = groupIcon(tag)
        Image(systemName: maoSymbol(icon)).foregroundColor(color)
          .font(.title3)
      }
    }
    .frame(width: size, height: size)
    .task(id: "\(tag)|\(model.groupIconURL(tag)?.absoluteString ?? "")") { await load() }
  }
  private func load() async {
    guard let url = model.groupIconURL(tag) else {
      image = nil
      return
    }
    let key = url.absoluteString as NSString
    if let hit = Self.cache.object(forKey: key) {
      image = hit
      return
    }
    image = nil
    var req = URLRequest(url: url, cachePolicy: .returnCacheDataElseLoad, timeoutInterval: 10)
    req.setValue("mao", forHTTPHeaderField: "User-Agent")
    guard let (data, resp) = try? await URLSession.shared.data(for: req),
      (resp as? HTTPURLResponse).map({ (200...299).contains($0.statusCode) }) ?? true,
      data.count < 2_000_000,
      let raw = UIImage(data: data)
    else { return }
    let target = CGSize(width: 72, height: 72)
    let thumb = await Task.detached(priority: .utility) {
      UIGraphicsImageRenderer(size: target).image { _ in
        raw.draw(in: CGRect(origin: .zero, size: target))
      }
    }.value
    Self.cache.setObject(thumb, forKey: key, cost: 72 * 72 * 4)
    image = thumb
  }
}

private struct GroupsView: View {
  @ObservedObject var model: TunnelModel
  @State private var pasted = ""
  @State private var showingPaste = false
  @State private var scanning = false
  @State private var photoItem: PhotosPickerItem?
  @State private var scanMessage = ""
  @State private var showConfigNodes = false
  var body: some View {
    NavigationView {
      List {
        if let groups = model.profile?.groups, !groups.isEmpty {
          Section {
            ForEach(groups) { group in
              NavigationLink(destination: GroupDetailView(model: model, groupTag: group.tag)) {
                HStack(spacing: 12) {
                  GroupIconView(model: model, tag: group.tag)
                  VStack(alignment: .leading, spacing: 2) {
                    Text(group.tag).font(.headline)
                    Text("\(model.groupCurrent(group) ?? "") · \(model.groupMembers(group).count) 个成员")
                      .font(.footnote).foregroundColor(.secondary)
                  }
                }
                .padding(.vertical, 6)
              }
              .listRowBackground(Color.secondary.opacity(0.12))
            }
          } header: { MaoSectionHeader("策略组") }
        }
        if !model.profileNodes.isEmpty {
          Section {
            if showConfigNodes {
              ForEach(Array(model.profileNodes.enumerated()), id: \.element.id) { idx, node in
                Button { model.selectProfileNode(node) } label: {
                  nodeRow(node, tag: model.profileNodeTags[idx])
                }
              }
            }
          } header: {
            Button {
              withAnimation(.easeInOut(duration: 0.2)) {
                showConfigNodes.toggle()
              }
            } label: {
              HStack {
                MaoSectionHeader("配置节点 (\(model.profileNodes.count))")
                Spacer()
                Image(systemName: showConfigNodes ? "chevron.down" : "chevron.right")
                  .font(.caption.weight(.semibold))
                  .foregroundColor(.secondary)
              }
              .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
          }
        }
        Section {
          ForEach(model.nodes) { node in
            Button { model.select(node) } label: { nodeRow(node, tag: nil) }
          }
          .onDelete { model.delete(at: $0) }
          if model.nodes.isEmpty {
            Text("点右上 + 粘贴链接添加（tsubasa / Hy2 / AnyTLS / Reality）")
              .font(.footnote).foregroundColor(.secondary)
          }
        } header: { MaoSectionHeader("手动节点") }
      }
      .navigationTitle("策略组")
      .onAppear { Task { await model.fetchLiveProxies() } }
      .toolbar {
        Button { showingPaste = true } label: {
          Image(systemName: "plus.circle")
        }
      }
      .sheet(isPresented: $showingPaste) {
        NavigationView {
          VStack {
            HStack(spacing: 12) {
              Button {
                scanning = true
              } label: {
                Label("扫码添加", systemImage: "qrcode.viewfinder")
                  .frame(maxWidth: .infinity)
              }
              .buttonStyle(.borderedProminent)
              PhotosPicker(selection: $photoItem, matching: .images) {
                Label("相册扫码", systemImage: "photo.on.rectangle")
                  .frame(maxWidth: .infinity)
              }
              .buttonStyle(.bordered)
            }
            if !scanMessage.isEmpty {
              Text(scanMessage).font(.footnote).foregroundColor(.red)
            }
            TextEditor(text: $pasted)
              .font(.system(.footnote, design: .monospaced))
              .border(Color.secondary.opacity(0.3))
            Text("支持 tsubasa://、hysteria2://、anytls://、vless://、vmess://、trojan://、ss://、snell://、tuic:// 等，一行一条；扫码/相册二维码同理")
              .font(.footnote).foregroundColor(.secondary)
          }
          .sheet(isPresented: $scanning) {
            NavigationView {
              QRScannerView { code in
                scanning = false
                addScanned(code)
              }
              .navigationTitle("扫码添加节点")
              .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                  Button("取消") { scanning = false }
                }
              }
            }
          }
          .onChange(of: photoItem) { item in
            guard let item else { return }
            Task { await decodePhoto(item) }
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

  private func addScanned(_ code: String) {
    let link = code.trimmingCharacters(in: .whitespacesAndNewlines)
    model.addLinks(link)
    if let error = model.error {
      scanMessage = error
    } else {
      scanMessage = ""
      showingPaste = false
    }
  }

  private func decodePhoto(_ item: PhotosPickerItem) async {
    defer { photoItem = nil }
    guard let data = try? await item.loadTransferable(type: Data.self),
      let image = UIImage(data: data),
      let ciImage = CIImage(image: image),
      let detector = CIDetector(
        ofType: CIDetectorTypeQRCode, context: nil,
        options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]),
      let feature = detector.features(in: ciImage).first as? CIQRCodeFeature,
      let code = feature.messageString, !code.isEmpty
    else {
      scanMessage = "相册图片里没找到二维码"
      return
    }
    addScanned(code)
  }

  private func nodeRow(_ node: NodeItem, tag: String?) -> some View {
    HStack {
      Image(systemName: node.isSingBox ? "bolt.horizontal.circle" : "waveform.circle")
        .foregroundColor(.accentColor)
      VStack(alignment: .leading) {
        Text(node.name).foregroundColor(.primary)
        Text("\(node.protocolName) · \(node.server):\(String(node.port))")
          .font(.footnote).foregroundColor(.secondary)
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

/// One policy group, Stash-style: two-column node cards,
/// selected card highlighted, protocol small caps, delay badge.
/// Members come from the live kernel (airport provider nodes
/// included) when connected, else the profile expansion.
/// Long-press a card: traffic/speed preview + 详细信息 /
/// 延迟测试 / 编辑策略 menu.
private struct GroupDetailView: View {
  @ObservedObject var model: TunnelModel
  let groupTag: String
  @State private var detailMember: String?
  @State private var editMember: String?
  @State private var isExpanded = true
  var group: ProfileDoc.Group? {
    model.profile?.groups?.first { $0.tag == groupTag }
  }
  var body: some View {
    ScrollView {
      if let group {
        let members = model.groupMembers(group)
        let current = model.groupCurrent(group)
        VStack(alignment: .leading, spacing: 12) {
          HStack(spacing: 10) {
            Button {
              withAnimation(.easeInOut(duration: 0.2)) { isExpanded.toggle() }
            } label: {
              HStack(spacing: 10) {
                GroupIconView(model: model, tag: group.tag, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                  HStack(spacing: 6) {
                    Text(group.tag).font(.headline).foregroundColor(.primary)
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                      .font(.caption.weight(.semibold))
                      .foregroundColor(.secondary)
                  }
                  Text(current ?? "")
                    .font(.footnote).foregroundColor(.secondary)
                    .lineLimit(1)
                }
                Spacer(minLength: 0)
              }
              .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Menu {
              ForEach(
                [("select", "手动选择"), ("url-test", "自动测速"),
                 ("fallback", "故障转移"), ("load-balance", "负载均衡"),
                 ("smart", "Smart（降级自动）")],
                id: \.0
              ) { option in
                Button {
                  model.setGroupType(
                    groupTag: group.tag, type: option.0)
                } label: {
                  if model.yamlGroupType(group) == option.0 {
                    Label(option.1, systemImage: "checkmark")
                  } else {
                    Text(option.1)
                  }
                }
              }
            } label: {
              Text(["select": "Selector", "url-test": "URLTest",
                    "fallback": "Fallback", "load-balance": "LoadBalance",
                    "smart": "Smart"][model.yamlGroupType(group)] ?? "Selector")
                .font(.caption)
            }
            .buttonStyle(.bordered)
            Button {
              model.testDelays(tags: members)
            } label: {
              Image(systemName: "gauge")
            }
            .buttonStyle(.bordered)
            .accessibilityLabel("全部测速")
          }
          if isExpanded {
            let groupKind = model.yamlGroupType(group)
            Text(groupKind == "fallback"
              ? "故障转移按顺序 · \(members.count) 个成员 · 点卡片测速，长按更多 · 右上可切手动"
              : (groupKind == "load-balance"
                ? "负载均衡分流 · \(members.count) 个成员 · 点卡片测速，长按更多 · 右上可切手动"
                : (group.type == "urltest"
                  ? "自动测速选最快 · \(members.count) 个成员 · 点卡片测速，长按更多 · 右上可切手动"
                  : "点卡片切换 · \(members.count) 个成员 · 长按更多")))
              .font(.footnote).foregroundColor(.secondary)
            if members.isEmpty {
              Text(model.connected
                ? "组内暂无节点，机场订阅可能还没拉到，看工具页日志 provider 行"
                : "组内暂无节点，先拉取机场订阅或连接后查看")
                .font(.footnote).foregroundColor(.secondary)
            }
            LazyVGrid(
              columns: [GridItem(.flexible(), spacing: 12),
                        GridItem(.flexible(), spacing: 12)],
              spacing: 12
            ) {
              ForEach(Array(members.enumerated()), id: \.offset) { _, member in
                memberCard(group: group, member: member,
                           isCurrent: current == member)
              }
            }
          }
          if !model.delayStatus.isEmpty {
            Text(model.delayStatus)
              .font(.footnote).foregroundColor(.secondary)
          }
        }
        .padding()
      } else {
        Text("策略组不存在").foregroundColor(.secondary).padding()
      }
    }
    .navigationTitle(groupTag)
    .onAppear { Task { await model.fetchLiveProxies() } }
    .sheet(item: $detailMember) { member in
      NodeDetailSheet(model: model, member: member)
    }
    .sheet(item: $editMember) { member in
      EditStrategySheet(model: model, member: member)
    }
  }

  @ViewBuilder
  private func memberCard(
    group: ProfileDoc.Group, member: String, isCurrent: Bool
  ) -> some View {
    Button {
      if group.type == "selector" {
        model.selectGroupMember(groupTag: group.tag, member: member)
      } else {
        model.testDelay(tag: member)
      }
    } label: {
      VStack(alignment: .leading, spacing: 8) {
        Text(member)
          .font(.subheadline.weight(.semibold))
          .foregroundColor(.primary)
          .lineLimit(2)
          .multilineTextAlignment(.leading)
        Spacer(minLength: 0)
        HStack(spacing: 6) {
          Text(model.memberTypeLabel(member))
            .font(.caption2)
            .foregroundColor(.secondary)
          Spacer()
          delayLabel(model, tag: member)
        }
      }
      .frame(maxWidth: .infinity, minHeight: 84, alignment: .leading)
      .padding(12)
      .background(
        isCurrent
          ? Color(red: 0.02, green: 0.18, blue: 0.30)
          : Color.secondary.opacity(0.12))
      .cornerRadius(14)
    }
    .buttonStyle(.plain)
    .contextMenu {
      Button {
        detailMember = member
      } label: {
        Label("详细信息", systemImage: "info.circle")
      }
      Button {
        model.testDelay(tag: member)
      } label: {
        Label("延迟测试", systemImage: "gauge")
      }
      Button {
        editMember = member
      } label: {
        Label("编辑策略", systemImage: "slider.horizontal.3")
      }
    } preview: {
      NodeStatsPreview(model: model, member: member)
    }
  }
}

extension String: Identifiable {
  public var id: String { self }
}

/// Long-press preview: live traffic through this node, current
/// speed (1 s sample), persisted max speed.
private struct NodeStatsPreview: View {
  @ObservedObject var model: TunnelModel
  let member: String
  @State private var stats: TunnelModel.NodeStats?
  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      Text(member).font(.headline).lineLimit(2)
      Text(model.memberTypeLabel(member))
        .font(.footnote).foregroundColor(.secondary)
      if let stats {
        row("流量", "↑\(formatBytes(stats.upload)) ↓\(formatBytes(stats.download))")
        row("当前速度", "\(formatBytes(stats.speed))/s")
        row("最高速度", "\(formatBytes(stats.maxSpeed))/s")
        row("活动连接", "\(stats.connections)")
      } else {
        HStack(spacing: 8) {
          ProgressView()
          Text(model.connected ? "采样中…" : "未连接，无实时流量")
            .font(.footnote).foregroundColor(.secondary)
        }
      }
      if let delay = model.delays[member] {
        row("延迟", delay < 0 ? "超时" : "\(delay) ms")
      }
    }
    .padding()
    .frame(width: 280, alignment: .leading)
    .task { stats = await model.nodeStats(member: member) }
  }

  private func row(_ title: String, _ value: String) -> some View {
    HStack {
      Text(title).font(.footnote).foregroundColor(.secondary)
      Spacer()
      Text(value).font(.caption.weight(.semibold))
    }
  }
}

/// 详细信息: type, server, delay, traffic/speed, groups.
private struct NodeDetailSheet: View {
  @ObservedObject var model: TunnelModel
  let member: String
  @Environment(\.dismiss) private var dismiss
  @State private var stats: TunnelModel.NodeStats?
  var body: some View {
    NavigationView {
      List {
        Section {
          LabeledContent("名称", value: member)
          LabeledContent("协议", value: model.memberTypeLabel(member))
          if let idx = model.profileNodeTags.firstIndex(of: member) {
            let node = model.profileNodes[idx]
            LabeledContent(
              "服务器", value: "\(node.server):\(String(node.port))")
          }
          if let delay = model.delays[member] {
            LabeledContent("延迟", value: delay < 0 ? "超时" : "\(delay) ms")
          }
        } header: { MaoSectionHeader("节点") }
        Section {
          if let stats {
            LabeledContent(
              "流量",
              value: "↑\(formatBytes(stats.upload)) ↓\(formatBytes(stats.download))")
            LabeledContent("当前速度", value: "\(formatBytes(stats.speed))/s")
            LabeledContent("最高速度", value: "\(formatBytes(stats.maxSpeed))/s")
            LabeledContent("活动连接", value: "\(stats.connections)")
          } else {
            Text(model.connected ? "采样中…" : "未连接")
              .foregroundColor(.secondary)
          }
        } header: { MaoSectionHeader("流量") }
        Section {
          ForEach(
            (model.profile?.groups ?? []).filter {
              model.groupMembers($0).contains(member)
            }
          ) { group in
            HStack {
              Text(group.tag)
              Spacer()
              if model.groupCurrent(group) == member {
                Image(systemName: "checkmark.circle.fill")
                  .foregroundColor(.green)
              }
            }
          }
        } header: { MaoSectionHeader("所在策略组") }
        Section {
          Button("延迟测试") { model.testDelay(tag: member) }
          if !model.delayStatus.isEmpty {
            Text(model.delayStatus)
              .font(.footnote).foregroundColor(.secondary)
          }
        }
      }
      .navigationTitle("详细信息")
      .toolbar {
        Button("完成") { dismiss() }
      }
      .task { stats = await model.nodeStats(member: member) }
    }
  }
}

/// 编辑策略: which selector groups contain this member.
private struct EditStrategySheet: View {
  @ObservedObject var model: TunnelModel
  let member: String
  @Environment(\.dismiss) private var dismiss
  @State private var selected: Set<String> = []
  var body: some View {
    NavigationView {
      List {
        Section {
          ForEach(
            (model.profile?.groups ?? []).filter { $0.type == "selector" }
          ) { group in
            Toggle(group.tag, isOn: Binding(
              get: { selected.contains(group.tag) },
              set: { on in
                if on { selected.insert(group.tag) }
                else { selected.remove(group.tag) }
              }))
          }
        } header: {
          MaoSectionHeader("加入的策略组")
        } footer: {
          Text("保存后重连生效；机场节点由订阅决定成员时以内核为准。")
        }
      }
      .navigationTitle("编辑策略")
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Button("取消") { dismiss() }
        }
        ToolbarItem(placement: .confirmationAction) {
          Button("保存") {
            model.setMemberGroups(member: member, groupTags: selected)
            dismiss()
          }
        }
      }
      .onAppear {
        selected = Set(
          (model.profile?.groups ?? [])
            .filter { $0.outbounds.contains(member) }
            .map(\.tag))
      }
    }
  }
}

// MARK: 工具

private struct ToolRow: View {
  let title: String
  let icon: String
  let color: Color
  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: maoSymbol(icon))
        .font(.system(size: 14, weight: .semibold))
        .foregroundColor(.white)
        .frame(width: 28, height: 28)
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
        Section {
          NavigationLink(destination: CaptureRequestsView(model: model)) {
            ToolRow(title: "最近请求", icon: "clock.arrow.circlepath",
                    color: .orange)
          }
          NavigationLink(destination: MitMCaptureListView(model: model)) {
            ToolRow(title: "明文抓包记录", icon: "lock.open.fill",
                    color: .teal)
          }
          NavigationLink(destination: SavedCapturesView()) {
            ToolRow(title: "已保存捕获", icon: "archivebox.fill",
                    color: .brown)
          }
          NavigationLink(destination: CaptureSettingsView()) {
            ToolRow(title: "捕获设置", icon: "scope", color: .gray)
          }
        } header: { MaoSectionHeader("捕获") }
        Section {
          NavigationLink(destination: RealtimeStatsView(model: model)) {
            ToolRow(title: "实时统计", icon: "waveform.path.ecg",
                    color: .green)
          }
          NavigationLink(destination: TrafficStatsView(model: model)) {
            ToolRow(title: "流量统计", icon: "chart.bar.fill",
                    color: .blue)
          }
          NavigationLink(destination: SpeedTestFullView(model: model)) {
            ToolRow(title: "网速测试", icon: "gauge", color: .teal)
          }
          NavigationLink(destination: IPerfView()) {
            ToolRow(title: "iPerf3 测试", icon: "speedometer",
                    color: .purple)
          }
        } header: { MaoSectionHeader("统计") }
        Section {
          NavigationLink(destination: DNSLookupView(model: model)) {
            ToolRow(title: "DNS 结果", icon: "list.clipboard",
                    color: .green)
          }
          NavigationLink(destination: DiagnosticsView()) {
            ToolRow(title: "网络诊断", icon: "stethoscope", color: .red)
          }
          NavigationLink(destination: RouteTableView(model: model)) {
            ToolRow(title: "路由概览", icon: "tablecells", color: .indigo)
          }
          NavigationLink(destination: LogsView(model: model)) {
            ToolRow(title: "日志簿", icon: "doc.text.magnifyingglass",
                    color: .blue)
          }
        } header: { MaoSectionHeader("诊断") }
        Section {
          NavigationLink(destination: TempRulesView(model: model)) {
            ToolRow(title: "临时规则", icon: "timer", color: .orange)
          }
          NavigationLink(destination: RulesView(model: model)) {
            ToolRow(title: "规则与 DNS", icon: "arrow.triangle.branch",
                    color: .indigo)
          }
          NavigationLink(destination: GeoSiteView(model: model)) {
            ToolRow(title: "规则命中查询",
                    icon: "magnifyingglass.circle.fill", color: .blue)
          }
        } header: { MaoSectionHeader("规则") }
        Section {
          NavigationLink(destination: ScriptsView()) {
            ToolRow(title: "脚本（仅前台）", icon: "function", color: .indigo)
          }
          NavigationLink(destination: PiPView(model: model)) {
            ToolRow(title: "实时浮窗（PiP）", icon: "pip.fill", color: .indigo)
          }
          NavigationLink(destination: RemoteControllerView()) {
            ToolRow(title: "远程控制器（局域网）",
                    icon: "antenna.radiowaves.left.and.right",
                    color: .purple)
          }
          NavigationLink(destination: EventsView(model: model)) {
            ToolRow(title: "事件", icon: "bell.badge.fill", color: .pink)
          }
          NavigationLink(destination: WiFiTimelineView()) {
            ToolRow(title: "WiFi 时间轴", icon: "wifi", color: .cyan)
          }
          NavigationLink(destination: SystemInfoView(model: model)) {
            ToolRow(title: "系统信息", icon: "info.circle.fill",
                    color: .cyan)
          }
        } header: { MaoSectionHeader("高级 / 实验") }
      }
      .navigationTitle("工具")
    }
  }
}

private extension Color {
  static var sky: Color { Color(red: 0.2, green: 0.6, blue: 1.0) }
}

private struct DNSLookupView: View {
  @ObservedObject var model: TunnelModel
  @State private var items: [TunnelModel.DNSRecordItem] = []
  @State private var message = ""
  @State private var search = ""
  @State private var domain = "www.google.com"
  @State private var result = ""
  @State private var busy = false

  private var filtered: [TunnelModel.DNSRecordItem] {
    let key = search.trimmingCharacters(in: .whitespaces).lowercased()
    guard !key.isEmpty else { return items }
    return items.filter {
      $0.domain.lowercased().contains(key)
        || $0.server.lowercased().contains(key)
        || $0.ips.joined(separator: ",").contains(key)
    }
  }

  var body: some View {
    List {
      if !message.isEmpty {
        Section {
          Text(message).font(.footnote).foregroundColor(.secondary)
        }
      }
      Section {
        ForEach(filtered) { item in
          NavigationLink(destination: DNSRecordDetailView(item: item)) {
            VStack(alignment: .leading, spacing: 2) {
              Text(item.domain).lineLimit(1)
              Text(item.ips.isEmpty
                ? item.answers.first ?? item.rcode
                : item.ips.joined(separator: ", "))
                .font(.footnote).foregroundColor(.secondary).lineLimit(1)
              Text("DNS 响应服务器: \(item.cached ? "缓存" : item.server)")
                .font(.footnote).foregroundColor(.secondary).lineLimit(1)
            }
          }
        }
      }
      Section {
        TextField("域名", text: $domain)
          .autocapitalization(.none)
          .keyboardType(.URL)
        Button(busy ? "查询中…" : "手动查询（DoH）") { lookup() }
          .disabled(busy || domain.isEmpty)
        if !result.isEmpty {
          Text(result)
            .font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
        }
      } header: { MaoSectionHeader("手动查询") }
    }
    .navigationTitle("DNS 结果")
    .searchable(text: $search, prompt: "搜索")
    .toolbar {
      ToolbarItem(placement: .navigationBarTrailing) {
        Menu {
          Button("刷新") { Task { await reload() } }
          Button("清空记录", role: .destructive) {
            model.clearDNSRecords()
            items = []
            message = "已清空"
          }
        } label: {
          Image(systemName: "ellipsis.circle")
        }
      }
    }
    .task { await reload() }
    .refreshable { await reload() }
  }

  private func reload() async {
    let fetched = await model.fetchDNSRecords()
    items = fetched.items
    message = fetched.message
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

private struct DNSRecordDetailView: View {
  let item: TunnelModel.DNSRecordItem

  private func timeText(_ epoch: Int64) -> String {
    guard epoch > 0 else { return "-" }
    return MaoDate.full.string(
      from: Date(timeIntervalSince1970: TimeInterval(epoch)))
  }

  private var pathText: String {
    switch item.path {
    case "policy": return "nameserver-policy"
    case "fallback": return "fallback"
    case "cache": return "缓存"
    default: return "nameserver"
    }
  }

  var body: some View {
    List {
      Section {
        LabeledContent("域名", value: item.domain)
        LabeledContent("类型", value: item.qtype)
        LabeledContent("来自服务器", value: item.cached ? "缓存" : item.server)
        LabeledContent("路径", value: pathText)
        LabeledContent("时间开销", value: item.cached
          ? "缓存命中" : "\(item.elapsedMs) ms")
        LabeledContent("查询时间", value: timeText(item.at))
        LabeledContent("过期时间", value: timeText(item.expireAt))
        LabeledContent("备注", value: item.rcode == "NOERROR" || item.rcode.isEmpty
          ? (item.cached ? "缓存结果" : "上游响应") : item.rcode)
      }
      Section {
        if item.answers.isEmpty {
          Text("无地址记录").foregroundColor(.secondary)
        } else {
          ForEach(item.answers, id: \.self) { answer in
            Text(answer)
              .font(.system(.footnote, design: .monospaced))
              .textSelection(.enabled)
          }
        }
      } header: { MaoSectionHeader("地址") }
    }
    .navigationTitle(item.domain)
    .navigationBarTitleDisplayMode(.inline)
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
      Section {
        LabeledContent("机型", value: deviceModel)
        LabeledContent("系统", value: "iOS \(UIDevice.current.systemVersion)")
        LabeledContent("应用", value: "mao")
      } header: { MaoSectionHeader("设备") }
      Section {
        LabeledContent("状态", value: model.statusText)
        LabeledContent("模式", value: modeName(model.mode))
        LabeledContent("当前节点", value: model.selected?.name ?? "无")
        LabeledContent("手动节点", value: "\(model.nodes.count)")
        LabeledContent("配置节点", value: "\(model.profileNodes.count)")
        LabeledContent("连接数", value: "\(model.connectionCount)")
      } header: { MaoSectionHeader("隧道") }
    }
    .navigationTitle("系统信息")
  }
}

// MARK: 规则 + DNS

private struct RulesView: View {
  @ObservedObject var model: TunnelModel
  var body: some View { RulesListView(model: model) }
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
          .frame(maxWidth: .infinity, alignment: .leading)
      }
      if let warning = model.validationWarning {
        Text(warning).font(.footnote).foregroundColor(.orange)
          .frame(maxWidth: .infinity, alignment: .leading)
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
          model.regenerateProfile(force: true)
          draft = model.yamlText
          lastSynced = draft
          message = "已按当前节点重置"
        }
        .buttonStyle(.bordered)
      }
      Text("Clash YAML 配置：proxies 节点、proxy-groups 策略组、rules 分流、dns、sniffer 嗅探、tun、log-level 都可直接改，保存校验后重连生效。")
        .font(.footnote).foregroundColor(.secondary)
    }
    .padding()
    .navigationTitle("配置文件")
    .onAppear {
      if draft.isEmpty || draft == lastSynced {
        draft = model.yamlText
        lastSynced = draft
      }
    }
    .onChange(of: model.yamlText) { text in
      if draft == lastSynced {
        draft = text
        lastSynced = text
      }
    }
    .fileImporter(isPresented: $importing,
                  allowedContentTypes: [.json, .plainText, .yaml]) { result in
      if case .success(let url) = result,
        url.startAccessingSecurityScopedResource(),
        let text = try? String(contentsOf: url, encoding: .utf8)
      {
        message = model.importAny(text, name: url.deletingPathExtension().lastPathComponent)
        draft = model.yamlText
        lastSynced = draft
        url.stopAccessingSecurityScopedResource()
      }
    }
  }
}

// MARK: 日志

private struct LogsView: View {
  @ObservedObject var model: TunnelModel
  @State private var query = ""
  @State private var level = "ALL"
  @State private var copied = false
  private let levels = ["ALL", "DEBUG", "INFO", "WARN", "ERROR"]

  private var filteredLines: [String] {
    let raw = model.logs
      .split(separator: "\n", omittingEmptySubsequences: true)
      .map(String.init)
      .reversed()
    let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return raw.filter { line in
      let upper = line.uppercased()
      let levelOK: Bool
      if level == "ALL" {
        levelOK = true
      } else if level == "WARN" {
        levelOK = upper.contains("WARN") || upper.contains("WARNING")
      } else if level == "ERROR" {
        levelOK = upper.contains("ERROR") || upper.contains("ERR ") || upper.contains("FATAL")
      } else {
        levelOK = upper.contains(level)
      }
      if !levelOK { return false }
      if q.isEmpty { return true }
      return line.lowercased().contains(q)
    }
  }

  private func lineColor(_ line: String) -> Color {
    let upper = line.uppercased()
    if upper.contains("ERROR") || upper.contains("ERR ") || upper.contains("FATAL") {
      return .red
    }
    if upper.contains("WARN") || upper.contains("WARNING") {
      return .orange
    }
    if upper.contains("DEBUG") {
      return .secondary
    }
    return .primary
  }

  var body: some View {
    let lines = filteredLines
    ScrollView {
      if lines.isEmpty {
        Text(model.logs.isEmpty ? "点右上刷新拉取核心日志" : "没有匹配的日志")
          .font(.footnote)
          .foregroundColor(.secondary)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding()
      } else {
        LazyVStack(alignment: .leading, spacing: 6) {
          ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
            Text(line)
              .font(.system(.caption, design: .monospaced))
              .foregroundColor(lineColor(line))
              .frame(maxWidth: .infinity, alignment: .leading)
              .textSelection(.enabled)
            Divider()
          }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
      }
    }
    .navigationTitle("日志簿")
    .navigationBarTitleDisplayMode(.inline)
    .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "搜索日志")
    .toolbar {
      ToolbarItemGroup(placement: .topBarTrailing) {
        Menu {
          ForEach(levels, id: \.self) { lv in
            Button {
              level = lv
            } label: {
              HStack {
                Text(lv)
                if level == lv { Image(systemName: "checkmark") }
              }
            }
          }
        } label: {
          Text(level).font(.caption.bold())
        }
        Button {
          UIPasteboard.general.string = lines.joined(separator: "\n")
          copied = true
          DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
        } label: {
          Image(systemName: copied ? "checkmark" : "doc.on.doc")
        }
        .disabled(lines.isEmpty)
        Button {
          model.logs = ""
          copied = false
        } label: {
          Image(systemName: "trash")
        }
        .disabled(model.logs.isEmpty)
        Button {
          model.fetchLogs()
        } label: {
          Image(systemName: "arrow.clockwise")
        }
      }
    }
    .onAppear { model.fetchLogs() }
  }
}

// MARK: 按需连接 (Stash)

private struct OnDemandView: View {
  @ObservedObject var model: TunnelModel
  @State private var newSSID = ""
  var body: some View {
    List {
      Section {
        Toggle("保持运行", isOn: Binding(
          get: { model.keepRunning },
          set: { model.keepRunning = $0; model.updateOnDemand() }))
        Toggle("按需连接", isOn: Binding(
          get: { model.onDemandEnabled },
          set: { model.onDemandEnabled = $0; model.updateOnDemand() }))
      } footer: {
        Text("保持运行：断开后系统自动重连，休眠不断开。按需连接：按下面网络条件自动连接。")
      }
      Section {
        Toggle("Wi-Fi 启用", isOn: Binding(
          get: { model.onDemandWiFi },
          set: { model.onDemandWiFi = $0; model.updateOnDemand() }))
        ForEach(model.excludedSSIDs, id: \.self) { ssid in
          HStack {
            Image(systemName: "wifi.slash").foregroundColor(.secondary)
            Text(ssid)
            Spacer()
            Text("排除").font(.footnote).foregroundColor(.secondary)
          }
        }
        .onDelete { offsets in
          model.excludedSSIDs.remove(atOffsets: offsets)
          model.updateOnDemand()
        }
        HStack {
          TextField("排除的 SSID", text: $newSSID)
            .autocapitalization(.none)
          Button("添加") {
            let ssid = newSSID.trimmingCharacters(in: .whitespaces)
            guard !ssid.isEmpty, !model.excludedSSIDs.contains(ssid) else { return }
            model.excludedSSIDs.append(ssid)
            newSSID = ""
            model.updateOnDemand()
          }
          .disabled(newSSID.trimmingCharacters(in: .whitespaces).isEmpty)
        }
      } header: { MaoSectionHeader("Wi-Fi") }
      Section {
        Toggle("蜂窝启用", isOn: Binding(
          get: { model.onDemandCellular },
          set: { model.onDemandCellular = $0; model.updateOnDemand() }))
      } header: { MaoSectionHeader("蜂窝") }
    }
    .navigationTitle("按需连接")
  }
}

// MARK: 设置

private struct SettingsView: View {
  @ObservedObject var model: TunnelModel
  @AppStorage("appearance.theme") private var theme = "system"
  var body: some View {
    NavigationView {
      List {
        Section {
          NavigationLink(destination: ProfilesView(model: model)) {
            ToolRow(title: "配置列表", icon: "doc.on.doc.fill", color: .teal)
          }
          NavigationLink(destination: SyncView(model: model)) {
            ToolRow(title: "配置同步", icon: "icloud.fill", color: .blue)
          }
          NavigationLink(destination: ResourcesView(model: model)) {
            ToolRow(title: "远程资源 / 订阅", icon: "cloud.fill", color: .orange)
          }
        } header: { MaoSectionHeader("配置文件") }
        Section {
          NavigationLink(destination: OverridesView()) {
            ToolRow(title: "模块", icon: "star.fill", color: .purple)
          }
          NavigationLink(destination: AdBlockView(model: model)) {
            ToolRow(title: "拦截广告", icon: "hand.raised.fill", color: .red)
          }
          NavigationLink(destination: RewriteView()) {
            ToolRow(title: "HTTP 改写", icon: "hammer.fill", color: .purple)
          }
          NavigationLink(destination: MitMView(model: model)) {
            ToolRow(title: "MitM CA", icon: "lock.fill", color: .blue)
          }
        } header: { MaoSectionHeader("功能") }
        Section {
          Picker("主题", selection: $theme) {
            Label("跟随系统", systemImage: "circle.lefthalf.filled").tag("system")
            Label("白天", systemImage: "sun.max.fill").tag("light")
            Label("黑夜", systemImage: "moon.fill").tag("dark")
          }
          .pickerStyle(.segmented)
        } header: { MaoSectionHeader("外观") }
        Section {
          HStack {
            Text("连接")
            Spacer()
            Text(model.statusText)
              .font(.subheadline)
              .foregroundStyle(.secondary)
          }
          HStack {
            Text("模式")
            Spacer()
            Menu {
              ForEach([("rule", "规则"), ("global", "全局"), ("direct", "直连")], id: \.0) { item in
                Button {
                  model.setMode(item.0)
                } label: {
                  if model.mode == item.0 {
                    Label(item.1, systemImage: "checkmark")
                  } else {
                    Text(item.1)
                  }
                }
              }
            } label: {
              HStack(spacing: 4) {
                Text(model.mode == "global" ? "全局" : (model.mode == "direct" ? "直连" : "规则"))
                Image(systemName: "chevron.up.chevron.down")
                  .font(.caption2)
              }
              .font(.subheadline)
              .foregroundStyle(.secondary)
            }
          }
          NavigationLink(destination: OnDemandView(model: model)) {
            HStack {
              ToolRow(title: "按需连接", icon: "bolt.horizontal.circle.fill", color: .green)
              Spacer()
              Text(model.keepRunning ? "保持运行"
                : (model.onDemandEnabled ? "已启用" : "已关闭"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }
          }
        } header: { MaoSectionHeader("隧道") }
        Section {
          NavigationLink(destination: NetworkSettingsView(model: model)) {
            ToolRow(title: "网络设置", icon: "antenna.radiowaves.left.and.right", color: .indigo)
          }
          NavigationLink(destination: DNSSettingsView(model: model)) {
            ToolRow(title: "DNS 设置", icon: "network", color: .teal)
          }
          NavigationLink(destination: GeoIPSettingsView()) {
            ToolRow(title: "GeoIP 数据库", icon: "globe.asia.australia.fill", color: .blue)
          }
          NavigationLink(destination: ProxyListView(model: model)) {
            ToolRow(title: "代理节点", icon: "paperplane.fill", color: .orange)
          }
          Toggle("Fake-IP", isOn: Binding(
            get: { model.profile?.dns?.fake_ip ?? true },
            set: { model.setFakeIP($0) }))
        } header: { MaoSectionHeader("网络") }
        Section {
          TextField("订阅链接 https://…", text: $model.subscriptionURL)
            .autocapitalization(.none)
            .font(.footnote)
          Button("更新订阅") { Task { await model.updateSubscription() } }
          if !model.providerStatus.isEmpty {
            Text(model.providerStatus)
              .font(.footnote).foregroundColor(.secondary)
          }
          Text("规则集 geosite-cn / geoip-cn 内置本地；远程规则集经代理下载更新。")
            .font(.footnote).foregroundColor(.secondary)
        } header: { MaoSectionHeader("资源") }
        Section {
          LabeledContent("应用", value: "mao")
          LabeledContent("引擎", value: model.engineDisplay)
          Text("个人自用。默认 Mihomo 内核，tsubasa 为原生出站类型。tsubasa/yamabiko 为 PolyForm Noncommercial，Mihomo 为 GPL-3.0。")
            .font(.footnote).foregroundColor(.secondary)
        } header: { MaoSectionHeader("关于") }
      }
      .navigationTitle("设置")
    }
  }
}

// MARK: 多配置 / 同步

private struct ProfilesView: View {
  @ObservedObject var model: TunnelModel
  var body: some View { ConfigListView(model: model) }
}

private struct SyncView: View {
  @ObservedObject var model: TunnelModel
  @State private var message = ""
  var body: some View {
    List {
      Section {
        Button("上传当前配置到 iCloud") {
          let store = NSUbiquitousKeyValueStore.default
          store.set(model.yamlText, forKey: "mao.profile")
          store.set(model.profile?.name ?? "mao", forKey: "mao.profile.name")
          message = store.synchronize() ? "已上传" : "上传已排队（iCloud 未就绪时稍后同步）"
        }
        Button("从 iCloud 下载配置") {
          let store = NSUbiquitousKeyValueStore.default
          store.synchronize()
          if let text = store.string(forKey: "mao.profile") {
            message = model.importAny(
              text, name: store.string(forKey: "mao.profile.name") ?? "iCloud 配置")
          } else {
            message = "iCloud 里没有配置"
          }
        }
        Text("走 iCloud 键值存储，同一 Apple ID 设备间同步。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("iCloud 同步") }
      Section {
        ShareLink(item: model.yamlText) { Text("导出当前配置（YAML）") }
      } header: { MaoSectionHeader("文件导出") }
      if !message.isEmpty {
        Section { Text(message).font(.caption) }
      }
    }
    .navigationTitle("配置同步")
  }
}

// MARK: GeoIP 数据库

private struct GeoIPSettingsView: View {
  private static let defaultURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country-lite.mmdb"
  @AppStorage("geoip.customURL") private var customURL = ""
  @AppStorage("geoip.autoUpdate") private var autoUpdate = false
  @AppStorage("geoip.lastUpdated") private var lastUpdated: Double = 0
  @State private var updating = false
  @State private var statusMessage = ""
  @State private var isError = false

  private var lastUpdatedText: String {
    guard lastUpdated > 0 else { return "从未更新" }
    let fmt = DateFormatter()
    fmt.dateFormat = "yyyy-MM-dd HH:mm"
    return fmt.string(from: Date(timeIntervalSince1970: lastUpdated))
  }

  var body: some View {
    List {
      Section {
        LabeledContent("最后更新", value: lastUpdatedText)
        Button {
          Task { await updateGeoIP() }
        } label: {
          HStack(spacing: 8) {
            if updating {
              ProgressView()
                .controlSize(.small)
            }
            Text(updating ? "正在下载..." : "现在更新...")
          }
        }
        .disabled(updating)
        if !statusMessage.isEmpty {
          Text(statusMessage)
            .font(.footnote)
            .foregroundColor(isError ? .red : .secondary)
        }
      } header: {
        MaoSectionHeader("GEOIP 数据库")
      } footer: {
        Text("按需下载轻量 Country.mmdb 到共享目录，不内置进 IPA，节省安装包体积与运行内存。")
      }

      Section {
        TextField(Self.defaultURL, text: $customURL)
          .font(.footnote.monospaced())
          .autocapitalization(.none)
          .disableAutocorrection(true)
          .keyboardType(.URL)
        Toggle("自动更新", isOn: $autoUpdate)
      } header: {
        MaoSectionHeader("自定义 GEOIP 数据库 URL")
      } footer: {
        Text("开启后将每周自动更新 GeoIP 数据库（geox-url / geo-auto-update）。")
      }
    }
    .navigationTitle("GeoIP 数据库")
    .navigationBarTitleDisplayMode(.inline)
  }

  private func destinationFileURL() -> URL {
    let fm = FileManager.default
    let base: URL
    if let shared = Shared.sharedContainer {
      base = shared.appendingPathComponent("maovpn", isDirectory: true)
    } else if let appSup = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
      base = appSup.appendingPathComponent("maovpn", isDirectory: true)
    } else {
      base = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
    }
    try? fm.createDirectory(at: base, withIntermediateDirectories: true)
    return base.appendingPathComponent("Country.mmdb")
  }

  @MainActor
  private func updateGeoIP() async {
    let raw = customURL.trimmingCharacters(in: .whitespacesAndNewlines)
    let targetString = raw.isEmpty ? Self.defaultURL : raw
    guard let url = URL(string: targetString),
          let scheme = url.scheme?.lowercased(),
          scheme == "http" || scheme == "https" else {
      isError = true
      statusMessage = "URL 无效，请输入 http/https 链接"
      return
    }
    updating = true
    isError = false
    statusMessage = ""
    defer { updating = false }
    do {
      let (tempURL, response) = try await URLSession.shared.download(from: url)
      defer { try? FileManager.default.removeItem(at: tempURL) }
      guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        isError = true
        statusMessage = "下载失败（HTTP \(code)）"
        return
      }
      let attrs = try FileManager.default.attributesOfItem(atPath: tempURL.path)
      let bytes = (attrs[.size] as? NSNumber)?.int64Value ?? 0
      guard bytes > 0 else {
        isError = true
        statusMessage = "下载失败：文件为空"
        return
      }
      let dest = destinationFileURL()
      let fm = FileManager.default
      if fm.fileExists(atPath: dest.path) {
        try fm.removeItem(at: dest)
      }
      try fm.moveItem(at: tempURL, to: dest)
      lastUpdated = Date().timeIntervalSince1970
      let sizeStr = ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
      isError = false
      statusMessage = "已更新（\(sizeStr)）"
    } catch {
      isError = true
      statusMessage = "下载失败：\(error.localizedDescription)"
    }
  }
}
