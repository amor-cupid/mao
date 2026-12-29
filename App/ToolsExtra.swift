import AVFoundation
import AVKit
import Charts
import Core
import Network
import SwiftUI
import UIKit

// Surge-style tools: 实时统计 / 流量统计 / 事件 / 临时规则 /
// 已保存捕获 / WiFi 时间轴 / 路由表 / iPerf / 实时浮窗.
// Everything here reads real state or records real data; lists
// are capped in FeatureStore for memory.

private func fmtBytes(_ value: Int64) -> String {
  let units = ["B", "KB", "MB", "GB", "TB"]
  var v = Double(value)
  var i = 0
  while v >= 1024, i < units.count - 1 { v /= 1024; i += 1 }
  return i == 0 ? "\(value) B" : String(format: "%.1f %@", v, units[i])
}

// MARK: 实时统计

struct RealtimeStatsView: View {
  @ObservedObject var model: TunnelModel
  @State private var samples: [(down: Int64, up: Int64)] = []
  private var appMemoryMB: Int {
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(
      MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
    let result = withUnsafeMutablePointer(to: &info) {
      $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO),
                  $0, &count)
      }
    }
    return result == KERN_SUCCESS
      ? Int(info.resident_size / 1_048_576) : -1
  }
  private var extensionMemoryLine: String {
    model.logs.split(separator: "\n").reversed()
      .first { $0.contains("memory available") }
      .map(String.init) ?? "暂无（连接后工具页日志记录）"
  }
  var body: some View {
    List {
      Section {
        LabeledContent("状态", value: model.statusText)
        LabeledContent("下载速度",
                       value: "\(fmtBytes(model.downloadSpeed))/s")
        LabeledContent("上传速度",
                       value: "\(fmtBytes(model.uploadSpeed))/s")
        LabeledContent("活动连接", value: "\(model.connectionCount)")
        LabeledContent("本次下载", value: fmtBytes(model.downloadTotal))
        LabeledContent("本次上传", value: fmtBytes(model.uploadTotal))
      } header: { MaoSectionHeader("当前") }
      Section {
        if samples.count < 2 {
          Text("连接节点后开始采样")
            .font(.footnote).foregroundColor(.secondary)
        } else {
          Chart {
            ForEach(Array(samples.enumerated()), id: \.offset) { idx, s in
              LineMark(x: .value("秒", idx),
                       y: .value("下载", Double(s.down) / 1024))
                .foregroundStyle(.green)
              LineMark(x: .value("秒", idx),
                       y: .value("上传", Double(s.up) / 1024))
                .foregroundStyle(.orange)
            }
          }
          .frame(height: 160)
          Text("单位 KB/s，绿=下载 橙=上传")
            .font(.footnote).foregroundColor(.secondary)
        }
      } header: { MaoSectionHeader("速度曲线（近 60 秒）") }
      Section {
        LabeledContent("App 占用",
                       value: appMemoryMB >= 0 ? "\(appMemoryMB) MB" : "未知")
        Text("扩展: \(extensionMemoryLine)")
          .font(.system(.footnote, design: .monospaced))
          .foregroundColor(.secondary)
      } header: { MaoSectionHeader("内存") }
    }
    .navigationTitle("实时统计")
    .task {
      model.fetchLogs()
      while !Task.isCancelled {
        await model.fetchStats()
        if model.connected {
          samples.append((model.downloadSpeed, model.uploadSpeed))
          if samples.count > 60 {
            samples.removeFirst(samples.count - 60)
          }
        }
        try? await Task.sleep(nanoseconds: 1_000_000_000)
      }
    }
  }
}

// MARK: 流量统计

struct TrafficStatsView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var store = FeatureStore.shared
  @State private var period = "today"
  @State private var group = "host"
  var body: some View {
    let rows = store.trafficRows(period: period, group: group)
    let totalReq = rows.reduce(Int64(0)) { $0 + $1.requests }
    let totalUp = rows.reduce(Int64(0)) { $0 + $1.up }
    let totalDown = rows.reduce(Int64(0)) { $0 + $1.down }
    List {
      Section {
        Picker("周期", selection: $period) {
          Text("今日").tag("today")
          Text("本月").tag("month")
          Text("上月").tag("lastMonth")
        }
        .pickerStyle(.segmented)
        Picker("分组", selection: $group) {
          Text("主机名").tag("host")
          Text("策略").tag("policy")
          Text("接口").tag("interface")
        }
        .pickerStyle(.segmented)
        HStack {
          VStack(alignment: .leading) {
            Text("\(totalReq)").font(.title3).fontWeight(.semibold)
            Text("请求数").font(.footnote).foregroundColor(.secondary)
          }
          Spacer()
          VStack(alignment: .leading) {
            Text(fmtBytes(totalDown)).font(.title3).fontWeight(.semibold)
            Text("下载").font(.footnote).foregroundColor(.secondary)
          }
          Spacer()
          VStack(alignment: .leading) {
            Text(fmtBytes(totalUp)).font(.title3).fontWeight(.semibold)
            Text("上传").font(.footnote).foregroundColor(.secondary)
          }
        }
      }
      Section {
        if rows.isEmpty {
          Text("暂无数据。连接节点并打开首页停留几秒开始记录，数据保存在本机约 70 天。")
            .font(.footnote).foregroundColor(.secondary)
        }
        ForEach(rows.prefix(100), id: \.name) { row in
          VStack(alignment: .leading, spacing: 3) {
            Text(row.name).lineLimit(1)
            HStack(spacing: 12) {
              Text("请求 \(row.requests)")
              Text("↓ \(fmtBytes(row.down))")
              Text("↑ \(fmtBytes(row.up))")
              Spacer()
              Text(fmtBytes(row.up + row.down)).fontWeight(.medium)
            }
            .font(.footnote).foregroundColor(.secondary)
          }
        }
      } header: { MaoSectionHeader(groupName) }
      Section {
        Button("清空流量统计", role: .destructive) {
          store.clearTraffic()
        }
      }
    }
    .navigationTitle("流量统计")
    .task {
      while !Task.isCancelled {
        if model.connected {
          let items = await model.fetchConnectionItems()
          store.recordTraffic(items)
        }
        try? await Task.sleep(nanoseconds: 5_000_000_000)
      }
    }
  }
  private var groupName: String {
    ["host": "主机名", "policy": "策略", "interface": "接口"][group]
      ?? group
  }
}

// MARK: 事件

struct EventsView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var store = FeatureStore.shared

  struct MaoEvent: Identifiable {
    let id: String
    let date: Date?
    let level: String
    let text: String
  }

  private var events: [MaoEvent] {
    var out: [MaoEvent] = []
    for (i, row) in store.events.enumerated() {
      out.append(Self.parseAppEvent(row, index: i))
    }
    let clearedAt = store.eventsClearedAt
    for (i, line) in model.logs.split(separator: "\n").enumerated() {
      if let e = Self.humanizeLogLine(String(line), index: i),
        (e.date?.timeIntervalSince1970 ?? .infinity) > clearedAt {
        out.append(e)
      }
    }
    return out.sorted {
      ($0.date ?? .distantPast) > ($1.date ?? .distantPast)
    }.prefix(200).map { $0 }
  }

  var body: some View {
    List {
      Section {
        if events.isEmpty {
          Text("连接/断开/切换节点等事件会记录在这里")
            .font(.subheadline).foregroundColor(.secondary)
        }
        ForEach(events) { event in
          VStack(alignment: .leading, spacing: 4) {
            Text(event.text).font(.body)
            HStack(spacing: 6) {
              Text(event.level)
                .font(.caption2.bold())
                .foregroundColor(.white)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(Self.levelColor(event.level))
                .cornerRadius(4)
              if let date = event.date {
                Text(Self.chineseDate(date))
                  .font(.subheadline).foregroundColor(.secondary)
              }
            }
          }
          .padding(.vertical, 2)
        }
      } footer: {
        Text("原始日志在工具页「日志簿」里。")
      }
    }
    .navigationTitle("事件")
    .toolbar {
      Button("刷新") { model.fetchLogs() }
      if !events.isEmpty {
        Button("清空", role: .destructive) { store.clearEvents() }
      }
    }
    .onAppear { model.fetchLogs() }
  }

  private static func levelColor(_ level: String) -> Color {
    switch level {
    case "ERROR": return .red
    case "WARN": return .orange
    default: return .green
    }
  }

  private static func chineseDate(_ date: Date) -> String {
    return MaoDate.chinese.string(from: date)
  }

  private static func parseAppEvent(_ row: String,
                                    index: Int) -> MaoEvent {
    if let bar = row.firstIndex(of: "|"),
       let epoch = Double(row[..<bar]) {
      return MaoEvent(id: "app\(index)",
                      date: Date(timeIntervalSince1970: epoch),
                      level: "INFO",
                      text: String(row[row.index(after: bar)...]))
    }
    // Old rows: localized stamp + text, e.g.
    // "29/12/2026, 11:50:44 AM 隧道已断开".
    let parts = row.split(separator: " ", maxSplits: 3)
    if parts.count == 4 {
      let stamp = parts[0...2].joined(separator: " ")
      for fmt in ["dd/MM/yyyy, h:mm:ss a", "M/d/yy, h:mm:ss a",
                  "yyyy/M/d, h:mm:ss a"] {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = fmt
        if let date = f.date(from: stamp) {
          return MaoEvent(id: "app\(index)", date: date,
                          level: "INFO", text: String(parts[3]))
        }
      }
    }
    return MaoEvent(id: "app\(index)", date: nil,
                    level: "INFO", text: row)
  }

  // Extension log lines become plain-language events; routine
  // lines are dropped here and stay available in the logbook.
  private static func humanizeLogLine(_ line: String,
                                      index: Int) -> MaoEvent? {
    var rest = line
    var date: Date?
    if line.hasPrefix("["),
       let close = line.firstIndex(of: "]") {
      let stamp = String(line[line.index(after: line.startIndex)..<close])
      date = MaoDate.iso.date(from: stamp)
      rest = String(line[line.index(after: close)...])
        .trimmingCharacters(in: .whitespaces)
    }
    func event(_ level: String, _ text: String) -> MaoEvent {
      MaoEvent(id: "ext\(index)", date: date, level: level, text: text)
    }
    if rest.hasPrefix("select "), rest.contains(" -> ") {
      let body = rest.dropFirst(7)
      let sides = body.components(separatedBy: " -> ")
      if sides.count == 2 {
        let target = sides[1].components(separatedBy: " ").first ?? sides[1]
        return event("INFO", "策略组 \(sides[0]) 已切换到 \(target)。")
      }
    }
    if rest.hasPrefix("provider "), rest.contains(" nodes") {
      let name = rest.dropFirst(9)
        .components(separatedBy: ":").first ?? ""
      let count = rest.components(separatedBy: ": ").last?
        .components(separatedBy: " ").first ?? ""
      return event("INFO", "机场订阅 \(name) 已更新，共 \(count) 个节点。")
    }
    if rest.hasPrefix("stop reason") {
      if let m = rest.range(of: "memory available "),
         let mb = rest[m.upperBound...]
           .components(separatedBy: " ").first {
        return event("INFO", "隧道已停止，扩展内存可用 \(mb) MB。")
      }
      return event("INFO", "隧道已停止。")
    }
    if rest.hasPrefix("start engine") || rest == "started" {
      return event("INFO", "隧道引擎已启动。")
    }
    let lower = rest.lowercased()
    if lower.contains("error") || lower.contains("failed") {
      return event("ERROR", "隧道出错：\(rest)")
    }
    if lower.contains("warn") {
      return event("WARN", rest)
    }
    return nil
  }
}

// MARK: 临时规则

struct TempRulesView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var store = FeatureStore.shared
  @State private var showAdd = false
  var body: some View {
    List {
      Section {
        Button {
          showAdd = true
        } label: {
          HStack(spacing: 12) {
            Image(systemName: "plus.circle.fill")
              .foregroundColor(.green)
              .font(.title3)
            Text("新增...").foregroundColor(.accentColor)
          }
        }
      }
      Section {
        if store.activeTempRules.isEmpty {
          Text("无项目").foregroundColor(.secondary)
        } else {
          ForEach(store.activeTempRules) { rule in
            VStack(alignment: .leading, spacing: 2) {
              Text("\(rule.kind),\(rule.value),\(rule.outbound)")
                .font(.system(.body, design: .monospaced))
              Text("到期 \(rule.expiresAt)")
                .font(.footnote).foregroundColor(.secondary)
            }
          }
          .onDelete { offsets in
            let ids = offsets.map { store.activeTempRules[$0].id }
            store.tempRules.removeAll { ids.contains($0.id) }
            store.save()
          }
        }
      } footer: {
        Text("临时规则不会写入到配置，将在 mao 停止后消失。连接时排在全部规则最前面，优先命中；添加/删除后重连生效。")
      }
    }
    .navigationTitle("临时规则")
    .sheet(isPresented: $showAdd) {
      TempRuleAddView(model: model)
    }
  }
}

struct TempRuleAddView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var store = FeatureStore.shared
  @Environment(\.dismiss) private var dismiss
  @State private var kind = "DOMAIN-SUFFIX"
  @State private var value = ""
  @State private var outbound = "direct"
  @State private var hours = 1.0
  private var outbounds: [String] {
    var list = ["direct", "Proxy", "block"]
    for group in model.profile?.groups ?? []
    where !list.contains(group.tag) {
      list.append(group.tag)
    }
    return list
  }
  var body: some View {
    NavigationView {
      Form {
        Section {
          Picker("类型", selection: $kind) {
            Text("DOMAIN-SUFFIX").tag("DOMAIN-SUFFIX")
            Text("DOMAIN").tag("DOMAIN")
            Text("DOMAIN-KEYWORD").tag("DOMAIN-KEYWORD")
            Text("IP-CIDR").tag("IP-CIDR")
          }
          TextField("值，如 example.com", text: $value)
            .autocapitalization(.none)
            .font(.system(.body, design: .monospaced))
          Picker("出站", selection: $outbound) {
            ForEach(outbounds, id: \.self) { Text($0).tag($0) }
          }
          Picker("有效期", selection: $hours) {
            Text("10 分钟").tag(1.0 / 6)
            Text("1 小时").tag(1.0)
            Text("6 小时").tag(6.0)
            Text("24 小时").tag(24.0)
          }
        }
      }
      .navigationTitle("新增临时规则")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Button("取消") { dismiss() }
        }
        ToolbarItem(placement: .confirmationAction) {
          Button("添加") {
            let v = value.trimmingCharacters(in: .whitespaces)
            guard !v.isEmpty else { return }
            var rule = TempRule()
            rule.kind = kind
            rule.value = v
            rule.outbound = outbound
            rule.expiresAt = ISO8601DateFormatter().string(
              from: Date().addingTimeInterval(hours * 3600))
            store.tempRules.append(rule)
            store.save()
            store.recordEvent("添加临时规则 \(kind),\(v),\(outbound)")
            dismiss()
          }
          .disabled(value.trimmingCharacters(in: .whitespaces).isEmpty)
        }
      }
    }
  }
}

// MARK: 已保存捕获

struct SavedCapturesView: View {
  @ObservedObject var store = FeatureStore.shared
  @State private var confirmDeleteAll = false

  private var favorites: [SavedCapture] {
    store.savedCaptures.filter(\.favorite)
  }
  private var sessions: [SavedCapture] {
    store.savedCaptures.filter { !$0.favorite }
  }

  var body: some View {
    List {
      Section {
        Toggle("备份到 iCloud", isOn: Binding(
          get: { store.captureBackupOn },
          set: { store.setCaptureBackup($0) }))
        Toggle("7 天后自动删除", isOn: Binding(
          get: { store.captureAutoDelete7 },
          set: { store.setCaptureAutoDelete7($0) }))
        Text("收藏的会话不自动删除。备份开启后已保存捕获同步到 iCloud。")
          .font(.footnote).foregroundColor(.secondary)
      }
      if store.savedCaptures.isEmpty {
        Section {
          Text("暂无会话。在「最近请求」页点保存快照，把当前捕获存下来。")
            .font(.footnote).foregroundColor(.secondary)
        }
      }
      if !favorites.isEmpty {
        Section {
          ForEach(favorites) { capture in row(capture) }
            .onDelete { delete(favorites, $0) }
        } header: { MaoSectionHeader("收藏") }
      }
      if !sessions.isEmpty {
        Section {
          ForEach(sessions) { capture in row(capture) }
            .onDelete { delete(sessions, $0) }
        } header: { MaoSectionHeader("会话") }
      }
    }
    .navigationTitle("已保存捕获")
    .toolbar {
      ToolbarItem(placement: .navigationBarTrailing) {
        Menu {
          Button("删除全部", role: .destructive) {
            confirmDeleteAll = true
          }
          .disabled(store.savedCaptures.isEmpty)
        } label: {
          Image(systemName: "ellipsis.circle")
        }
      }
    }
    .confirmationDialog("删除全部已保存捕获？",
                        isPresented: $confirmDeleteAll,
                        titleVisibility: .visible) {
      Button("删除全部", role: .destructive) {
        store.deleteAllCaptures()
      }
      Button("取消", role: .cancel) {}
    }
    .onAppear { store.pruneOldCaptures() }
  }

  private func row(_ capture: SavedCapture) -> some View {
    NavigationLink(destination: SavedCaptureDetail(capture: capture)) {
      HStack {
        VStack(alignment: .leading, spacing: 2) {
          Text(capture.name)
          Text("\(capture.rows.count) 条 · \(capture.createdAt)")
            .font(.footnote).foregroundColor(.secondary)
        }
        Spacer()
        Button {
          store.toggleCaptureFavorite(capture.id)
        } label: {
          Image(systemName: capture.favorite ? "star.fill" : "star")
            .foregroundColor(capture.favorite ? .yellow : .secondary)
        }
        .buttonStyle(.plain)
      }
    }
  }

  private func delete(_ list: [SavedCapture], _ offsets: IndexSet) {
    let ids = Set(offsets.map { list[$0].id })
    store.savedCaptures.removeAll { ids.contains($0.id) }
    store.save()
    store.backupCaptures()
  }
}

private struct SavedCaptureDetail: View {
  let capture: SavedCapture
  var body: some View {
    List {
      ForEach(Array(capture.rows.enumerated()), id: \.offset) { _, row in
        Text(row).font(.system(.footnote, design: .monospaced))
          .textSelection(.enabled)
      }
    }
    .navigationTitle(capture.name)
    .toolbar {
      ShareLink(item: capture.rows.joined(separator: "\n")) {
        Image(systemName: "square.and.arrow.up")
      }
    }
  }
}

// MARK: WiFi 时间轴

struct WiFiTimelineView: View {
  @ObservedObject var store = FeatureStore.shared
  var body: some View {
    List {
      Section {
        LabeledContent("当前接口", value: store.currentInterface)
        Text("网络切换时自动记录；Wi-Fi 名称能读到时一并记下（系统不给时只记接口类型）。")
          .font(.footnote).foregroundColor(.secondary)
      }
      Section {
        if store.wifiTimeline.isEmpty {
          Text("暂无记录，切换 Wi-Fi/蜂窝后回来看看")
            .font(.footnote).foregroundColor(.secondary)
        }
        ForEach(Array(store.wifiTimeline.reversed().enumerated()),
                id: \.offset) { _, row in
          Text(row).font(.system(.footnote, design: .monospaced))
        }
      } header: { MaoSectionHeader("时间轴 (\(store.wifiTimeline.count))") }
    }
    .navigationTitle("WiFi 时间轴")
    .toolbar {
      if !store.wifiTimeline.isEmpty {
        Button("清空", role: .destructive) { store.clearTimeline() }
      }
    }
  }
}

// MARK: 路由表

struct RouteTableView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var store = FeatureStore.shared
  var body: some View {
    List {
      Section {
        LabeledContent("状态", value: model.statusText)
        LabeledContent("出站模式", value: model.mode)
        LabeledContent("当前节点", value: model.selected?.name ?? "无")
        LabeledContent("当前接口", value: store.currentInterface)
        LabeledContent("引擎", value: model.engineDisplay)
        LabeledContent("tun 地址",
                       value: model.connectedEngine == "singbox"
                         ? "172.19.0.1/30" : "198.18.0.1/30")
        LabeledContent("兜底 FINAL",
                       value: model.profile?.final ?? "Proxy")
      } header: { MaoSectionHeader("隧道") }
      Section {
        LabeledContent("模式",
                       value: model.profile?.dns?.enhanced_mode
                         ?? "fake-ip")
        ForEach(model.profile?.dns?.nameserver ?? [], id: \.self) {
          LabeledContent("nameserver", value: $0)
        }
        ForEach(model.profile?.dns?.fallback ?? [], id: \.self) {
          LabeledContent("fallback", value: $0)
        }
      } header: { MaoSectionHeader("DNS") }
      Section {
        ForEach(model.profile?.groups ?? []) { group in
          HStack {
            Text(group.tag)
            Spacer()
            Text(group.type == "urltest"
              ? "自动测速"
              : (group.default ?? group.outbounds.first ?? ""))
              .foregroundColor(.secondary)
          }
        }
      } header: { MaoSectionHeader("策略组") }
      Section {
        ForEach(Array((model.profile?.rules ?? []).enumerated()),
                id: \.offset) { _, rule in
          HStack {
            Text(rule.summary)
              .font(.system(.footnote, design: .monospaced))
              .lineLimit(1)
            Spacer()
            Text(rule.outbound).foregroundColor(.secondary)
          }
        }
        Text("CN 域名/IP 另有内置 geosite-cn/geoip-cn 直连规则集。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("规则 (\(model.profile?.rules?.count ?? 0))") }
    }
    .navigationTitle("路由概览")
  }
}

// MARK: iPerf3 测试
// Real iperf3 protocol (core/iperf.go): client against an
// `iperf3 -s` server, reverse = server sends, plus a local
// server other iperf3 clients can test against.

struct IPerfView: View {
  @State private var host = ""
  @State private var port = "5201"
  @State private var reverse = false
  @State private var seconds = 5.0
  @State private var running = false
  @State private var result = ""
  @State private var serverOn = false
  @State private var serverStatus = ""

  var body: some View {
    List {
      Section {
        HStack {
          Text("主机")
          TextField("IP 或域名", text: $host)
            .autocapitalization(.none)
            .multilineTextAlignment(.trailing)
            .font(.system(.footnote, design: .monospaced))
        }
        HStack {
          Text("端口")
          TextField("5201", text: $port)
            .keyboardType(.numberPad)
            .multilineTextAlignment(.trailing)
        }
        Toggle("反向（服务端发送）", isOn: $reverse)
        Picker("持续时间", selection: $seconds) {
          Text("3 秒").tag(3.0)
          Text("5 秒").tag(5.0)
          Text("10 秒").tag(10.0)
          Text("30 秒").tag(30.0)
        }
        Button(running ? "测试中…" : "开始测试") { run() }
          .buttonStyle(.borderedProminent)
          .disabled(running || host.isEmpty)
      } header: { MaoSectionHeader("iPerf3 客户端") }
      if !result.isEmpty {
        Section {
          Text(result).font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
        } header: { MaoSectionHeader("结果") }
      }
      Section {
        Toggle("本地服务器", isOn: $serverOn)
          .onChange(of: serverOn) { on in toggleServer(on) }
        if !serverStatus.isEmpty {
          Text(serverStatus).font(.footnote).foregroundColor(.secondary)
        }
        Text("开启后其他设备可用 iperf3 -c 本机IP -p \(port) 测试；端口与上方共用。连接隧道时客户端测的是节点链路。")
          .font(.footnote).foregroundColor(.secondary)
      } header: { MaoSectionHeader("本地服务器") }
    }
    .navigationTitle("iPerf3 测试")
    .onAppear { serverStatus = CoreIperfServerStatus() }
  }

  private func run() {
    guard let portValue = Int(port), (1...65535).contains(portValue)
    else { result = "端口无效"; return }
    running = true
    result = "连接 \(host):\(port)…"
    let targetHost = host
    let duration = Int(seconds)
    let isReverse = reverse
    Task.detached {
      var error: NSError?
      let out = CoreIperfClient(targetHost, portValue, duration, isReverse, &error)
      await MainActor.run {
        running = false
        result = error.map { "失败: \($0.localizedDescription)" } ?? out
      }
    }
  }

  private func toggleServer(_ on: Bool) {
    if on {
      guard let portValue = Int(port), (1...65535).contains(portValue)
      else {
        serverStatus = "端口无效"
        serverOn = false
        return
      }
      var error: NSError?
      let status = CoreIperfServerStart(portValue, &error)
      if let error {
        serverStatus = "启动失败: \(error.localizedDescription)"
        serverOn = false
      } else {
        serverStatus = status
      }
    } else {
      serverStatus = CoreIperfServerStop()
    }
  }
}

// MARK: 实时浮窗 (PiP)
// Sample-buffer PiP rendering speed text at 1 fps, 320x180.
// Needs the audio background mode (project.yml) to keep running
// outside the app.

@MainActor
final class PiPManager: NSObject, ObservableObject,
  AVPictureInPictureControllerDelegate,
  AVPictureInPictureSampleBufferPlaybackDelegate
{
  static let shared = PiPManager()
  let displayLayer = AVSampleBufferDisplayLayer()
  @Published var isActive = false
  @Published var statusMessage = ""
  var statsText: () -> String = { "mao" }
  var onTick: (() -> Void)?
  private var controller: AVPictureInPictureController?
  private var possibleObservation: NSKeyValueObservation?
  private var wantsStart = false
  private var timer: Timer?

  private override init() {
    super.init()
    displayLayer.videoGravity = .resizeAspect
    displayLayer.backgroundColor = UIColor.black.cgColor
    var timebase: CMTimebase?
    CMTimebaseCreateWithMasterClock(
      allocator: kCFAllocatorDefault,
      masterClock: CMClockGetHostTimeClock(),
      timebaseOut: &timebase)
    if let timebase {
      CMTimebaseSetTime(timebase, time: CMClockGetTime(CMClockGetHostTimeClock()))
      CMTimebaseSetRate(timebase, rate: 1)
      displayLayer.controlTimebase = timebase
    }
  }

  func start() -> String {
    guard AVPictureInPictureController.isPictureInPictureSupported() else {
      statusMessage = "这台设备不支持画中画"
      return statusMessage
    }
    do {
      try AVAudioSession.sharedInstance().setCategory(
        .playback, options: [.mixWithOthers])
      try AVAudioSession.sharedInstance().setActive(true)
    } catch {
      statusMessage = "音频会话失败: \(error.localizedDescription)"
      return statusMessage
    }
    if controller == nil {
      let source = AVPictureInPictureController.ContentSource(
        sampleBufferDisplayLayer: displayLayer, playbackDelegate: self)
      let pip = AVPictureInPictureController(contentSource: source)
      pip.delegate = self
      pip.requiresLinearPlayback = true
      controller = pip
    }
    enqueueFrame()
    startTimer()
    wantsStart = true
    if let controller, controller.isPictureInPicturePossible {
      controller.startPictureInPicture()
      statusMessage = "正在启动浮窗…"
    } else {
      possibleObservation?.invalidate()
      possibleObservation = controller?.observe(
        \.isPictureInPicturePossible, options: [.initial, .new]
      ) { [weak self] pip, _ in
        Task { @MainActor [weak self] in
          guard let self, self.wantsStart, pip.isPictureInPicturePossible else { return }
          self.possibleObservation?.invalidate()
          self.possibleObservation = nil
          pip.startPictureInPicture()
        }
      }
      statusMessage = "等待系统画中画就绪…"
    }
    return statusMessage
  }

  func stop() {
    wantsStart = false
    possibleObservation?.invalidate()
    possibleObservation = nil
    controller?.stopPictureInPicture()
    timer?.invalidate()
    timer = nil
    isActive = false
    statusMessage = "浮窗已关闭"
  }

  private func startTimer() {
    timer?.invalidate()
    timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) {
      [weak self] _ in
      Task { @MainActor in
        self?.onTick?()
        self?.enqueueFrame()
      }
    }
  }

  private func enqueueFrame() {
    let width = 480
    let height = 220
    var pixelBuffer: CVPixelBuffer?
    let attrs: [String: Any] = [
      kCVPixelBufferCGImageCompatibilityKey as String: true,
      kCVPixelBufferCGBitmapContextCompatibilityKey as String: true,
      kCVPixelBufferIOSurfacePropertiesKey as String: [:] as [String: Any],
    ]
    guard CVPixelBufferCreate(
      kCFAllocatorDefault, width, height,
      kCVPixelFormatType_32BGRA, attrs as CFDictionary,
      &pixelBuffer) == kCVReturnSuccess,
      let buffer = pixelBuffer
    else { return }
    CVPixelBufferLockBaseAddress(buffer, [])
    defer { CVPixelBufferUnlockBaseAddress(buffer, []) }
    guard let context = CGContext(
      data: CVPixelBufferGetBaseAddress(buffer),
      width: width, height: height, bitsPerComponent: 8,
      bytesPerRow: CVPixelBufferGetBytesPerRow(buffer),
      space: CGColorSpaceCreateDeviceRGB(),
      bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue
        | CGBitmapInfo.byteOrder32Little.rawValue)
    else { return }
    // Subtle dark card fill so rendered frame is visibly distinct from pure black.
    context.setFillColor(UIColor(red: 0.08, green: 0.09, blue: 0.12, alpha: 1.0).cgColor)
    context.fill(CGRect(x: 0, y: 0, width: width, height: height))
    // Flip CoreGraphics origin (bottom-left) to UIKit (top-left).
    context.saveGState()
    context.translateBy(x: 0, y: CGFloat(height))
    context.scaleBy(x: 1, y: -1)
    UIGraphicsPushContext(context)
    defer {
      UIGraphicsPopContext()
      context.restoreGState()
    }
    let rawText = statsText().trimmingCharacters(in: .whitespacesAndNewlines)
    let display = rawText.isEmpty ? "mao\n↓ 0 B/s\n↑ 0 B/s\n连接 0" : rawText
    let paragraph = NSMutableParagraphStyle()
    paragraph.lineSpacing = 6
    let attrsText: [NSAttributedString.Key: Any] = [
      .font: UIFont.monospacedSystemFont(ofSize: 28, weight: .semibold),
      .foregroundColor: UIColor.white,
      .paragraphStyle: paragraph,
    ]
    (display as NSString).draw(
      in: CGRect(x: 24, y: 24, width: width - 48, height: height - 48),
      withAttributes: attrsText)

    var format: CMVideoFormatDescription?
    CMVideoFormatDescriptionCreateForImageBuffer(
      allocator: kCFAllocatorDefault, imageBuffer: buffer,
      formatDescriptionOut: &format)
    guard let format else { return }
    let now = CMClockGetTime(CMClockGetHostTimeClock())
    var timing = CMSampleTimingInfo(
      duration: CMTime(seconds: 1, preferredTimescale: 1),
      presentationTimeStamp: now,
      decodeTimeStamp: .invalid)
    var sampleBuffer: CMSampleBuffer?
    CMSampleBufferCreateReadyWithImageBuffer(
      allocator: kCFAllocatorDefault, imageBuffer: buffer,
      formatDescription: format, sampleTiming: &timing,
      sampleBufferOut: &sampleBuffer)
    guard let sampleBuffer else { return }
    if let attachments = CMSampleBufferGetSampleAttachmentsArray(
      sampleBuffer, createIfNecessary: true),
      CFArrayGetCount(attachments) > 0
    {
      let dict = unsafeBitCast(
        CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
      CFDictionarySetValue(
        dict,
        Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
        Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
    }
    if displayLayer.status == .failed {
      displayLayer.flush()
    }
    displayLayer.enqueue(sampleBuffer)
  }

  // MARK: - AVPictureInPictureControllerDelegate

  nonisolated func pictureInPictureControllerDidStartPictureInPicture(
    _ pictureInPictureController: AVPictureInPictureController
  ) {
    Task { @MainActor in
      self.wantsStart = false
      self.possibleObservation?.invalidate()
      self.possibleObservation = nil
      self.isActive = true
      self.statusMessage = "浮窗已启动，切到桌面或其他 App 查看"
    }
  }

  nonisolated func pictureInPictureControllerDidStopPictureInPicture(
    _ pictureInPictureController: AVPictureInPictureController
  ) {
    Task { @MainActor in
      self.wantsStart = false
      self.possibleObservation?.invalidate()
      self.possibleObservation = nil
      self.timer?.invalidate()
      self.timer = nil
      self.isActive = false
      self.statusMessage = "浮窗已关闭"
    }
  }

  nonisolated func pictureInPictureController(
    _ pictureInPictureController: AVPictureInPictureController,
    failedToStartPictureInPictureWithError error: Error
  ) {
    let errMsg = error.localizedDescription
    Task { @MainActor in
      self.wantsStart = false
      self.possibleObservation?.invalidate()
      self.possibleObservation = nil
      self.isActive = false
      self.statusMessage = "浮窗启动失败: \(errMsg)"
    }
  }

  // MARK: - AVPictureInPictureSampleBufferPlaybackDelegate

  nonisolated func pictureInPictureController(
    _ pictureInPictureController: AVPictureInPictureController,
    setPlaying playing: Bool
  ) {}

  nonisolated func pictureInPictureControllerTimeRangeForPlayback(
    _ pictureInPictureController: AVPictureInPictureController
  ) -> CMTimeRange {
    CMTimeRange(start: .zero, duration: CMTime(seconds: 60, preferredTimescale: 1))
  }

  nonisolated func pictureInPictureControllerIsPlaybackPaused(
    _ pictureInPictureController: AVPictureInPictureController
  ) -> Bool { false }

  nonisolated func pictureInPictureController(
    _ pictureInPictureController: AVPictureInPictureController,
    didTransitionToRenderSize newRenderSize: CMVideoDimensions
  ) {}

  nonisolated func pictureInPictureController(
    _ pictureInPictureController: AVPictureInPictureController,
    skipByInterval skipInterval: CMTime,
    completion completionHandler: @escaping () -> Void
  ) { completionHandler() }
}

private final class PiPContainerView: UIView {
  let displayLayer: AVSampleBufferDisplayLayer
  init(displayLayer: AVSampleBufferDisplayLayer) {
    self.displayLayer = displayLayer
    super.init(frame: CGRect(x: 0, y: 0, width: 320, height: 180))
    backgroundColor = .black
    layer.addSublayer(displayLayer)
  }
  required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
  override func layoutSubviews() {
    super.layoutSubviews()
    displayLayer.frame = bounds
  }
}

private struct PiPLayerView: UIViewRepresentable {
  func makeUIView(context: Context) -> PiPContainerView {
    PiPContainerView(displayLayer: PiPManager.shared.displayLayer)
  }
  func updateUIView(_ uiView: PiPContainerView, context: Context) {
    uiView.setNeedsLayout()
  }
}

struct PiPView: View {
  @ObservedObject var model: TunnelModel
  @ObservedObject var pip = PiPManager.shared
  var body: some View {
    List {
      Section {
        PiPLayerView().frame(height: 180)
        Text("↓ \(fmtBytes(model.downloadSpeed))/s  ↑ \(fmtBytes(model.uploadSpeed))/s  连接 \(model.connectionCount)")
          .font(.system(.footnote, design: .monospaced))
      }
      Section {
        if pip.isActive {
          Button("关闭浮窗", role: .destructive) { pip.stop() }
        } else {
          Button("启动实时浮窗") {
            pip.statsText = { [weak model] in
              guard let model else { return "mao" }
              return "mao \(model.statusText)\n"
                + "↓ \(fmtBytes(model.downloadSpeed))/s\n"
                + "↑ \(fmtBytes(model.uploadSpeed))/s\n"
                + "连接 \(model.connectionCount)"
            }
            pip.onTick = { [weak model] in
              Task { await model?.fetchStats() }
            }
            _ = pip.start()
          }
        }
        if !pip.statusMessage.isEmpty {
          Text(pip.statusMessage).font(.footnote).foregroundColor(.secondary)
        }
        Text("浮窗每秒刷新速度和连接数，切到其他 App 也在。连接节点时数据才有值。")
          .font(.footnote).foregroundColor(.secondary)
      }
    }
    .navigationTitle("实时浮窗")
  }
}
