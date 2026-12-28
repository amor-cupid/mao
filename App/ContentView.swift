import SwiftUI
import UniformTypeIdentifiers

/// Stash/Surge-style shell: 首页 / 节点 / 规则 / 配置 / 日志 / 设置.
struct ContentView: View {
  @StateObject private var model = TunnelModel()

  var body: some View {
    TabView {
      HomeView(model: model)
        .tabItem { Label("首页", systemImage: "house.fill") }
      NodesView(model: model)
        .tabItem { Label("节点", systemImage: "server.rack") }
      RulesView(model: model)
        .tabItem { Label("规则", systemImage: "list.bullet.rectangle") }
      ConfigView(model: model)
        .tabItem { Label("配置", systemImage: "doc.text") }
      LogsView(model: model)
        .tabItem { Label("日志", systemImage: "terminal") }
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

// MARK: 首页

private struct HomeView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
      ScrollView {
        VStack(spacing: 16) {
          Card {
            VStack(spacing: 12) {
              Button {
                Task { if model.connected { model.stop() } else { await model.start() } }
              } label: {
                ZStack {
                  Circle()
                    .fill(model.connected ? Color.green : Color.secondary.opacity(0.35))
                    .frame(width: 110, height: 110)
                  Image(systemName: "power")
                    .font(.system(size: 44, weight: .semibold))
                    .foregroundColor(.white)
                }
              }
              .disabled(model.selected == nil || model.connecting)
              Text(model.statusText).font(.headline)
              if let node = model.selected {
                Text("\(node.name) · \(node.protocolName) · \(node.server):\(node.port)")
                  .font(.caption).foregroundColor(.secondary)
              } else {
                Text("先到「节点」页添加链接").font(.caption).foregroundColor(.secondary)
              }
              if let error = model.error {
                Text(error).font(.footnote).foregroundColor(.red)
              }
            }
            .frame(maxWidth: .infinity)
          }
          Card {
            VStack(alignment: .leading, spacing: 10) {
              Text("模式").font(.headline)
              Picker("模式", selection: Binding(
                get: { model.mode },
                set: { model.setMode($0) }
              )) {
                Text("规则").tag("rule")
                Text("全局").tag("global")
                Text("直连").tag("direct")
              }
              .pickerStyle(.segmented)
              Text("规则：国内直连、国外代理；全局：全部走代理；直连：全部直连。改完重连生效。")
                .font(.caption).foregroundColor(.secondary)
            }
          }
          Card {
            VStack(alignment: .leading, spacing: 8) {
              Text("仪表盘").font(.headline)
              HStack {
                stat("上传", formatBytes(model.uploadTotal), "arrow.up")
                stat("下载", formatBytes(model.downloadTotal), "arrow.down")
              }
              HStack {
                stat("上行速率", formatBytes(model.uploadSpeed) + "/s", "gauge")
                stat("下行速率", formatBytes(model.downloadSpeed) + "/s", "gauge")
                stat("连接数", "\(model.connectionCount)", "link")
              }
              Text("sing-box 引擎连接后每 2 秒刷新（本地 127.0.0.1:9090）。")
                .font(.caption).foregroundColor(.secondary)
            }
          }
          .task {
            while !Task.isCancelled {
              await model.fetchStats()
              try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
          }
          if let groups = model.profile?.groups, !groups.isEmpty {
            Card {
              VStack(alignment: .leading, spacing: 8) {
                Text("策略组").font(.headline)
                ForEach(groups) { group in
                  NavigationLink(destination: GroupDetailView(model: model, groupTag: group.tag)) {
                    HStack {
                      Text(group.tag)
                      Spacer()
                      Text(group.type == "urltest" ? "自动测速" : "手动选择")
                        .font(.caption).foregroundColor(.secondary)
                      Text(group.default ?? group.outbounds.first ?? "")
                        .font(.caption).foregroundColor(.accentColor)
                      Image(systemName: "chevron.right")
                        .font(.caption).foregroundColor(.secondary)
                    }
                  }
                  .foregroundColor(.primary)
                }
              }
            }
          }
        }
        .padding()
      }
      .navigationTitle("mao")
    }
  }
}

private func formatBytes(_ value: Int64) -> String {
  let units = ["B", "KB", "MB", "GB", "TB"]
  var v = Double(value)
  var i = 0
  while v >= 1024, i < units.count - 1 { v /= 1024; i += 1 }
  return i == 0 ? "\(value) B" : String(format: "%.1f %@", v, units[i])
}

private func stat(_ title: String, _ value: String, _ icon: String) -> some View {
  VStack(alignment: .leading, spacing: 2) {
    Label(title, systemImage: icon).font(.caption).foregroundColor(.secondary)
    Text(value).font(.headline)
  }
  .frame(maxWidth: .infinity, alignment: .leading)
}

// MARK: 节点

private struct NodesView: View {
  @ObservedObject var model: TunnelModel
  @State private var pasted = ""
  @State private var showingPaste = false
  var body: some View {
    NavigationView {
      List {
        Section("节点") {
          ForEach(model.nodes) { node in
            Button { model.select(node) } label: {
              HStack {
                Image(systemName: node.isSingBox ? "bolt.horizontal.circle" : "waveform.circle")
                  .foregroundColor(.accentColor)
                VStack(alignment: .leading) {
                  Text(node.name).foregroundColor(.primary)
                  Text("\(node.protocolName) · \(node.server):\(node.port)")
                    .font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                if model.selected?.id == node.id {
                  Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
                }
              }
            }
          }
          .onDelete { model.delete(at: $0) }
        }
        if !model.profileNodes.isEmpty {
          Section("配置节点") {
            ForEach(Array(model.profileNodes.enumerated()), id: \.element.id) { idx, node in
              Button { model.selectProfileNode(node) } label: {
                HStack {
                  Image(systemName: "bolt.horizontal.circle")
                    .foregroundColor(.accentColor)
                  VStack(alignment: .leading) {
                    Text(node.name).foregroundColor(.primary)
                    Text("\(node.protocolName) · \(node.server):\(node.port)")
                      .font(.caption).foregroundColor(.secondary)
                  }
                  Spacer()
                  delayLabel(model, tag: model.profileNodeTags[idx])
                  if model.selected?.id == node.id {
                    Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
                  }
                }
              }
            }
          }
        }
        if let groups = model.profile?.groups, !groups.isEmpty {
          Section("策略组") {
            ForEach(groups) { group in
              NavigationLink(destination: GroupDetailView(model: model, groupTag: group.tag)) {
                VStack(alignment: .leading, spacing: 4) {
                  HStack {
                    Text(group.tag).font(.headline)
                    Spacer()
                    Text(group.type == "urltest" ? "自动测速" : "手动选择")
                      .font(.caption).foregroundColor(.secondary)
                    Text(group.default ?? group.outbounds.first ?? "")
                      .font(.caption).foregroundColor(.accentColor)
                  }
                  Text(group.outbounds.joined(separator: " · "))
                    .font(.caption).foregroundColor(.secondary)
                    .lineLimit(2)
                }
              }
            }
          }
        }
      }
      .navigationTitle("节点")
      .toolbar { Button("添加") { showingPaste = true } }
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
}

/// Latency badge from the clash API delay test.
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
      return "\(node.protocolName) · \(node.server):\(node.port)"
    }
    if (model.profile?.groups ?? []).contains(where: { $0.tag == member }) {
      return "策略组"
    }
    return "出站"
  }
}

// MARK: 规则 + DNS

private struct RulesView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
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
          Text("规则在「配置」页编辑（rules 数组），支持 domain / domain_suffix / domain_keyword / ip_cidr / port / geoip / geosite / rule_set。")
            .font(.caption).foregroundColor(.secondary)
        }
      }
      .navigationTitle("规则")
    }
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
    NavigationView {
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
      .navigationTitle("配置")
      .onAppear {
        // Refresh unless the user has unsaved edits, so mode/DNS
        // changes made on other tabs show up here instead of a
        // stale (or blank) draft overwriting them on save.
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
}

// MARK: 日志

private struct LogsView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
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
}

// MARK: 设置

private struct SettingsView: View {
  @ObservedObject var model: TunnelModel
  var body: some View {
    NavigationView {
      List {
        Section("状态") {
          LabeledContent("连接", value: model.statusText)
          LabeledContent("模式", value: model.mode)
          LabeledContent("节点数", value: "\(model.nodes.count)")
        }
        Section("远程资源") {
          TextField("订阅链接 https://…", text: $model.subscriptionURL)
            .autocapitalization(.none)
            .font(.footnote)
          Button("更新订阅") { Task { await model.updateSubscription() } }
          Text("规则集（geosite-cn / geoip-cn）远程下载、每 7 天自动更新，经代理下载。")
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
