# mao

One iOS VPN app, four node protocols: tsubasa, Hysteria2, AnyTLS,
VLESS+Reality. Two engines (yamabiko core, sing-box libbox) bound into a
single Go framework, mutually exclusive per tunnel session. Unsigned IPA
for TrollStore (iOS 16.0-16.6.1), built by Codemagic (codemagic.yaml,
manual trigger) or GitHub Actions.

Clash-style profile (App 配置页, JSON, import/export):
- nodes: share links (hysteria2/anytls/vless); tag = link name
- groups: selector / urltest policy groups referencing node tags
- dns: fake_ip, remote DoH via proxy, local DoH direct for CN domains
- rules: domain / domain_suffix / domain_keyword / ip_cidr / port /
  protocol / geoip / geosite / rule_set -> outbound, top to bottom
- mode: rule (CN direct via geosite-cn + geoip-cn rule sets, bundled
  in the core and written locally at start — a remote set whose first
  download fails aborts sing-box start) / global / direct;
  final: fallback outbound
core/profile.go compiles the profile to a full sing-box config
(tun gVisor inbound, hijack-dns, private-IP direct, local clash API
on 127.0.0.1:9090 for the dashboard). tsubasa nodes start from the
node list on the yamabiko engine.

UI (Stash-style, 2026-12-28): 首页 (config name + mode menu, big
connect card, 覆写/改写/MitM/脚本 tiles, subscription card, exit-IP
card, network rates) / 策略组 (group cards with icons, member pick +
delay test, profile + manual nodes) / 工具 (日志, DNS lookup, speed
test, 规则与 DNS, system info) / 设置 (配置文件 editor import/export,
外观, 隧道, 网络, 资源 subscription update, 关于).

Feature roadmap — target: Clash-Client (ProjectClash, native iOS
Clash client) + Stash feature parity, every entry real and usable,
no placeholder pages. Checked = implemented and locally verified;
真机确认 pending items say so.

Done:
- [x] 四栏 首页/策略组/工具/设置, 模式下拉, 连接卡 (start failure
      surfaces the extension's error on the home card), 订阅卡,
      出口 IP, 网络速率, 策略组图标卡片, 成员点选+测速
- [x] 策略组 selector/urltest, 分流规则, Fake-IP + 分流 DNS,
      CN 直连 (bundled geosite-cn/geoip-cn), 配置编辑/导入/导出,
      订阅远程更新
- [x] 工具: 日志 (app-group persisted, survives failed start),
      DNS 检视 (DoH), 网速测试, 系统信息, 规则与 DNS
- [x] tsubasa + Hy2/AnyTLS/VLESS Reality 双引擎, app group 共享容器

Gap vs Clash-Client / Stash, in order:
- [ ] Clash YAML 配置直接导入 (proxies/proxy-groups/rules/
      rule-providers/proxy-providers -> profile 编译), 多配置文件
      管理与切换, 配置同步 (iCloud/远程)
- [ ] 连接列表/请求日志 (clash API connections), 规则命中检视
- [ ] 覆写 (Override modules: 远程/本地模块, 启用/禁用, 搜索)
- [ ] MitM CA (生成/安装/信任/主机名列表) — 改写与脚本的前提
- [ ] HTTP 改写 (URL/头部/正文/模拟响应)
- [ ] 脚本/面板/定时脚本 (JS 引擎, $httpClient 等 Stash API)
- [ ] 工具: HTTP 抓包, 终端, 网络诊断, 路由追踪, GeoSite 浏览器,
      iPerf, 远程控制器
- [ ] 按需连接 (NEOnDemandRule), 外观/图标定制, 远程资源管理页
      (规则集/订阅更新状态), 通知, 外部访问 (局域网代理/API)

Layout:
- core/ — Go core: link parsing, profile compiler, engine entry points
- App/ — SwiftUI app
- Tunnel/ — packet tunnel extension (dual-engine provider + libbox
  platform; openTun applies libbox settings and returns the packet
  flow socket fd)
- Shared/ — app/extension agreement
- project.yml — XcodeGen project description
- pack.sh — TrollStore entitlement packing (ldid)

Local check (Linux/macOS, no Xcode needed):
  go vet ./core/ && go test ./core/ -v

Licenses: yamabiko/tsubasa PolyForm Noncommercial 1.0.0; sing-box
GPL-3.0. Personal/noncommercial use; do not distribute closed-source.
Never commit real node links (they carry credentials).
