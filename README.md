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

Done (2026-12-28 大补齐, 真机确认 pending):
- [x] Clash YAML 一等配置格式: 编辑器/配置列表/导入导出/
      iCloud 同步全是 YAML 原文 (锚点/合并键可用), JSON 只做
      内部转换; 全字段映射 dns/sniffer/tun/log-level/mixed-port/
      external-controller; proxies 支持 type: tsubasa 进策略组
      (选中切 tsubasa 内核); proxy-providers 订阅拉取节点进
      use 组并按 interval 定时更新; PROCESS-NAME/UID 规则保留
      映射但 iOS 拿不到来源应用不生效 (导入明示, 用域名分流)
- [x] 连接列表/请求日志 (clash API connections, 断开全部),
      规则命中检视 (GeoSite 浏览器)
- [x] 覆写 (Override 本地/远程模块, 启用/禁用, 搜索,
      连接时合并进配置)
- [x] MitM CA (Go 核心生成, 导出安装/信任, 主机名列表)
- [x] HTTP 改写 (URL/头部/正文/模拟响应 + 测试台真实执行)
- [x] 脚本/面板/定时脚本 (JavaScriptCore, $done/$notification/
      $persistentStore/$httpClient)
- [x] 工具: 连接列表, 终端, 网络诊断, GeoSite 浏览器,
      远程控制器, DNS 检视, 网速, 日志, 系统信息
- [x] 按需连接 (NEOnDemandRule, 指定 SSID), 外观主题,
      外部访问 (局域网 7890 代理 + 9090 API)

Remaining gap:
- [ ] MitM/改写/脚本作用于隧道内真实流量 (需扩展内 MitM 引擎,
      现在 CA/主机名/规则/脚本在 App 内真实可用, 流量拦截未接)
- [ ] TUIC/VMess/SS/Snell 协议, 应用图标定制, iPerf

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
