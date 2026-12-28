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
- mode: rule (CN direct via geosite-cn + geoip-cn rule sets, remote,
  7d auto-update) / global / direct; final: fallback outbound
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

Stash feature roadmap (分阶段补齐):
- [x] 首页/策略组/工具/设置四栏布局, 模式下拉, 连接卡, 订阅卡,
      出口 IP, 网络速率, 策略组图标卡片, 成员点选+测速
- [x] 工具: 日志, DNS 检视 (DoH), 网速测试, 系统信息, 规则与 DNS
- [x] 配置文件编辑/导入/导出, 订阅远程更新, Fake-IP DNS 分流
- [ ] 覆写 (Override modules) — 首页开关+入口占位
- [ ] MitM CA (生成/安装/信任/主机名) — 首页开关+入口占位
- [ ] HTTP 改写 (URL/头部/正文/模拟响应) — 依赖 MitM
- [ ] 脚本/面板/定时脚本 — 依赖 MitM
- [ ] 工具: HTTP 抓包, 终端, 网络诊断, 路由追踪, GeoSite 浏览器
- [ ] 配置同步, 按需连接, 外观/图标定制, 远程资源管理页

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
