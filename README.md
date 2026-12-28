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

UI: 首页 (connect, mode, dashboard, groups) / 节点 / 规则 (+DNS
toggles) / 配置 (editor, import/export) / 日志 / 设置 (subscription
remote update).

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
