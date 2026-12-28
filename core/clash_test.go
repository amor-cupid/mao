package core

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const clashSample = `
mode: rule
log-level: warn
mixed-port: 7890
external-controller: 127.0.0.1:9090
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  fake-ip-filter: ["+.lan", "geosite:private"]
  nameserver: [223.5.5.5]
  fallback: ["https://1.1.1.1/dns-query"]
  nameserver-policy: {"geosite:cn": 223.5.5.5}
sniffer:
  enable: true
tun:
  enable: true
  stack: gvisor
  mtu: 1400
  auto-route: true
  strict-route: true
proxies:
  - {name: hy2-a, type: hysteria2, server: 192.0.2.1, port: 443, password: fakepw, sni: www.microsoft.com, skip-cert-verify: true}
  - name: reality-a
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: ab12}
  - {name: tsu-a, type: tsubasa, server: 192.0.2.9, port: 15300, password: fakepw, obfs: tls}
proxy-groups:
  - {name: Proxy, type: select, proxies: [hy2-a, reality-a, tsu-a, DIRECT]}
  - {name: Auto, type: url-test, include-all: true, url: "https://www.gstatic.com/generate_204", interval: 300}
  - {name: YouTube, type: select, proxies: [Proxy, Auto]}
rule-providers:
  youtube: {type: http, url: "https://example.com/youtube.mrs", behavior: domain, format: mrs}
proxy-providers:
  Airport1: {type: http, url: "https://example.com/sub?token=fake"}
rules:
  - DOMAIN-SUFFIX,youtube.com,YouTube
  - RULE-SET,youtube,YouTube
  - GEOIP,CN,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - MATCH,Proxy
`

func TestConvertClashYAML(t *testing.T) {
	out, err := ConvertClashYAML(clashSample)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(out), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 3 || len(prof.Groups) != 3 {
		t.Fatalf("nodes=%d groups=%d", len(prof.Nodes), len(prof.Groups))
	}
	if len(prof.Skipped) != 0 {
		t.Fatalf("skipped=%v", prof.Skipped)
	}
	if prof.Final != "Proxy" || prof.RuleSetURLs["youtube"] == "" {
		t.Fatalf("final=%s urls=%v", prof.Final, prof.RuleSetURLs)
	}
	if len(prof.Subscriptions) != 1 {
		t.Fatalf("subscriptions=%v", prof.Subscriptions)
	}
	// Compiles to a sing-box config.
	built, err := BuildProfile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(built, "youtube") || !strings.Contains(built, "remote") {
		t.Fatal("built config missing remote rule set")
	}
}

func TestApplyOverrides(t *testing.T) {
	base := `{"name":"a","mode":"rule","nodes":["hysteria2://pw@192.0.2.1:443#n1"],"groups":[{"tag":"Proxy","type":"selector","outbounds":["n1"],"default":"n1"}],"dns":{"fake_ip":true,"remote":"1.1.1.1","local":"223.5.5.5","cn_direct":true},"final":"Proxy"}`
	over := `[{"rules":[{"domain_suffix":["example.com"],"outbound":"direct"}],"mode":"global"}]`
	out, err := ApplyOverrides(base, over)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	_ = json.Unmarshal([]byte(out), &prof)
	if prof.Mode != "global" || len(prof.Rules) != 1 {
		t.Fatalf("mode=%s rules=%d", prof.Mode, len(prof.Rules))
	}
}

func TestApplyRewrite(t *testing.T) {
	rules := `[
{"type":"url","pattern":"http://","replacement":"https://","enabled":true},
{"type":"header","pattern":"example","header":"X-Test","value":"1","enabled":true},
{"type":"body","pattern":"example","replacement":"ads","value":"","enabled":true},
{"type":"mock","pattern":"mock\\.example","status":204,"body":"","enabled":true}
]`
	out, err := ApplyRewrite(rules, "http://www.example.com/", `{"A":"b"}`, "ads here")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "https://www.example.com/") || !strings.Contains(out, "X-Test") {
		t.Fatal(out)
	}
	out, err = ApplyRewrite(rules, "https://mock.example/x", "{}", "")
	if err != nil || !strings.Contains(out, `"mocked":true`) {
		t.Fatal(out, err)
	}
}

func TestGenerateCA(t *testing.T) {
	out, err := GenerateCA("mao test CA")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "BEGIN CERTIFICATE") || !strings.Contains(out, "PRIVATE KEY") {
		t.Fatal("ca pem missing")
	}
}

func TestProfileToClashYAMLRoundTrip(t *testing.T) {
	profJSON, err := ConvertClashYAML(clashSample)
	if err != nil {
		t.Fatal(err)
	}
	yamlText, err := ProfileToClashYAML(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"proxies:", "proxy-groups:", "rules:",
		"dns:", "sniffer:", "tun:", "fake-ip-filter:", "nameserver-policy:",
		"mixed-port: 7890", "hy2-a", "reality-a", "type: tsubasa", "MATCH,Proxy"} {
		if !strings.Contains(yamlText, want) {
			t.Fatalf("yaml missing %s\n%s", want, yamlText)
		}
	}
	// Round-trip: YAML back to profile, still compiles, no CN dupes.
	again, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(again), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 3 || prof.MixedPort != 7890 || prof.Sniffer == nil || !*prof.Sniffer {
		t.Fatalf("roundtrip nodes=%d mixed=%d sniffer=%v", len(prof.Nodes), prof.MixedPort, prof.Sniffer)
	}
	built, err := BuildProfile(again)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`level`, `warn`, `listen_port`, `7890`,
		`sniff`, "geosite-private"} {
		if !strings.Contains(built, want) {
			t.Fatalf("built missing %s", want)
		}
	}
}

func TestMergeProviderNodes(t *testing.T) {
	yamlText := "proxies:\n  - {name: local-a, type: hysteria2, server: 192.0.2.1, port: 443, password: fakepw}\nproxy-providers:\n  Airport1: {type: http, url: \"https://example.com/sub\", interval: 1800}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [local-a], use: [Airport1]}\nrules:\n  - MATCH,Proxy\n"
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	body := "proxies:\n  - {name: air-a, type: anytls, server: 192.0.2.5, port: 8443, password: fakepw}\n"
	merged, err := MergeProviderNodes(profJSON, "Airport1", body)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(merged), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 2 || len(prof.Groups[0].Outbounds) != 2 {
		t.Fatalf("nodes=%d members=%v", len(prof.Nodes), prof.Groups[0].Outbounds)
	}
	if _, err := BuildProfile(merged); err != nil {
		t.Fatal(err)
	}
}

func TestProviderRegionFilter(t *testing.T) {
	yamlText := "proxy-providers:\n  Airport1: {type: http, url: \"https://example.com/sub\", interval: 3600}\nproxy-groups:\n  - {name: Proxy, type: select, use: [Airport1]}\n  - {name: HK, type: url-test, use: [Airport1], filter: \"(?i)香港|HK\", url: \"https://www.gstatic.com/generate_204\", interval: 300}\n  - {name: JP, type: url-test, use: [Airport1], filter: \"(?i)日本|JP\", exclude-filter: \"过期\", url: \"https://www.gstatic.com/generate_204\", interval: 300}\nrules:\n  - DOMAIN-SUFFIX,example.jp,JP\n  - MATCH,Proxy\n"
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	body := "proxies:\n  - {name: 香港01, type: anytls, server: 192.0.2.5, port: 8443, password: fakepw}\n  - {name: 日本01, type: anytls, server: 192.0.2.6, port: 8443, password: fakepw}\n  - {name: 日本过期, type: anytls, server: 192.0.2.7, port: 8443, password: fakepw}\n"
	merged, err := MergeProviderNodes(profJSON, "Airport1", body)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(merged), &prof); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]ProfileGroup{}
	for _, g := range prof.Groups {
		byTag[g.Tag] = g
	}
	if len(byTag["Proxy"].Outbounds) != 3 || len(byTag["HK"].Outbounds) != 1 ||
		byTag["HK"].Outbounds[0] != "香港01" || len(byTag["JP"].Outbounds) != 1 ||
		byTag["JP"].Outbounds[0] != "日本01" {
		t.Fatalf("groups=%+v", prof.Groups)
	}
	if _, err := BuildProfile(merged); err != nil {
		t.Fatal(err)
	}
	yamlOut, err := ProfileToClashYAML(merged)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"proxy-providers:", "Airport1:", "use:", "filter:"} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("yaml missing %s\n%s", want, yamlOut)
		}
	}
}

func TestClashYAMLAnchors(t *testing.T) {
	yamlText := `
proxy-template: &tpl
  type: hysteria2
  port: 443
  password: fakepw
  sni: www.microsoft.com
group-template: &gtpl
  type: select
proxies:
  - <<: *tpl
    name: anchor-a
    server: 192.0.2.1
  - <<: *tpl
    name: anchor-b
    server: 192.0.2.2
    port: 8443
proxy-groups:
  - <<: *gtpl
    name: Proxy
    proxies: [anchor-a, anchor-b]
rules: &rules
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,Proxy
`
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(profJSON), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 2 || len(prof.Groups) != 1 || len(prof.Rules) != 1 {
		t.Fatalf("nodes=%d groups=%d rules=%d %s", len(prof.Nodes), len(prof.Groups), len(prof.Rules), profJSON)
	}
	if !strings.Contains(prof.Nodes[1], "8443") {
		t.Fatalf("merge override lost: %s", prof.Nodes[1])
	}
	if _, err := BuildProfile(profJSON); err != nil {
		t.Fatal(err)
	}
}

func TestProcessRulesKeptWithIOSNote(t *testing.T) {
	yamlText := "proxies:\n  - {name: a, type: hysteria2, server: 192.0.2.1, port: 443, password: fakepw}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [a]}\nrules:\n  - PROCESS-NAME,WeChat,DIRECT\n  - UID,501,Proxy\n  - MATCH,Proxy\n"
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(profJSON), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Rules) != 2 || len(prof.Skipped) != 1 {
		t.Fatalf("rules=%d skipped=%v", len(prof.Rules), prof.Skipped)
	}
	built, err := BuildProfile(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(built, "process_name") || !strings.Contains(built, "user_id") {
		t.Fatal("built missing process rules")
	}
	yamlOut, err := ProfileToClashYAML(profJSON)
	if err != nil || !strings.Contains(yamlOut, "PROCESS-NAME,WeChat,DIRECT") {
		t.Fatalf("yaml roundtrip lost process rule: %v", err)
	}
}

func TestDNSFullFieldsAndRuleDedupe(t *testing.T) {
	yamlText := `
mode: rule
hosts:
  router.lan: 192.168.1.1
dns:
  enable: true
  listen: 0.0.0.0:1053
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  fake-ip-range6: fc00::/18
  fake-ip-filter-mode: blacklist
  fake-ip-filter: ["+.lan"]
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: ["https://223.5.5.5/dns-query", 119.29.29.29]
  fallback: ["https://1.1.1.1/dns-query", "tls://8.8.8.8"]
  fallback-filter: {geoip: true, geoip-code: CN, ipcidr: ["240.0.0.0/4"], domain: ["+.google.com"]}
  proxy-server-nameserver: [223.5.5.5]
  direct-nameserver: ["https://223.6.6.6/dns-query"]
  nameserver-policy:
    "geosite:cn": [223.5.5.5]
    "+.apple.com": "https://223.5.5.5/dns-query"
  respect-rules: false
  use-hosts: true
proxies:
  - {name: hy2-a, type: hysteria2, server: 192.0.2.1, port: 443, password: fakepw, dialer-proxy: DIRECT, interface-name: en0, remark: test-node, delay-test-url: "https://example.com/generate_204"}
proxy-groups:
  - {name: Proxy, type: select, proxies: [hy2-a, DIRECT]}
rules:
  - GEOSITE,CN,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN-SUFFIX,example.com,DIRECT
  - MATCH,Proxy
`
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(profJSON), &prof); err != nil {
		t.Fatal(err)
	}
	if prof.Hosts["router.lan"][0] != "192.168.1.1" ||
		prof.DNS.Listen != "0.0.0.0:1053" ||
		len(prof.DNS.NameserverPolicy["geosite:cn"]) != 1 ||
		prof.NodeMeta["hy2-a"].InterfaceName != "en0" {
		t.Fatalf("dns/hosts/meta lost: %+v", prof.DNS)
	}
	built, err := BuildProfile(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"dns-hosts", "router.lan", "dns-default-0", "dns-proxy-0",
		"dns-policy-", "dns-direct-0", "dns-fb-1", "ipv4_only",
		"bind_interface", "en0", "default_domain_resolver",
	} {
		if !strings.Contains(built, want) {
			t.Fatalf("built missing %s\n%s", want, built)
		}
	}
	if strings.Count(built, `"rule_set":"geosite-cn"`) > 2 {
		t.Fatalf("geosite-cn duplicated in built config\n%s", built)
	}
	yamlOut, err := ProfileToClashYAML(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"proxy-server-nameserver:", "direct-nameserver:",
		"fallback-filter:", "fake-ip-filter-mode:", "hosts:",
		"dialer-proxy:", "interface-name: en0", "remark: test-node",
	} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("yaml missing %s\n%s", want, yamlOut)
		}
	}
	if strings.Count(strings.ToLower(yamlOut), "geosite,cn,direct") != 1 {
		t.Fatalf("yaml GEOSITE CN duplicated\n%s", yamlOut)
	}
}

func TestAllProxyTypes(t *testing.T) {
	yamlText := `
proxies:
  - {name: direct-a, type: direct}
  - {name: http-a, type: http, server: 192.0.2.1, port: 8080, username: u, password: fakepw}
  - {name: socks-a, type: socks5, server: 192.0.2.2, port: 1080}
  - {name: ss-a, type: ss, server: 192.0.2.3, port: 8388, cipher: aes-256-gcm, password: fakepw}
  - {name: trojan-a, type: trojan, server: 192.0.2.4, port: 443, password: fakepw, sni: www.microsoft.com}
  - {name: anytls-a, type: anytls, server: 192.0.2.5, port: 8443, password: fakepw}
  - {name: hy1-a, type: hysteria, server: 192.0.2.6, port: 443, auth-str: fakepw, up: 50, down: 100}
  - {name: hy2-a, type: hysteria2, server: 192.0.2.7, port: 443, password: fakepw}
  - {name: vless-a, type: vless, server: 192.0.2.8, port: 443, uuid: 00000000-0000-4000-8000-000000000001}
  - {name: vmess-a, type: vmess, server: 192.0.2.9, port: 443, uuid: 00000000-0000-4000-8000-000000000002, cipher: auto, network: ws, ws-opts: {path: /ws, headers: {Host: example.com}}, tls: true}
  - {name: tuic-a, type: tuic, server: 192.0.2.10, port: 443, uuid: 00000000-0000-4000-8000-000000000003, password: fakepw, congestion-controller: bbr}
  - {name: tsu-a, type: tsubasa, server: 192.0.2.13, port: 15300, password: fakepw}
proxy-groups:
  - {name: Proxy, type: select, proxies: [hy2-a, ss-a, trojan-a, vmess-a, tuic-a, DIRECT]}
rules:
  - MATCH,Proxy
`
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(profJSON), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 12 {
		t.Fatalf("nodes=%d %v", len(prof.Nodes), prof.Skipped)
	}
	built, err := BuildProfile(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`\"type\":\"http\"`, `\"type\":\"socks\"`, `\"type\":\"shadowsocks\"`,
		`\"type\":\"trojan\"`, `\"type\":\"hysteria\"`, `\"type\":\"vmess\"`,
		`\"type\":\"tuic\"`, `\"type\":\"direct\"`, "congestion_control",
	} {
		if !strings.Contains(built, want) {
			t.Fatalf("built missing %s", want)
		}
	}
	yamlOut, err := ProfileToClashYAML(profJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: direct", "type: ss", "type: socks5",
		"type: trojan", "type: vmess", "type: tuic", "type: tsubasa"} {
		if !strings.Contains(yamlOut, want) {
			t.Fatalf("yaml missing %s\n%s", want, yamlOut)
		}
	}
}

func TestMergeProviderBase64AndRefetch(t *testing.T) {
	yamlText := "proxy-providers:\n  Airport1: {type: http, url: \"https://example.com/sub\", interval: 3600}\nproxy-groups:\n  - {name: Proxy, type: select, use: [Airport1]}\n  - {name: HK, type: url-test, use: [Airport1], filter: \"(?i)香港|HK\", url: \"https://www.gstatic.com/generate_204\", interval: 300}\nrules:\n  - MATCH,Proxy\n"
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	// Wrapped, url-safe, unpadded base64 of share links.
	plain := "anytls://fakepw@192.0.2.5:8443?sni=example.com#香港01\n"
	enc := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(plain))
	wrapped := enc[:10] + "\n" + enc[10:] + "\n"
	merged, err := MergeProviderNodes(profJSON, "Airport1", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(merged), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 1 {
		t.Fatalf("nodes=%v", prof.Nodes)
	}
	// Re-fetch same body: node already known, groups must keep it.
	merged2, err := MergeProviderNodes(merged, "Airport1", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(merged2), &prof); err != nil {
		t.Fatal(err)
	}
	byTag := map[string]ProfileGroup{}
	for _, g := range prof.Groups {
		byTag[g.Tag] = g
	}
	if len(prof.Nodes) != 1 || len(byTag["Proxy"].Outbounds) != 1 ||
		len(byTag["HK"].Outbounds) != 1 {
		t.Fatalf("nodes=%d groups=%+v", len(prof.Nodes), prof.Groups)
	}
}

func TestMergeProviderVLESSWSAndFilter(t *testing.T) {
	yamlText := "BaseProvider: &BaseProvider {type: http, interval: 86400, filter: '^(?!.*(官网|流量|到期))', override: {client-fingerprint: chrome}}\n" +
		"proxy-providers:\n  Airport1:\n    <<: *BaseProvider\n    url: \"https://example.com/sub\"\n" +
		"proxy-groups:\n  - {name: PROXY, type: select, proxies: [DIRECT], use: [Airport1]}\n  - {name: HK, type: url-test, use: [Airport1], filter: \"(?i)香港|HK\", url: \"https://www.gstatic.com/generate_204\", interval: 300}\nrules:\n  - MATCH,PROXY\n"
	profJSON, err := ConvertClashYAML(yamlText)
	if err != nil {
		t.Fatal(err)
	}
	body := "proxies:\n" +
		"  - {name: 香港01, type: vless, server: 192.0.2.10, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, servername: example.com, network: ws, ws-opts: {path: /ws, headers: {Host: example.com}}}\n" +
		"  - {name: 官网通知, type: vless, server: 192.0.2.11, port: 443, uuid: 00000000-0000-4000-8000-000000000002, tls: true, network: ws, ws-opts: {path: /ws}}\n" +
		"  - {name: 日本01, type: trojan, server: 192.0.2.12, port: 443, password: fakepw, sni: example.com}\n"
	merged, err := MergeProviderNodes(profJSON, "Airport1", body)
	if err != nil {
		t.Fatal(err)
	}
	var prof Profile
	if err := json.Unmarshal([]byte(merged), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Nodes) != 2 {
		t.Fatalf("nodes=%v", prof.Nodes)
	}
	byTag := map[string]ProfileGroup{}
	for _, g := range prof.Groups {
		byTag[g.Tag] = g
	}
	if len(byTag["PROXY"].Outbounds) != 3 || len(byTag["HK"].Outbounds) != 1 {
		t.Fatalf("groups=%+v", prof.Groups)
	}
	built, err := BuildProfile(merged)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`\"type\":\"ws\"`, `path`, `utls`} {
		if !strings.Contains(built, want) {
			t.Fatalf("built missing %s\n%s", want, built)
		}
	}
}
