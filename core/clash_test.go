package core

import (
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
  - {name: snell-a, type: snell, server: 192.0.2.3, port: 10086, psk: fakepw}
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
	if len(prof.Skipped) != 1 || !strings.Contains(prof.Skipped[0], "snell") {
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
