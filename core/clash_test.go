package core

import (
	"encoding/json"
	"strings"
	"testing"
)

const clashSample = `
mode: rule
dns:
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5]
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
proxy-groups:
  - {name: Proxy, type: select, proxies: [hy2-a, reality-a, DIRECT]}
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
	if len(prof.Nodes) != 2 || len(prof.Groups) != 3 {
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
