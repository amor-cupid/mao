package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func issuesOf(t *testing.T, text string) []ConfigIssue {
	t.Helper()
	out, err := ValidateConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	var issues []ConfigIssue
	if err := json.Unmarshal([]byte(out), &issues); err != nil {
		t.Fatal(err)
	}
	return issues
}

func hasError(issues []ConfigIssue, substr string) bool {
	for _, i := range issues {
		if i.Severity == "error" && strings.Contains(i.Message, substr) {
			return true
		}
	}
	return false
}

func TestValidateGoodYAML(t *testing.T) {
	issues := issuesOf(t, clashSample)
	for _, i := range issues {
		if i.Severity == "error" {
			t.Fatalf("good config flagged: %+v", i)
		}
	}
}

func TestValidateBadYAML(t *testing.T) {
	bad := "proxies:\n  - {name: a, type: hysteria2, server: 1.2.3.4, port: 99999}\n  - {name: a, type: snell, server: 1.2.3.4, port: 443}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [a, ghost]}\nrules:\n  - DOMAIN-SUFFIX,example.com,Nope\n  - RULE-SET,missing,Proxy\n  - MATCH,Proxy\n"
	issues := issuesOf(t, bad)
	for _, want := range []string{"端口无效", "节点重名", "不存在的成员", "不存在的策略组", "rule-provider"} {
		if !hasError(issues, want) {
			t.Fatalf("missing %q in %+v", want, issues)
		}
	}
	for _, i := range issues {
		if i.Severity == "error" && i.Line == 0 {
			t.Fatalf("error without line: %+v", i)
		}
	}
}

func TestValidateSyntaxAndJSON(t *testing.T) {
	if !hasError(issuesOf(t, "proxies: [unclosed"), "YAML 解析失败") {
		t.Fatal("syntax error not caught")
	}
	if !hasError(issuesOf(t, `{"nodes": [`), "JSON 解析失败") {
		t.Fatal("json error not caught")
	}
	prof := `{"name":"x","mode":"rule","nodes":[],"groups":[{"tag":"Proxy","type":"selector","outbounds":["ghost"]}],"dns":{"fake_ip":true},"final":"Nope"}`
	issues := issuesOf(t, prof)
	if !hasError(issues, "不存在的成员") || !hasError(issues, "final") {
		t.Fatalf("json dangling not caught: %+v", issues)
	}
}

func TestSanitizeTsubasaLink(t *testing.T) {
	got := sanitizeTsubasaLink("tsubasa://pw@192.0.2.1:443?ip=10.9.0.0%2F24&obfs=tls&transport=faketcp-auto#n")
	if strings.Contains(got, "faketcp") || !strings.Contains(got, "obfs=tls") {
		t.Fatalf("faketcp not stripped: %s", got)
	}
}

func TestMatchGroupFilterLookahead(t *testing.T) {
	f := `^(?=.*((?i)🇭🇰|香港|((\b(HK|HKG|Hong)(\d+)?\b))))(?!.*((?i)回国|游戏)).*$`
	if !matchGroupFilter(f, "", "🇭🇰 香港 01") || matchGroupFilter(f, "", "香港回国") ||
		matchGroupFilter(f, "", "日本东京") {
		t.Fatal("lookahead filter mismatch")
	}
}

func TestValidateMihomoNativeTypes(t *testing.T) {
	yamlText := "proxies:\n" +
		"  - {name: sn-1, type: snell, server: 192.0.2.1, port: 443, psk: fakepw, version: 3}\n" +
		"  - {name: hy-1, type: hysteria, server: 192.0.2.2, port: 443, auth-str: fakepw}\n" +
		"  - {name: ssr-1, type: ssr, server: 192.0.2.3, port: 443, cipher: aes-256-cfb, password: fakepw, protocol: origin, obfs: plain}\n" +
		"  - {name: wg-1, type: wireguard, server: 192.0.2.4, port: 51820, private-key: fakekey, public-key: fakekey, ip: 10.0.0.2/32}\n" +
		"  - {name: ssh-1, type: ssh, server: 192.0.2.5, port: 22, username: u, password: fakepw}\n" +
		"  - {name: mi-1, type: mieru, server: 192.0.2.6, port: 443, username: u, password: fakepw}\n" +
		"proxy-groups:\n  - {name: Proxy, type: select, proxies: [sn-1, hy-1, ssr-1, wg-1, ssh-1, mi-1]}\n" +
		"rules:\n  - MATCH,Proxy\n"
	for _, i := range issuesOf(t, yamlText) {
		t.Fatalf("mihomo-native type flagged: %+v", i)
	}
	bad := "proxies:\n  - {name: x, type: nosuchproto, server: 192.0.2.1, port: 443}\n" +
		"proxy-groups:\n  - {name: Proxy, type: select, proxies: [x]}\nrules:\n  - MATCH,Proxy\n"
	found := false
	for _, i := range issuesOf(t, bad) {
		if i.Severity == "warning" && strings.Contains(i.Message, "内核不支持") {
			found = true
		}
	}
	if !found {
		t.Fatal("unknown proxy type not a warning")
	}
	snell4 := "proxies:\n  - {name: sn4, type: snell, server: 192.0.2.1, port: 443, psk: fakepw, version: 4, udp: true}\n" +
		"proxy-groups:\n  - {name: Proxy, type: select, proxies: [sn4]}\nrules:\n  - MATCH,Proxy\n"
	for _, i := range issuesOf(t, snell4) {
		if strings.Contains(i.Message, "Snell v4") {
			t.Fatalf("snell v4 is supported by mihomo v1.19.36 and must not warn/error: %+v", i)
		}
	}
	snell7 := "proxies:\n  - {name: sn7, type: snell, server: 192.0.2.1, port: 443, psk: fakepw, version: 7, udp: true}\n" +
		"proxy-groups:\n  - {name: Proxy, type: select, proxies: [sn7]}\nrules:\n  - MATCH,Proxy\n"
	found = false
	for _, i := range issuesOf(t, snell7) {
		if i.Severity == "warning" && strings.Contains(i.Message, "Snell v7") {
			found = true
		}
		if i.Severity == "error" {
			t.Fatalf("snell v7 must warn, not error: %+v", i)
		}
	}
	if !found {
		t.Fatal("snell v7 not warned")
	}
}

func TestSnellFallbackCompileAndRegenerate(t *testing.T) {
	prof := `{"name":"t","mode":"rule","nodes":["snell://fakepw@192.0.2.1:443?version=4&obfs=http&obfs-host=example.com#sn-1","hysteria2://fakepw@192.0.2.2:443?sni=example.com#hy2-a"],"groups":[{"tag":"Proxy","type":"selector","outbounds":["sn-1","hy2-a"],"default":"sn-1"}],"dns":{"fake_ip":true},"final":"Proxy","rules":[{"domain_suffix":["example.com"],"outbound":"sn-1"}]}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "sn-1") {
		t.Fatalf("snell leaked into sing-box config:\n%s", out)
	}
	yamlText, err := ProfileToClashYAML(prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"type: snell", "psk: fakepw", "version: 4", "obfs-opts:"} {
		if !strings.Contains(yamlText, want) {
			t.Fatalf("regenerated yaml missing %q:\n%s", want, yamlText)
		}
	}
}
