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
