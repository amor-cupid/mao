package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrepareMihomoKeepsTsubasaType(t *testing.T) {
	yamlText := `
mixed-port: 7890
secret: hunter2
proxies:
  - {name: tsu-1, type: tsubasa, server: 192.0.2.1, port: 15300, password: abc, obfs: tls}
  - {name: vl-1, type: vless, server: 192.0.2.2, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
proxy-groups:
  - {name: PROXY, type: select, proxies: [tsu-1, vl-1]}
  - {name: Smart, type: smart, uselightgbm: true, collectdata: true, proxies: [tsu-1, vl-1]}
rules:
  - MATCH,PROXY
`
	out, err := PrepareMihomo(yamlText, 42)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	y := made["yaml"]
	for _, want := range []string{"type: tsubasa", "file-descriptor: 42",
		"external-controller: 127.0.0.1:9090", "stack: gvisor",
		"store-selected: false"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q\n%s", want, y)
		}
	}
	if strings.Contains(y, "hunter2") {
		t.Error("secret must be stripped for the local clash API")
	}
	var links map[string]string
	if err := json.Unmarshal([]byte(made["tsubasa"]), &links); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(links["tsu-1"], "socks-listen") {
		t.Errorf("tsubasa toml not collected: %v", links)
	}
}

func TestPrepareMihomoProviderUAAndSnell(t *testing.T) {
	yamlText := `
proxies:
  - {name: sn-4, type: snell, server: 192.0.2.3, port: 443, psk: abc, version: 4, udp: true}
  - {name: sn-5, type: snell, server: 192.0.2.4, port: 443, psk: abc, version: 5, udp: true}
  - {name: sn-6, type: snell, server: 192.0.2.5, port: 443, psk: abc, version: 6, udp: true}
  - {name: sn-7, type: snell, server: 192.0.2.6, port: 443, psk: abc, version: 7, udp: true}
proxy-providers:
  Airport1:
    type: http
    url: "https://example.com/sub?token=x"
    path: ./providers/airport1.yaml
    proxy: DIRECT
proxy-groups:
  - {name: PROXY, type: select, proxies: [sn-4, sn-5, sn-6, sn-7], use: [Airport1]}
rules:
  - MATCH,PROXY
`
	out, err := PrepareMihomo(yamlText, 0)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	y := made["yaml"]
	for _, want := range []string{"User-Agent", "clash-verge", "sn-4", "sn-5", "sn-6"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q\n%s", want, y)
		}
	}
	// Mihomo v1.19.36 supports Snell v1-v6; v7+ is still dropped.
	if strings.Contains(y, "sn-7") {
		t.Errorf("snell v7 node not dropped:\n%s", y)
	}
	if made["dropped"] != "sn-7" {
		t.Errorf("dropped = %q, want sn-7", made["dropped"])
	}
}

func TestPrepareMihomoDropsUnsupported(t *testing.T) {
	yamlText := `
proxies:
  - {name: sn7, type: snell, server: 192.0.2.1, port: 443, psk: abc, version: 7, udp: true}
  - {name: sn2, type: snell, server: 192.0.2.2, port: 443, psk: abc, version: 2, udp: true}
  - {name: hy-a, type: hy2, server: 192.0.2.3, port: 443, password: abc}
  - {name: weird, type: nosuchproto, server: 192.0.2.4, port: 443}
  - {name: chained, type: socks5, server: 192.0.2.5, port: 1080, dialer-proxy: sn7}
proxy-groups:
  - {name: PROXY, type: select, proxies: [sn7, sn2, hy-a, weird, chained]}
  - {name: OnlyBad, type: select, proxies: [sn7]}
rules:
  - DOMAIN-SUFFIX,example.com,sn7,no-resolve
  - MATCH,PROXY
`
	out, err := PrepareMihomo(yamlText, 0)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	y := made["yaml"]
	for _, gone := range []string{"sn7", "weird", "nosuchproto", "dialer-proxy"} {
		if strings.Contains(y, gone) {
			t.Errorf("prepared yaml still contains %q:\n%s", gone, y)
		}
	}
	for _, want := range []string{"type: hysteria2", "udp: false",
		"DOMAIN-SUFFIX,example.com,PROXY,no-resolve", "DIRECT"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q:\n%s", want, y)
		}
	}
	if made["dropped"] != "sn7, weird" {
		t.Errorf("dropped = %q", made["dropped"])
	}
}

func TestPrepareMihomoGlobalGoesProxy(t *testing.T) {
	yamlText := "mode: global\nproxies:\n  - {name: a, type: socks5, server: 192.0.2.1, port: 1080}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [a]}\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - MATCH,DIRECT\n"
	out, err := PrepareMihomo(yamlText, 0)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	y := made["yaml"]
	if !strings.Contains(y, "MATCH,PROXY") || strings.Contains(y, "example.com") {
		t.Errorf("global must rewrite to MATCH,PROXY only\n%s", y)
	}
}

func TestPrepareMihomoExtensionStartLoad(t *testing.T) {
	yamlText := `
mixed-port: 7890
bind-address: "*"
dns:
  enable: true
  listen: 0.0.0.0:7874
  enhanced-mode: fake-ip
  fake-ip-range: 198.20.0.1/16
  nameserver: [223.5.5.5]
tun:
  enable: true
  device: utun
proxies:
  - {name: vl-1, type: vless, server: 192.0.2.2, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
proxy-groups:
  - {name: Auto, type: url-test, collectdata: true, include-all: true}
  - {name: PROXY, type: select, proxies: [Auto, vl-1]}
rules:
  - MATCH,PROXY
`
	out, err := PrepareMihomo(yamlText, 42)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	y := made["yaml"]
	for _, want := range []string{"lazy: true", "fake-ip-range: 198.18.0.1/16", "mixed-port: 7890"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q\n%s", want, y)
		}
	}
	for _, bad := range []string{"collectdata", "bind-address",
		"listen: 0.0.0.0:7874", "device: utun", "198.20.0.1"} {
		if strings.Contains(y, bad) {
			t.Errorf("prepared yaml still has %q\n%s", bad, y)
		}
	}
}

func TestInjectTunFD(t *testing.T) {
	out, err := InjectTunFD("tun:\n  enable: true\nrules:\n  - MATCH,DIRECT\n", 42)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "file-descriptor: 42") {
		t.Errorf("fd not injected:\n%s", out)
	}
	out, err = InjectTunFD("rules:\n  - MATCH,DIRECT\n", 7)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "file-descriptor: 7") {
		t.Errorf("tun not created:\n%s", out)
	}
}

func TestApplyMihomoMitMWithTsubasaAndLoopGuard(t *testing.T) {
	yamlText := `
proxies:
  - {name: tsu-1, type: tsubasa, server: 192.0.2.1, port: 15300, password: abc, obfs: tls}
proxy-groups:
  - {name: PROXY, type: select, proxies: [tsu-1]}
rules:
  - MATCH,PROXY
`
	out, err := PrepareMihomo(yamlText, 0)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	mitmJSON := `{"enabled":true,"hosts":["*.example.com","api.foo.test","-no.example.com"],"block_quic":true}`
	patched, err := ApplyMihomoMitM(made["yaml"], mitmJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type: tsubasa",
		"name: mitm-upstream",
		"port: 18082",
		"name: mao-mitm",
		"type: mitm",
		"port: 18083",
		"DOMAIN-SUFFIX,example.com",
		"DOMAIN,api.foo.test",
		"(NOT,((DOMAIN,no.example.com)))",
		"(NOT,((IN-NAME,mitm-upstream)))",
		"NETWORK,UDP",
		"DST-PORT,443",
		"REJECT",
		"mao-mitm",
		"MATCH,PROXY",
	} {
		if !strings.Contains(patched, want) {
			t.Errorf("patched yaml missing %q\n%s", want, patched)
		}
	}
}

func TestApplyMihomoMitMDisabledNoOp(t *testing.T) {
	base := "rules:\n  - MATCH,DIRECT\n"
	got, err := ApplyMihomoMitM(base, `{"enabled":false,"hosts":["*.example.com"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if got != base {
		t.Fatalf("disabled mitm should be no-op, got:\n%s", got)
	}
}

func TestPrepareMihomoStripsReservedMixedPort(t *testing.T) {
	for _, p := range []string{"9090", "18081", "18082", "18083"} {
		yamlText := "mixed-port: " + p + "\nproxies:\n  - {name: a, type: socks5, server: 192.0.2.1, port: 1080}\nrules:\n  - MATCH,DIRECT\n"
		out, err := PrepareMihomo(yamlText, 0)
		if err != nil {
			t.Fatal(err)
		}
		var made map[string]string
		if err := json.Unmarshal([]byte(out), &made); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(made["yaml"], "mixed-port:") {
			t.Errorf("reserved mixed-port %s was not stripped:\n%s", p, made["yaml"])
		}
	}
}

func TestApplyMihomoOverridesWithTsubasaAndMitM(t *testing.T) {
	yamlText := `
proxies:
  - {name: tsu-1, type: tsubasa, server: 192.0.2.1, port: 15300, password: abc, obfs: tls}
proxy-groups:
  - {name: PROXY, type: select, proxies: [tsu-1]}
rules:
  - MATCH,PROXY
`
	overrides := `[{"rules":[{"domain_suffix":["override.test"],"outbound":"direct"}],"groups":[{"tag":"OverrideGrp","type":"selector","outbounds":["tsu-1","direct"]}],"dns":{"nameserver":["https://1.1.1.1/dns-query"]},"hosts":{"local.test":["127.0.0.1"]},"rule_set_urls":{"custom":"https://example.com/custom.mrs"},"prepend-rules":["DOMAIN,exact.test,REJECT"]}]`
	withOv, err := ApplyMihomoOverrides(yamlText, overrides)
	if err != nil {
		t.Fatal(err)
	}
	prepOut, err := PrepareMihomo(withOv, 0)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(prepOut), &made); err != nil {
		t.Fatal(err)
	}
	finalYAML, err := ApplyMihomoMitM(made["yaml"], `{"enabled":true,"hosts":["*.example.com"],"block_quic":true}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type: tsubasa",
		"DOMAIN-SUFFIX,override.test,DIRECT",
		"DOMAIN,exact.test,REJECT",
		"name: OverrideGrp",
		"local.test: 127.0.0.1",
		"https://1.1.1.1/dns-query",
		"custom.mrs",
		"name: mitm-upstream",
		"name: mao-mitm",
		"(NOT,((IN-NAME,mitm-upstream)))",
	} {
		if !strings.Contains(finalYAML, want) {
			t.Errorf("final yaml missing %q\n%s", want, finalYAML)
		}
	}
}
