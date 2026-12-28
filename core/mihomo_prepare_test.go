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
  - {name: sn-1, type: snell, server: 192.0.2.3, port: 443, psk: abc, version: 4, udp: true}
proxy-providers:
  Airport1:
    type: http
    url: "https://example.com/sub?token=x"
    path: ./providers/airport1.yaml
    proxy: DIRECT
proxy-groups:
  - {name: PROXY, type: select, proxies: [sn-1], use: [Airport1]}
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
	for _, want := range []string{"type: snell", "User-Agent", "clash-verge"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q\n%s", want, y)
		}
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
	for _, want := range []string{"lazy: true", "fake-ip-range: 198.18.0.1/16"} {
		if !strings.Contains(y, want) {
			t.Errorf("prepared yaml missing %q\n%s", want, y)
		}
	}
	for _, bad := range []string{"collectdata", "mixed-port", "bind-address",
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
