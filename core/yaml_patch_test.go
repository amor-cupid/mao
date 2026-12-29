package core

import (
	"strings"
	"testing"
)

const openClashLike = `
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5]
sniffer:
  enable: true
tun:
  enable: true
  stack: gvisor
proxy-providers:
  Airport1:
    type: http
    url: "https://example.com/sub?token=x"
    path: ./providers/airport1.yaml
    proxy: DIRECT
rule-providers:
  cn:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.com/cn.mrs"
    path: ./ruleset/cn.mrs
  ads:
    type: http
    behavior: classical
    format: text
    url: "https://example.com/ads.list"
    path: ./ruleset/ads.list
ServiceBase: &ServiceStd [sn-1, vl-enc]
proxies:
  - {name: sn-1, type: snell, server: 192.0.2.3, port: 443, psk: abc, version: 3, udp: true}
  - {name: vl-enc, type: vless, server: 192.0.2.4, port: 443, uuid: 00000000-0000-0000-0000-000000000001, network: ws, tls: true, encryption: "mlkem768x25519plus.native.0rtt.example"}
proxy-groups:
  - {name: PROXY, type: select, proxies: *ServiceStd, use: [Airport1]}
  - {name: YouTube, type: select, proxies: *ServiceStd}
  - {name: Smart, type: smart, uselightgbm: true, proxies: [sn-1]}
rules:
  - RULE-SET,cn,DIRECT
  - RULE-SET,ads,REJECT
  - MATCH,PROXY
`

func TestOpenClashCompatConvertPrepare(t *testing.T) {
	converted, err := ConvertClashYAML(openClashLike)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"snell://", "vl-enc", "Airport1"} {
		if !strings.Contains(converted, want) {
			t.Errorf("converted missing %q", want)
		}
	}
	out, err := PrepareMihomo(openClashLike, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"type: snell", "encryption:", "format: mrs", "ads.list",
		"proxy-providers:", "sniffer:", "User-Agent", "clash-verge",
		"type: url-test", // smart degraded
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prepared missing %q", want)
		}
	}
	if strings.Contains(out, "uselightgbm") {
		t.Error("smart lightgbm keys must be stripped")
	}
}

func TestPatchClashYAMLKeepsAnchorsAndUnknown(t *testing.T) {
	patched, err := PatchClashYAML(openClashLike,
		`{"mode":"global","addProxy":{"name":"tsu-new","type":"tsubasa","server":"192.0.2.9","port":15300,"password":"pw","obfs":"tls"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"mode: global", "&ServiceStd", "*ServiceStd",
		"type: snell", "encryption:", "tsu-new", "type: tsubasa",
	} {
		if !strings.Contains(patched, want) {
			t.Errorf("patched missing %q\n%s", want, patched)
		}
	}
	// tsu-new joined PROXY (alias expanded there only); YouTube
	// still references the shared anchor untouched.
	if !strings.Contains(patched, "name: YouTube, type: select, proxies: *ServiceStd") {
		t.Errorf("YouTube anchor must survive\n%s", patched)
	}
	patched2, err := PatchClashYAML(patched,
		`{"groupMembers":{"member":"tsu-new","groups":["PROXY","YouTube"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(patched2, "tsu-new") < 3 {
		t.Errorf("groupMembers did not add to both groups\n%s", patched2)
	}
}

func TestPatchClashYAMLNetworkSettings(t *testing.T) {
	patched, err := PatchClashYAML(openClashLike,
		`{"ipv6":false,"mixed-port":7891,"sniffer":false}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ipv6: false", "mixed-port: 7891", "enable: false"} {
		if !strings.Contains(patched, want) {
			t.Errorf("patched missing %q\n%s", want, patched)
		}
	}
}

func TestPatchClashYAMLPrependRules(t *testing.T) {
	patched, err := PatchClashYAML(openClashLike,
		`{"prependRules":["DOMAIN-SUFFIX,temp.example,DIRECT"]}`)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(patched, "temp.example")
	j := strings.Index(patched, "rules:")
	if i < 0 || j < 0 || i < j {
		t.Errorf("temp rule not at rules head\n%s", patched)
	}
}

func TestPatchRulesHostsProviders(t *testing.T) {
	out, err := PatchClashYAML("mode: rule\nrules:\n  - MATCH,DIRECT\n",
		`{"rules":["DOMAIN-SUFFIX,example.com,PROXY","MATCH,PROXY"],`+
			`"hosts":{"router.lan":"192.168.1.1"},`+
			`"proxyProviders":{"Airport1":{"type":"http","url":"https://example.com/sub","interval":3600}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DOMAIN-SUFFIX,example.com,PROXY",
		"router.lan", "192.168.1.1", "Airport1", "proxy-providers"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestLinkToProxyJSON(t *testing.T) {
	out, err := LinkToProxyJSON(
		"anytls://secret@203.0.113.7:8443?sni=example.com#node1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"type":"anytls"`) ||
		!strings.Contains(out, "203.0.113.7") {
		t.Fatalf("unexpected proxy JSON: %s", out)
	}
}
