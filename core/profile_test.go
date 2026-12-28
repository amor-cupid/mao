package core

import (
	"encoding/json"
	"strings"
	"testing"
)

// Documentation addresses and fake credentials only.
const hy2Link = "hysteria2://fakepass@192.0.2.2:443?sni=example.com#hy2-node"
const realityLink = "vless://00000000-0000-4000-8000-000000000000@192.0.2.4:443?security=reality&sni=www.example.com&pbk=FAKEPUBLICKEY&sid=abcd&flow=xtls-rprx-vision#reality-node"

func TestDefaultProfileBuilds(t *testing.T) {
	prof, err := DefaultProfile(hy2Link + "\n" + realityLink + "\ntsubasa://fakepass@192.0.2.1:15300#tsu\n")
	if err != nil {
		t.Fatal(err)
	}
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	var made map[string]string
	if err := json.Unmarshal([]byte(out), &made); err != nil {
		t.Fatal(err)
	}
	cfg := made["config"]
	for _, want := range []string{
		`"tag": "Proxy"`, `"type": "selector"`, `"type": "urltest"`,
		`"type": "fakeip"`, `"198.18.0.0/15"`, `"dns-remote"`, `"dns-local"`,
		`"geosite-cn"`, `"geoip-cn"`, `"hijack-dns"`, `"store_fakeip": true`,
		`"tag": "hy2-node"`, `"tag": "reality-node"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %s\n%s", want, cfg)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(cfg), &decoded); err != nil {
		t.Fatalf("config not JSON: %v", err)
	}
}

func TestProfileCustomRuleAndMode(t *testing.T) {
	prof := `{"name":"t","mode":"global","nodes":["` + hy2Link + `"],
		"dns":{"fake_ip":false,"remote":"8.8.8.8","local":"223.5.5.5","cn_direct":true},
		"rules":[{"domain_suffix":["openai.com"],"outbound":"hy2-node"},
		         {"geoip":"cn","outbound":"direct"}],
		"final":"hy2-node"}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "openai.com") || strings.Contains(out, "dns-fakeip") {
		t.Fatalf("bad config: %s", out)
	}
}

func TestProfileValidation(t *testing.T) {
	for _, bad := range []string{
		`{"mode":"rule","nodes":[],"dns":{}}`,
		`{"mode":"bogus","nodes":["` + hy2Link + `"],"dns":{}}`,
		`{"mode":"rule","nodes":["` + hy2Link + `"],"dns":{},"final":"nope"}`,
		`{"mode":"rule","nodes":["` + hy2Link + `"],"dns":{},"rules":[{"domain_suffix":["x.com"],"outbound":"nope"}]}`,
		`{"mode":"rule","nodes":["tsubasa://fakepass@192.0.2.1:15300#t"],"dns":{}}`,
		`not json`,
	} {
		if _, err := BuildProfile(bad); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}
