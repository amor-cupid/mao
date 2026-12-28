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
		`"tag":"Proxy"`, `"type":"selector"`, `"type":"urltest"`,
		`"type":"fakeip"`, `"198.18.0.0/15"`, `"dns-remote"`, `"dns-local"`,
		`"geosite-cn"`, `"geoip-cn"`, `"hijack-dns"`, `"cache_file":{"enabled":false}`,
		`"level":"warn"`,
		`"tag":"hy2-node"`, `"tag":"reality-node"`,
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
	prof := `{"name":"t","mode":"rule","nodes":["` + hy2Link + `"],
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

// Regression (真机 2026-12-28): sing-box v1.12 FATALs at service
// start on a DNS server with detour "direct" and on a remote
// rule-set whose initial download fails, while `sing-box check`
// passes both. Generated configs must contain neither.
func TestProfileStartsWithoutNetwork(t *testing.T) {
	for _, mode := range []string{"rule", "global", "direct"} {
		prof := `{"name":"t","mode":"` + mode + `","nodes":["` + hy2Link + `"],
			"groups":[{"tag":"Proxy","type":"selector","outbounds":["hy2-node","direct"],"default":"hy2-node"}],
			"dns":{"fake_ip":true,"remote":"1.1.1.1","local":"223.5.5.5","cn_direct":true},
			"rules":[{"geosite":"cn","outbound":"direct"},{"geoip":"cn","outbound":"direct"}],
			"final":"Proxy"}`
		out, err := BuildProfile(prof)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if strings.Contains(out, `\"detour\": \"direct\"`) {
			t.Fatalf("%s: detour direct is fatal at sing-box start\n%s", mode, out)
		}
		if mode == "rule" {
			for _, want := range []string{
				`\"type\":\"local\"`, `rulesets/geosite-cn.srs`, `rulesets/geoip-cn.srs`,
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("rule: config missing %s\n%s", want, out)
				}
			}
			if strings.Contains(out, "raw.githubusercontent.com") {
				t.Fatalf("rule: CN rule sets must be bundled local, not remote\n%s", out)
			}
		}
	}
	if !isBundledRuleSet("geosite-cn") || !isBundledRuleSet("geoip-cn") {
		t.Fatal("bundled rule sets empty")
	}
	dir := t.TempDir()
	if _, err := WriteRuleSets(dir, "", "{}"); err != nil {
		t.Fatal(err)
	}
}

func TestProfileValidation(t *testing.T) {
	for _, bad := range []string{
		`{"mode":"rule","nodes":[],"dns":{}}`,
		`{"mode":"bogus","nodes":["` + hy2Link + `"],"dns":{}}`,
		`{"mode":"rule","nodes":["` + hy2Link + `"],"dns":{},"final":"nope"}`,
		`{"mode":"rule","nodes":["` + hy2Link + `"],"dns":{},"rules":[{"domain_suffix":["x.com"],"outbound":"nope"}]}`,
		`not json`,
	} {
		if _, err := BuildProfile(bad); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

// 应用分流页生成的规则形状: GEOSITE 服务 + 域名后缀服务,
// 指向策略组与直达节点, 必须能编译并写回 Clash YAML。
func TestServiceRouteRulesBuild(t *testing.T) {
	prof := `{"name":"t","mode":"rule","nodes":["` + hy2Link + `","` + realityLink + `"],
		"groups":[{"tag":"Proxy","type":"selector","outbounds":["hy2-node","reality-node","direct"],"default":"hy2-node"}],
		"dns":{"fake_ip":true,"remote":"1.1.1.1","local":"223.5.5.5","cn_direct":true},
		"rules":[{"geosite":"youtube","outbound":"reality-node"},
		         {"domain_suffix":["douyin.com","snssdk.com"],"outbound":"direct"},
		         {"geosite":"google-gemini","outbound":"Proxy"}],
		"final":"Proxy"}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`geosite-youtube`, `geosite-google-gemini`, `douyin.com`, `snssdk.com`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("built config missing %s", want)
		}
	}
	yaml, err := ProfileToClashYAML(prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"GEOSITE,YOUTUBE,reality-node",
		"DOMAIN-SUFFIX,douyin.com,DIRECT",
		"GEOSITE,GOOGLE-GEMINI,Proxy",
	} {
		if !strings.Contains(yaml, want) {
			t.Fatalf("yaml missing %s\n%s", want, yaml)
		}
	}
}

// 全局模式选节点: final 指向所选节点, 分流规则不参与。
func TestGlobalOutboundBuild(t *testing.T) {
	prof := `{"name":"t","mode":"global","global_outbound":"reality-node",
		"nodes":["` + hy2Link + `","` + realityLink + `"],
		"groups":[{"tag":"Proxy","type":"selector","outbounds":["hy2-node","direct"],"default":"hy2-node"}],
		"dns":{"fake_ip":true,"remote":"1.1.1.1","local":"223.5.5.5","cn_direct":true},
		"rules":[{"geosite":"youtube","outbound":"hy2-node"}],
		"final":"Proxy"}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `\"final\":\"reality-node\"`) {
		t.Fatalf("global final not picked node: %s", out)
	}
	if strings.Contains(out, "geosite-youtube") {
		t.Fatalf("global mode must skip split rules: %s", out)
	}
}

func TestTsubasaOutboundInGroup(t *testing.T) {
	prof := `{"mode":"rule","final":"PROXY","nodes":[
		"tsubasa://fakepw@192.0.2.9:443?obfs=tls#tsu-a",
		"hysteria2://fakepw@192.0.2.10:443?sni=example.com&insecure=1#hy2-a"],
		"groups":[{"tag":"PROXY","type":"selector","outbounds":["tsu-a","hy2-a"],"default":"tsu-a"}],
		"rules":[]}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`socks`, `tsu-a`, `socks-listen`, `18081`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in %s", want, out)
		}
	}
}
