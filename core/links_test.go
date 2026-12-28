package core

import (
	"encoding/json"
	"strings"
	"testing"
)

// All links below use documentation addresses (RFC 5737) and fake
// credentials. Never put a real node link in a test.

func TestParseTsubasa(t *testing.T) {
	n, err := ParseLink("tsubasa://fakepass@192.0.2.1:443?obfs=tls#tsubasa-node")
	if err != nil {
		t.Fatal(err)
	}
	if n.Protocol != "tsubasa" || n.Server != "192.0.2.1" || n.Port != 443 || n.Engine() != "tsubasa" {
		t.Fatalf("bad node: %+v", n)
	}
	cfg, err := n.YamabikoConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "nodes = [") || !strings.Contains(cfg, "[fec]") {
		t.Fatalf("bad yamabiko config:\n%s", cfg)
	}
	if _, err := n.SingBoxConfig(); err == nil {
		t.Fatal("tsubasa node must not render a sing-box config")
	}
}

func TestParseHysteria2(t *testing.T) {
	n, err := ParseLink("hysteria2://fakepass@192.0.2.2:443?sni=example.com&obfs=salamander&obfs-password=fakeobfs#hy2-node")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := n.SingBoxConfig()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(cfg), &decoded); err != nil {
		t.Fatalf("config is not JSON: %v", err)
	}
	out := decoded["outbounds"].([]any)[0].(map[string]any)
	if out["type"] != "hysteria2" || out["server"] != "192.0.2.2" {
		t.Fatalf("bad outbound: %v", out)
	}
	if out["obfs"].(map[string]any)["type"] != "salamander" {
		t.Fatalf("obfs lost: %v", out)
	}
}

func TestParseAnyTLS(t *testing.T) {
	n, err := ParseLink("anytls://fakepass@192.0.2.3:8443?sni=example.com#anytls-node")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := n.SingBoxConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, `"type": "anytls"`) || !strings.Contains(cfg, `"server_name": "example.com"`) {
		t.Fatalf("bad anytls config:\n%s", cfg)
	}
}

func TestParseVLESSReality(t *testing.T) {
	link := "vless://00000000-0000-4000-8000-000000000000@192.0.2.4:443" +
		"?security=reality&sni=www.example.com&fp=chrome&pbk=FAKEPUBLICKEY&sid=abcd&flow=xtls-rprx-vision&type=tcp#reality-node"
	n, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := n.SingBoxConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type": "vless"`, `"flow": "xtls-rprx-vision"`, `"public_key": "FAKEPUBLICKEY"`, `"short_id": "abcd"`, `"fingerprint": "chrome"`} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %s:\n%s", want, cfg)
		}
	}
}

func TestParseLinksBlob(t *testing.T) {
	blob := "\nnot a link\n" +
		"hy2://fakepass@192.0.2.2:443#hy2\n" +
		"ss://YWVzLTI1Ni1nY206ZmFrZXB3@192.0.2.9:8388#ss-a\n" +
		"tsubasa://fakepass@192.0.2.1:15300?obfs=tls#tsu\n"
	out, err := ParseLinks(blob)
	if err != nil {
		t.Fatal(err)
	}
	var nodes []Node
	if err := json.Unmarshal([]byte(out), &nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 || nodes[0].Protocol != "hysteria2" || nodes[1].Protocol != "shadowsocks" || nodes[1].Method != "aes-256-gcm" || nodes[2].Protocol != "tsubasa" {
		t.Fatalf("bad nodes: %+v", nodes)
	}
}

func TestParseLinkErrors(t *testing.T) {
	for _, link := range []string{
		"",
		"vless://@192.0.2.4:443#no-uuid",
		"vless://00000000-0000-4000-8000-000000000000@192.0.2.4:443?type=ws#ws",
		"unknownproto://fakepass@192.0.2.5:443#x",
		"hysteria2://fakepass@192.0.2.2:99999#badport",
	} {
		if _, err := ParseLink(link); err == nil {
			t.Fatalf("expected error for %q", link)
		}
	}
}
