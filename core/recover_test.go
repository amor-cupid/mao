package core

import (
	"strings"
	"testing"
)

func TestRecoverLinksSingBox(t *testing.T) {
	config := `{"outbounds":[
		{"type":"direct","tag":"direct"},
		{"type":"selector","tag":"Proxy","outbounds":["hy2-a"],"default":"hy2-a"},
		{"type":"hysteria2","tag":"hy2-a","server":"192.0.2.1","server_port":443,
		 "password":"pw1","tls":{"enabled":true,"server_name":"example.com","insecure":true},
		 "obfs":{"type":"salamander","password":"obpw"}},
		{"type":"anytls","tag":"any-a","server":"192.0.2.2","server_port":8443,
		 "password":"pw2","tls":{"enabled":true,"server_name":"example.net"}},
		{"type":"vless","tag":"vless-a","server":"192.0.2.3","server_port":443,
		 "uuid":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision",
		 "tls":{"enabled":true,"server_name":"www.example.com",
		   "utls":{"enabled":true,"fingerprint":"chrome"},
		   "reality":{"enabled":true,"public_key":"PUBKEY","short_id":"abcd"}}},
		{"type":"shadowsocks","tag":"ss-a","server":"192.0.2.4","server_port":8388,
		 "method":"aes-256-gcm","password":"pw3"},
		{"type":"trojan","tag":"tj-a","server":"192.0.2.5","server_port":443,
		 "password":"pw4","tls":{"enabled":true,"server_name":"example.org"}}
	]}`
	links, err := RecoverLinks(config)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Split(links, "\n")); got != 5 {
		t.Fatalf("recovered %d links, want 5:\n%s", got, links)
	}
	parsed, err := ParseLinks(links)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hy2-a", "any-a", "vless-a", "ss-a", "tj-a",
		"192.0.2.1", "PUBKEY"} {
		if !strings.Contains(parsed+links, want) {
			t.Errorf("recovered links missing %q:\n%s", want, links)
		}
	}
}

func TestRecoverLinksTsubasaTOML(t *testing.T) {
	links, err := RecoverLinks("nodes = [\"tsubasa://secret@192.0.2.9:15300#mesh\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if links != "tsubasa://secret@192.0.2.9:15300#mesh" {
		t.Fatalf("got %q", links)
	}
	if _, err := RecoverLinks(""); err == nil {
		t.Fatal("empty config should error")
	}
	if _, err := RecoverLinks(`{"outbounds":[{"type":"direct","tag":"direct"}]}`); err == nil {
		t.Fatal("direct-only config should error")
	}
}
