// Package core is the single gomobile-bound Go core of the app.
//
// It contains three things:
//
//   - link parsing for tsubasa://, hysteria2:// (hy2://), anytls:// and
//     vless:// (Reality) share links, plus generation of the two native
//     configurations those links turn into: a yamabiko TOML for tsubasa
//     nodes and a sing-box JSON for the other three;
//   - the tsubasa tunnel entry points, delegated to yamabiko's package
//     mobile (tsubasa.go);
//   - the sing-box entry points, delegated to sing-box's experimental/libbox
//     (singbox.go, behind the withsingbox build tag so this package builds
//     and tests without the sing-box dependency graph).
//
// The two engines are mutually exclusive at runtime: the packet tunnel
// extension starts exactly one of them per tunnel session, chosen by the
// node the user selected. They share one Go runtime because they are bound
// into one xcframework, which is what keeps the extension inside its
// ~50 MB allowance (yamabiko alone measured 32-35 MB on a phone; see
// PLAN.md).
package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Node is one parsed share link. Fields that do not apply to a protocol
// stay empty. Password/UUID are credentials: they are only ever held in
// the app's own storage and the VPN provider configuration, never logged.
type Node struct {
	Protocol string `json:"protocol"` // tsubasa | hysteria2 | anytls | vless
	Name     string `json:"name"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"`
	// TLS / Reality
	SNI         string   `json:"sni,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Flow        string   `json:"flow,omitempty"`
	PublicKey   string   `json:"publicKey,omitempty"`   // Reality pbk
	ShortID     string   `json:"shortId,omitempty"`     // Reality sid
	Fingerprint string   `json:"fingerprint,omitempty"` // uTLS fp
	// Hysteria2 obfuscation
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfsPassword,omitempty"`
	// Raw is the original link, kept so a tsubasa node can be handed to
	// yamabiko verbatim (it parses its own link format, including options
	// this parser does not model, e.g. also= for a second address).
	Raw string `json:"raw"`
}

// ParseLink parses one share link.
func ParseLink(link string) (*Node, error) {
	link = strings.TrimSpace(link)
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("parse link: %w", err)
	}
	n := &Node{Raw: link, Name: u.Fragment}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" {
		return nil, fmt.Errorf("link has no server")
	}
	n.Server = host
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("bad port %q", portStr)
		}
		n.Port = p
	}
	q := u.Query()
	switch strings.ToLower(u.Scheme) {
	case "tsubasa":
		n.Protocol = "tsubasa"
		if u.User != nil {
			n.Password = u.User.Username()
		}
		if n.Port == 0 {
			n.Port = 15300
		}
	case "hysteria2", "hy2":
		n.Protocol = "hysteria2"
		if u.User != nil {
			n.Password = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				n.Password += ":" + pw
			}
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.SNI = first(q, "sni", "peer")
		n.Insecure = truthy(q.Get("insecure"))
		n.Obfs = q.Get("obfs")
		n.ObfsPassword = q.Get("obfs-password")
		if a := q.Get("alpn"); a != "" {
			n.ALPN = strings.Split(a, ",")
		}
	case "anytls":
		n.Protocol = "anytls"
		if u.User != nil {
			n.Password = u.User.Username()
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.SNI = first(q, "sni", "peer")
		n.Insecure = truthy(q.Get("insecure"))
		if a := q.Get("alpn"); a != "" {
			n.ALPN = strings.Split(a, ",")
		}
	case "vless":
		n.Protocol = "vless"
		if u.User != nil {
			n.UUID = u.User.Username()
		}
		if n.UUID == "" {
			return nil, fmt.Errorf("vless link has no uuid")
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.SNI = q.Get("sni")
		n.Flow = q.Get("flow")
		n.PublicKey = q.Get("pbk")
		n.ShortID = q.Get("sid")
		n.Fingerprint = q.Get("fp")
		if sec := q.Get("security"); sec != "" && sec != "reality" && sec != "tls" && sec != "none" {
			return nil, fmt.Errorf("unsupported vless security %q (MVP: reality/tls/none)", sec)
		}
		if t := q.Get("type"); t != "" && t != "tcp" && t != "raw" {
			return nil, fmt.Errorf("unsupported vless transport %q (MVP: tcp)", t)
		}
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if n.Name == "" {
		n.Name = net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
	}
	return n, nil
}

// ParseLinks parses a pasted blob: one link per line, blank lines and
// lines without a known scheme are skipped. Returns nodes as JSON for the
// Swift side. This is a gomobile entry point, hence string in/out.
func ParseLinks(blob string) (string, error) {
	var nodes []*Node
	var firstErr error
	for _, line := range strings.Split(blob, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "://") {
			continue
		}
		n, err := ParseLink(line)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		if firstErr != nil {
			return "", firstErr
		}
		return "", fmt.Errorf("no supported links found")
	}
	b, err := json.Marshal(nodes)
	return string(b), err
}

// Engine reports which engine a node runs on: "tsubasa" or "singbox".
func (n *Node) Engine() string {
	if n.Protocol == "tsubasa" {
		return "tsubasa"
	}
	return "singbox"
}

// YamabikoConfig renders the adapter-mode TOML yamabiko's core consumes
// for a tsubasa node. The link is embedded verbatim.
func (n *Node) YamabikoConfig() (string, error) {
	if n.Protocol != "tsubasa" {
		return "", fmt.Errorf("node %s is not tsubasa", n.Name)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "nodes = [%q]\n", n.Raw)
	b.WriteString("tun-addr = \"10.9.0.3/24\"\n\n[fec]\nenabled = true\n\n[obfs]\nenabled = true\n")
	return b.String(), nil
}

// SingBoxConfig renders a complete sing-box JSON configuration for a
// hysteria2/anytls/vless node: tun inbound (gVisor stack, the only stack
// libbox can drive from a packet tunnel extension), one outbound, direct
// outbound, DNS over the tunnel, and a route that sends everything to the
// node except private addresses. Domestic split routing is a later
// milestone (rule sets cost memory; see PLAN.md).
func (n *Node) SingBoxConfig() (string, error) {
	if n.Engine() != "singbox" {
		return "", fmt.Errorf("node %s is not a sing-box node", n.Name)
	}
	out, err := n.outboundTag("proxy")
	if err != nil {
		return "", err
	}
	cfg := map[string]any{
		// warn: info logs every connection into the extension;
		// see profile.go (jetsam under a minute, 2026-12-28).
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
				map[string]any{"type": "local", "tag": "local"},
			},
			"final":    "remote",
			"strategy": "ipv4_only",
		},
		"inbounds": []any{
			map[string]any{
				"type":         "tun",
				"tag":          "tun-in",
				"address":      []string{"172.19.0.1/30"},
				"mtu":          1400,
				"auto_route":   true,
				"strict_route": true,
				"stack":        "gvisor",
			},
		},
		"outbounds": []any{
			out,
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"action": "sniff"},
				map[string]any{"protocol": "dns", "action": "hijack-dns"},
				map[string]any{"ip_is_private": true, "outbound": "direct"},
			},
			"final":                   "proxy",
			"auto_detect_interface":   true,
			"default_domain_resolver": "local",
		},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

func (n *Node) outboundTag(tag string) (map[string]any, error) {
	base := map[string]any{
		"tag":         tag,
		"server":      n.Server,
		"server_port": n.Port,
	}
	switch n.Protocol {
	case "hysteria2":
		base["type"] = "hysteria2"
		base["password"] = n.Password
		base["tls"] = n.tls(false)
		if n.Obfs != "" {
			base["obfs"] = map[string]any{"type": n.Obfs, "password": n.ObfsPassword}
		}
	case "anytls":
		base["type"] = "anytls"
		base["password"] = n.Password
		base["tls"] = n.tls(false)
	case "vless":
		base["type"] = "vless"
		base["uuid"] = n.UUID
		if n.Flow != "" {
			base["flow"] = n.Flow
		}
		if n.PublicKey != "" {
			tls := n.tls(true)
			tls["reality"] = map[string]any{
				"enabled":    true,
				"public_key": n.PublicKey,
				"short_id":   n.ShortID,
			}
			base["tls"] = tls
		}
	default:
		return nil, fmt.Errorf("no sing-box outbound for %q", n.Protocol)
	}
	return base, nil
}

func (n *Node) tls(reality bool) map[string]any {
	t := map[string]any{"enabled": true}
	if n.SNI != "" {
		t["server_name"] = n.SNI
	}
	if n.Insecure && !reality {
		t["insecure"] = true
	}
	if len(n.ALPN) > 0 {
		t["alpn"] = n.ALPN
	}
	if reality || n.Fingerprint != "" {
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		t["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	return t
}

func first(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func truthy(s string) bool {
	switch strings.ToLower(s) {
	case "1", "true", "yes":
		return true
	}
	return false
}
