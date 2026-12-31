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
	"encoding/base64"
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
	// Hysteria2 / tsubasa obfuscation & disguise
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfsPassword,omitempty"`
	Look         string `json:"look,omitempty"` // tsubasa: "quic"
	// Other sing-box protocols (Stash type list).
	Username   string `json:"username,omitempty"`
	Method     string `json:"method,omitempty"`   // shadowsocks cipher
	Security   string `json:"security,omitempty"` // vmess security
	AlterID    int    `json:"alterId,omitempty"`
	Congestion string `json:"congestion,omitempty"` // tuic
	UDPMode    string `json:"udpMode,omitempty"`    // tuic udp_relay_mode
	Transport  string `json:"transport,omitempty"`  // ws | grpc | tcp
	Path       string `json:"path,omitempty"`
	HostHeader string `json:"hostHeader,omitempty"`
	UpMbps     int    `json:"upMbps,omitempty"`
	DownMbps   int    `json:"downMbps,omitempty"`
	Auth       string `json:"auth,omitempty"` // hysteria v1 auth_str
	TLS        bool   `json:"tls,omitempty"`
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
	if strings.HasPrefix(strings.ToLower(link), "vmess://") {
		if node, ok := parseVMessBase64(link); ok {
			return node, nil
		}
	}
	n := &Node{Raw: link, Name: u.Fragment}
	host := u.Hostname()
	if host == "" && (u.Scheme == "direct" || u.Scheme == "reject") {
		host = u.Scheme
	}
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
		n.Obfs = q.Get("obfs")
		n.Look = strings.ToLower(strings.TrimSpace(q.Get("look")))
		n.SNI = first(q, "sni", "look-name")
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
		n.TLS = q.Get("security") == "tls"
		n.Transport = first(q, "type", "network")
		switch strings.ToLower(n.Transport) {
		case "", "tcp", "raw", "ws", "websocket", "grpc", "httpupgrade":
		default:
			return nil, fmt.Errorf("unsupported vless transport %q", n.Transport)
		}
		n.Path = q.Get("path")
		n.HostHeader = q.Get("host")
	case "snell":
		// Mihomo-native (sing-box has no snell outbound); the
		// link form keeps the node visible/selectable offline,
		// the kernel dials it from the YAML declaration.
		n.Protocol = "snell"
		if u.User != nil {
			n.Password = u.User.Username()
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.Obfs = q.Get("obfs")
		n.HostHeader = q.Get("obfs-host")
		n.AlterID, _ = strconv.Atoi(q.Get("version"))
	case "direct", "reject":
		n.Protocol = strings.ToLower(u.Scheme)
		n.Port = 0
	case "http", "https":
		n.Protocol = "http"
		n.TLS = strings.ToLower(u.Scheme) == "https" || truthy(q.Get("tls"))
		if u.User != nil {
			n.Username = u.User.Username()
			n.Password, _ = u.User.Password()
		}
		if n.Port == 0 {
			n.Port = 8080
		}
		n.SNI = first(q, "sni", "peer")
		n.Insecure = truthy(first(q, "insecure", "allowInsecure", "skip-cert-verify"))
		n.Path = q.Get("path")
	case "socks5", "socks":
		n.Protocol = "socks"
		if u.User != nil {
			n.Username = u.User.Username()
			n.Password, _ = u.User.Password()
		}
		if n.Port == 0 {
			n.Port = 1080
		}
	case "ss", "shadowsocks":
		n.Protocol = "shadowsocks"
		if u.User != nil {
			user := u.User.Username()
			if pw, ok := u.User.Password(); ok && pw != "" {
				n.Method = user
				n.Password = pw
			} else if decoded, err := decodeBase64Loose(user); err == nil {
				if m, pw, ok := strings.Cut(decoded, ":"); ok {
					n.Method, n.Password = m, pw
				}
			}
		}
		if n.Method == "" {
			n.Method = first(q, "method", "cipher")
		}
		if n.Password == "" {
			n.Password = q.Get("password")
		}
		if n.Port == 0 {
			n.Port = 8388
		}
	case "trojan":
		n.Protocol = "trojan"
		if u.User != nil {
			n.Password = u.User.Username()
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.SNI = first(q, "sni", "peer")
		n.Insecure = truthy(first(q, "allowInsecure", "insecure", "skip-cert-verify"))
		n.Transport = q.Get("type")
		n.Path = q.Get("path")
		n.HostHeader = q.Get("host")
		if a := q.Get("alpn"); a != "" {
			n.ALPN = strings.Split(a, ",")
		}
	case "hysteria", "hy1":
		n.Protocol = "hysteria"
		if n.Port == 0 {
			n.Port = 443
		}
		n.Auth = first(q, "auth", "auth_str", "password")
		if u.User != nil && n.Auth == "" {
			n.Auth = u.User.Username()
		}
		n.SNI = first(q, "peer", "sni")
		n.Insecure = truthy(first(q, "insecure", "allowInsecure"))
		n.Obfs = q.Get("obfs")
		n.UpMbps, _ = strconv.Atoi(first(q, "upmbps", "up_mbps", "up"))
		n.DownMbps, _ = strconv.Atoi(first(q, "downmbps", "down_mbps", "down"))
		if a := q.Get("alpn"); a != "" {
			n.ALPN = strings.Split(a, ",")
		}
	case "vmess":
		n.Protocol = "vmess"
		if u.User != nil {
			n.UUID = u.User.Username()
		}
		if n.UUID == "" {
			return nil, fmt.Errorf("vmess link has no uuid")
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.Security = first(q, "security", "cipher")
		if n.Security == "" {
			n.Security = "auto"
		}
		n.AlterID, _ = strconv.Atoi(first(q, "alterId", "aid"))
		n.Transport = first(q, "type", "network")
		n.Path = q.Get("path")
		n.HostHeader = q.Get("host")
		n.SNI = q.Get("sni")
		n.TLS = truthy(q.Get("tls")) || q.Get("security") == "tls"
		n.Insecure = truthy(first(q, "allowInsecure", "insecure"))
	case "tuic":
		n.Protocol = "tuic"
		if u.User != nil {
			n.UUID = u.User.Username()
			n.Password, _ = u.User.Password()
		}
		if n.Port == 0 {
			n.Port = 443
		}
		n.SNI = first(q, "sni", "peer")
		n.Congestion = first(q, "congestion_control", "congestion-controller")
		n.UDPMode = first(q, "udp_relay_mode", "udp-relay-mode")
		n.Insecure = truthy(first(q, "allow_insecure", "allowInsecure", "insecure"))
		if a := q.Get("alpn"); a != "" {
			n.ALPN = strings.Split(a, ",")
		}
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if n.Name == "" {
		if n.Protocol == "direct" || n.Protocol == "reject" {
			n.Name = strings.ToUpper(n.Protocol)
		} else {
			n.Name = net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
		}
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
	fmt.Fprintf(&b, "nodes = [%q]\n", sanitizeTsubasaLink(n.Raw))
	b.WriteString("tun-addr = \"10.9.0.3/24\"\n\n[fec]\nenabled = true\n\n[obfs]\nenabled = true\n")
	return b.String(), nil
}

// TsubasaSocksPort is the loopback SOCKS5 port the extension's
// yamabiko proxy listens on; sing-box tsubasa outbounds dial it.
const TsubasaSocksPort = 18081

// YamabikoProxyConfig renders proxy-mode TOML (no adapter): the
// extension runs it beside mihomo/sing-box so tsubasa is selectable in
// strategy groups like any other outbound.
// yamabiko rejects `nodes = [...]` in socks-listen mode, so emit the
// explicit `password` + `exits = ["name=host:port"]` form it requires.
func (n *Node) YamabikoProxyConfig() (string, error) {
	if n.Protocol != "tsubasa" {
		return "", fmt.Errorf("node %s is not tsubasa", n.Name)
	}
	port := n.Port
	if port == 0 {
		port = 15300
	}
	password := n.Password
	obfsEnabled := true
	look := strings.ToLower(strings.TrimSpace(n.Look))
	lookName := strings.TrimSpace(n.SNI)
	if u, err := url.Parse(sanitizeTsubasaLink(n.Raw)); err == nil {
		q := u.Query()
		if password == "" && u.User != nil {
			password = u.User.Username()
		}
		if v := strings.ToLower(strings.TrimSpace(q.Get("look"))); v != "" {
			look = v
		}
		if v := strings.TrimSpace(first(q, "sni", "look-name")); v != "" {
			lookName = v
		}
		switch strings.ToLower(strings.TrimSpace(q.Get("obfs"))) {
		case "0", "false", "off", "none":
			obfsEnabled = false
		}
	}
	if look == "quic" {
		// Per tsubasa v1.313.43 spec, look=quic on UDP replaces -obfs.
		obfsEnabled = false
	}
	exitName := strings.TrimSpace(strings.ReplaceAll(n.Name, "=", "-"))
	if exitName == "" {
		exitName = "exit"
	}
	hostPort := net.JoinHostPort(n.Server, strconv.Itoa(port))
	var b strings.Builder
	if password != "" {
		fmt.Fprintf(&b, "password = %q\n", password)
	}
	if look != "" {
		fmt.Fprintf(&b, "look = %q\n", look)
		if lookName != "" {
			fmt.Fprintf(&b, "look-name = %q\n", lookName)
		}
	}
	fmt.Fprintf(&b, "exits = [%q]\n", exitName+"="+hostPort)
	fmt.Fprintf(&b, "socks-listen = \"127.0.0.1:%d\"\n", TsubasaSocksPort)
	fmt.Fprintf(&b, "\n[fec]\nenabled = true\n\n[obfs]\nenabled = %t\n", obfsEnabled)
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
		"log": map[string]any{"level": "warn", "timestamp": false},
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
	b, err := json.Marshal(cfg)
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
		if n.TLS && n.PublicKey == "" {
			base["tls"] = n.tls(false)
		}
		if tr := n.transport(); tr != nil {
			base["transport"] = tr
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
	case "direct":
		return map[string]any{"type": "direct", "tag": tag}, nil
	case "reject":
		return map[string]any{"type": "block", "tag": tag}, nil
	case "http":
		base["type"] = "http"
		if n.Username != "" {
			base["username"] = n.Username
		}
		if n.Password != "" {
			base["password"] = n.Password
		}
		if n.Path != "" {
			base["path"] = n.Path
		}
		if n.TLS {
			base["tls"] = n.tls(false)
		}
	case "socks":
		base["type"] = "socks"
		base["version"] = "5"
		if n.Username != "" {
			base["username"] = n.Username
		}
		if n.Password != "" {
			base["password"] = n.Password
		}
	case "shadowsocks":
		base["type"] = "shadowsocks"
		method := n.Method
		if method == "" {
			method = "aes-256-gcm"
		}
		base["method"] = method
		base["password"] = n.Password
	case "trojan":
		base["type"] = "trojan"
		base["password"] = n.Password
		base["tls"] = n.tls(false)
		if tr := n.transport(); tr != nil {
			base["transport"] = tr
		}
	case "hysteria":
		base["type"] = "hysteria"
		if n.UpMbps > 0 {
			base["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			base["down_mbps"] = n.DownMbps
		}
		if n.Obfs != "" {
			base["obfs"] = n.Obfs
		}
		if n.Auth != "" {
			base["auth_str"] = n.Auth
		}
		base["tls"] = n.tls(false)
	case "vmess":
		base["type"] = "vmess"
		base["uuid"] = n.UUID
		security := n.Security
		if security == "" {
			security = "auto"
		}
		base["security"] = security
		if n.AlterID > 0 {
			base["alter_id"] = n.AlterID
		}
		if n.TLS {
			base["tls"] = n.tls(false)
		}
		if tr := n.transport(); tr != nil {
			base["transport"] = tr
		}
	case "tuic":
		base["type"] = "tuic"
		if n.UUID != "" {
			base["uuid"] = n.UUID
		}
		if n.Password != "" {
			base["password"] = n.Password
		}
		if n.Congestion != "" {
			base["congestion_control"] = n.Congestion
		}
		if n.UDPMode != "" {
			base["udp_relay_mode"] = n.UDPMode
		}
		base["tls"] = n.tls(false)
	default:
		return nil, fmt.Errorf("no sing-box outbound for %q", n.Protocol)
	}
	return base, nil
}

// transport renders ws/grpc V2Ray transport options, nil for tcp.
func (n *Node) transport() map[string]any {
	switch strings.ToLower(n.Transport) {
	case "ws", "websocket":
		tr := map[string]any{"type": "ws"}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		if n.HostHeader != "" {
			tr["headers"] = map[string]any{"Host": n.HostHeader}
		}
		return tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if n.HostHeader != "" {
			tr["host"] = n.HostHeader
		}
		if n.Path != "" {
			tr["path"] = n.Path
		}
		return tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if n.Path != "" {
			tr["service_name"] = n.Path
		}
		return tr
	}
	return nil
}

// SupportedBySingBox reports whether compile can emit an outbound.
// tsubasa runs its own engine instead; snell is Mihomo-native only
// (sing-box has no snell outbound) and compile skips it.
func (n *Node) SupportedBySingBox() bool {
	return n.Protocol != "tsubasa" && n.Protocol != "snell"
}

func decodeBase64Loose(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("not base64")
}

// parseVMessBase64 handles the classic vmess://base64(JSON) link.
func parseVMessBase64(link string) (*Node, bool) {
	body := strings.TrimSpace(link[len("vmess://"):])
	if strings.Contains(body, "@") {
		return nil, false
	}
	decoded, err := decodeBase64Loose(body)
	if err != nil {
		return nil, false
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return nil, false
	}
	str := func(k string) string {
		if v, ok := doc[k].(string); ok {
			return v
		}
		return ""
	}
	n := &Node{Raw: link, Protocol: "vmess", Name: str("ps"),
		Server: str("add"), UUID: str("id"), Security: str("scy"),
		Transport: str("net"), Path: str("path"), HostHeader: str("host"),
		SNI: str("sni")}
	switch v := doc["port"].(type) {
	case float64:
		n.Port = int(v)
	case string:
		n.Port, _ = strconv.Atoi(v)
	}
	switch v := doc["aid"].(type) {
	case float64:
		n.AlterID = int(v)
	case string:
		n.AlterID, _ = strconv.Atoi(v)
	}
	if n.Security == "" {
		n.Security = "auto"
	}
	n.TLS = str("tls") == "tls"
	if n.Server == "" || n.UUID == "" {
		return nil, false
	}
	if n.Port == 0 {
		n.Port = 443
	}
	if n.Name == "" {
		n.Name = net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
	}
	return n, true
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

// sanitizeTsubasaLink drops link parameters iOS cannot honour.
// transport=faketcp/faketcp-auto needs raw-socket header rewriting
// (Linux/Windows only); on iOS the core waits on a path that never
// answers and the tunnel sits in "connecting" (104.129.15.197:443
// node, 2026-12-28). Plain UDP + obfs is the iOS path.
func sanitizeTsubasaLink(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	if strings.HasPrefix(strings.ToLower(q.Get("transport")), "faketcp") {
		q.Del("transport")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return raw
}
