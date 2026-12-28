package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// RecoverLinks rebuilds share links from a native engine config, the
// copy the system keeps in the VPN provider configuration. It is the
// last-resort recovery source when the app data container is gone
// (app deleted before reinstall, container reset): the tunnel config
// still holds every outbound with its credentials. Accepts a sing-box
// JSON config or a yamabiko TOML config (tsubasa link embedded).
// Returns one link per line. This is a gomobile entry point.
func RecoverLinks(config string) (string, error) {
	trimmed := strings.TrimSpace(config)
	if trimmed == "" {
		return "", fmt.Errorf("empty config")
	}
	if !strings.HasPrefix(trimmed, "{") {
		// yamabiko TOML: nodes = ["tsubasa://..."]
		var links []string
		for _, scheme := range []string{"tsubasa://"} {
			rest := trimmed
			for {
				i := strings.Index(rest, scheme)
				if i < 0 {
					break
				}
				rest = rest[i:]
				end := strings.IndexAny(rest, "\"' \t\r\n")
				if end < 0 {
					end = len(rest)
				}
				links = append(links, rest[:end])
				rest = rest[end:]
			}
		}
		if len(links) == 0 {
			return "", fmt.Errorf("no links in config")
		}
		return strings.Join(links, "\n"), nil
	}
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return "", err
	}
	var links []string
	for _, ob := range doc.Outbounds {
		if link := outboundLink(ob); link != "" {
			links = append(links, link)
		}
	}
	if len(links) == 0 {
		return "", fmt.Errorf("no recoverable outbounds")
	}
	return strings.Join(links, "\n"), nil
}

func strField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func outboundLink(ob map[string]any) string {
	typ := strField(ob, "type")
	server := strField(ob, "server")
	port := 0
	if p, ok := ob["server_port"].(float64); ok {
		port = int(p)
	}
	if server == "" || port == 0 {
		return ""
	}
	tag := strField(ob, "tag")
	host := net.JoinHostPort(server, strconv.Itoa(port))
	q := url.Values{}
	tls, _ := ob["tls"].(map[string]any)
	sni := strField(tls, "server_name")
	insecure, _ := tls["insecure"].(bool)
	alpn := ""
	if list, ok := tls["alpn"].([]any); ok {
		var parts []string
		for _, a := range list {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
		alpn = strings.Join(parts, ",")
	}
	setTLS := func() {
		if sni != "" {
			q.Set("sni", sni)
		}
		if insecure {
			q.Set("insecure", "1")
		}
		if alpn != "" {
			q.Set("alpn", alpn)
		}
	}
	transport := func() {
		tr, _ := ob["transport"].(map[string]any)
		switch strField(tr, "type") {
		case "ws":
			q.Set("type", "ws")
			if p := strField(tr, "path"); p != "" {
				q.Set("path", p)
			}
			if h, ok := tr["headers"].(map[string]any); ok {
				if host := strField(h, "Host"); host != "" {
					q.Set("host", host)
				}
			}
		case "grpc":
			q.Set("type", "grpc")
			if p := strField(tr, "service_name"); p != "" {
				q.Set("path", p)
			}
		}
	}
	password := strField(ob, "password")
	var u *url.URL
	switch typ {
	case "hysteria2":
		setTLS()
		if obfs, ok := ob["obfs"].(map[string]any); ok {
			if t := strField(obfs, "type"); t != "" {
				q.Set("obfs", t)
			}
			if p := strField(obfs, "password"); p != "" {
				q.Set("obfs-password", p)
			}
		}
		u = &url.URL{Scheme: "hysteria2", User: url.User(password), Host: host}
	case "anytls":
		setTLS()
		u = &url.URL{Scheme: "anytls", User: url.User(password), Host: host}
	case "vless":
		if sni != "" {
			q.Set("sni", sni)
		}
		if flow := strField(ob, "flow"); flow != "" {
			q.Set("flow", flow)
		}
		if reality, ok := tls["reality"].(map[string]any); ok {
			q.Set("security", "reality")
			if pk := strField(reality, "public_key"); pk != "" {
				q.Set("pbk", pk)
			}
			if sid := strField(reality, "short_id"); sid != "" {
				q.Set("sid", sid)
			}
		} else if tls != nil {
			q.Set("security", "tls")
		}
		if utls, ok := tls["utls"].(map[string]any); ok {
			if fp := strField(utls, "fingerprint"); fp != "" {
				q.Set("fp", fp)
			}
		}
		u = &url.URL{Scheme: "vless", User: url.User(strField(ob, "uuid")), Host: host}
	case "trojan":
		setTLS()
		transport()
		u = &url.URL{Scheme: "trojan", User: url.User(password), Host: host}
	case "shadowsocks":
		method := strField(ob, "method")
		if method == "" {
			method = "aes-256-gcm"
		}
		u = &url.URL{Scheme: "ss", User: url.UserPassword(method, password), Host: host}
	case "http":
		setTLS()
		if p := strField(ob, "path"); p != "" {
			q.Set("path", p)
		}
		scheme := "http"
		if tls != nil {
			scheme = "https"
		}
		u = &url.URL{Scheme: scheme, Host: host}
		if user := strField(ob, "username"); user != "" {
			u.User = url.UserPassword(user, password)
		}
	case "socks":
		u = &url.URL{Scheme: "socks5", Host: host}
		if user := strField(ob, "username"); user != "" {
			u.User = url.UserPassword(user, password)
		}
	case "hysteria":
		setTLS()
		if auth := strField(ob, "auth_str"); auth != "" {
			q.Set("auth", auth)
		}
		if obfs := strField(ob, "obfs"); obfs != "" {
			q.Set("obfs", obfs)
		}
		if up, ok := ob["up_mbps"].(float64); ok && up > 0 {
			q.Set("upmbps", strconv.Itoa(int(up)))
		}
		if down, ok := ob["down_mbps"].(float64); ok && down > 0 {
			q.Set("downmbps", strconv.Itoa(int(down)))
		}
		u = &url.URL{Scheme: "hysteria", Host: host}
	case "vmess":
		if sni != "" {
			q.Set("sni", sni)
		}
		if insecure {
			q.Set("insecure", "1")
		}
		if sec := strField(ob, "security"); sec != "" {
			q.Set("security", sec)
		}
		if aid, ok := ob["alter_id"].(float64); ok && aid > 0 {
			q.Set("alterId", strconv.Itoa(int(aid)))
		}
		if tls != nil {
			q.Set("tls", "1")
		}
		transport()
		u = &url.URL{Scheme: "vmess", User: url.User(strField(ob, "uuid")), Host: host}
	case "tuic":
		setTLS()
		if c := strField(ob, "congestion_control"); c != "" {
			q.Set("congestion_control", c)
		}
		if m := strField(ob, "udp_relay_mode"); m != "" {
			q.Set("udp_relay_mode", m)
		}
		u = &url.URL{Scheme: "tuic", Host: host}
		if uuid := strField(ob, "uuid"); uuid != "" {
			u.User = url.UserPassword(uuid, password)
		}
	default:
		return ""
	}
	u.RawQuery = q.Encode()
	u.Fragment = tag
	return u.String()
}
