package core

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConvertClashYAML converts a Clash/mihomo YAML config (the format
// Stash and Clash-Client import) into a mao profile JSON. Supported
// proxies: hysteria2, anytls, vless (Reality/TLS, tcp). Other proxy
// types are listed in the profile's "skipped" field instead of
// silently vanishing. Groups select/url-test/fallback, rules
// DOMAIN, IP-CIDR, DST-PORT, RULE-SET, GEOSITE, GEOIP, MATCH and
// rule-providers with http URLs are carried over.
func ConvertClashYAML(text string) (string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return "", fmt.Errorf("clash yaml: %w", err)
	}
	if doc == nil {
		return "", fmt.Errorf("clash yaml: empty document")
	}
	prof := Profile{Name: "clash", Mode: "rule", Final: "Proxy",
		DNS:         ProfileDNS{FakeIP: true, Remote: "1.1.1.1", Local: "223.5.5.5", CNDirect: true},
		RuleSetURLs: map[string]string{}}
	if m, ok := doc["mode"].(string); ok {
		switch strings.ToLower(m) {
		case "global":
			prof.Mode = "global"
		case "direct":
			prof.Mode = "direct"
		}
	}
	if dns, ok := doc["dns"].(map[string]any); ok {
		if em, _ := dns["enhanced-mode"].(string); em != "" {
			prof.DNS.FakeIP = em == "fake-ip"
		}
		if ns, ok := dns["nameserver"].([]any); ok && len(ns) > 0 {
			if s, ok := ns[0].(string); ok && !strings.Contains(s, "://") {
				prof.DNS.Local = s
			}
		}
	}
	// Proxies -> share links.
	nodeTags := []string{}
	for _, item := range listOf(doc["proxies"]) {
		p, ok := item.(map[string]any)
		if !ok {
			continue
		}
		link, name, err := clashProxyLink(p)
		if err != nil {
			prof.Skipped = append(prof.Skipped, name+" ("+err.Error()+")")
			continue
		}
		prof.Nodes = append(prof.Nodes, link)
		nodeTags = append(nodeTags, name)
	}
	if len(prof.Nodes) == 0 {
		return "", fmt.Errorf("clash yaml: no supported proxies (hysteria2/anytls/vless); skipped: %s", strings.Join(prof.Skipped, ", "))
	}
	known := map[string]bool{"direct": true, "block": true}
	for _, t := range nodeTags {
		known[t] = true
	}
	// First pass: group names so members can reference later groups.
	groupNames := map[string]bool{}
	for _, item := range listOf(doc["proxy-groups"]) {
		if g, ok := item.(map[string]any); ok {
			if n, _ := g["name"].(string); n != "" {
				groupNames[n] = true
				known[n] = true
			}
		}
	}
	mapOut := func(s string) (string, bool) {
		switch s {
		case "DIRECT":
			return "direct", true
		case "REJECT", "REJECT-DROP":
			return "block", true
		}
		return s, known[s]
	}
	for _, item := range listOf(doc["proxy-groups"]) {
		g, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := g["name"].(string)
		if name == "" {
			continue
		}
		typ, _ := g["type"].(string)
		gtype := "selector"
		if typ == "url-test" || typ == "fallback" || typ == "load-balance" {
			gtype = "urltest"
		}
		var members []string
		seenM := map[string]bool{}
		add := func(s string) {
			if o, ok := mapOut(s); ok && o != name && !seenM[o] {
				seenM[o] = true
				members = append(members, o)
			}
		}
		for _, m := range listOf(g["proxies"]) {
			if s, ok := m.(string); ok {
				add(s)
			}
		}
		includeAll, _ := g["include-all"].(bool)
		_, hasUse := g["use"]
		if includeAll || hasUse || len(members) == 0 {
			filter, _ := g["filter"].(string)
			var re *regexp.Regexp
			if filter != "" {
				re, _ = regexp.Compile(filter)
			}
			for _, t := range nodeTags {
				if re == nil || re.MatchString(t) {
					add(t)
				}
			}
		}
		if len(members) == 0 {
			delete(known, name)
			prof.Skipped = append(prof.Skipped, "group "+name+" (no members)")
			continue
		}
		grp := ProfileGroup{Tag: name, Type: gtype, Outbounds: members}
		if gtype == "selector" {
			grp.DefaultTag = members[0]
		} else {
			grp.URL, _ = g["url"].(string)
			if iv, ok := g["interval"].(int); ok && iv > 0 {
				grp.Interval = strconv.Itoa(iv) + "s"
			}
		}
		prof.Groups = append(prof.Groups, grp)
	}
	if len(prof.Groups) == 0 {
		prof.Groups = []ProfileGroup{{Tag: "Proxy", Type: "selector",
			Outbounds: append(append([]string{}, nodeTags...), "direct"), DefaultTag: nodeTags[0]}}
		known["Proxy"] = true
	}
	if !known[prof.Final] {
		prof.Final = prof.Groups[0].Tag
	}
	// Rule providers: keep http URLs as remote rule sets.
	providers := map[string]string{}
	if rp, ok := doc["rule-providers"].(map[string]any); ok {
		for name, v := range rp {
			if m, ok := v.(map[string]any); ok {
				if u, _ := m["url"].(string); u != "" {
					providers[name] = u
				}
			}
		}
	}
	if pp, ok := doc["proxy-providers"].(map[string]any); ok {
		for name, v := range pp {
			if m, ok := v.(map[string]any); ok {
				if u, _ := m["url"].(string); u != "" {
					prof.Subscriptions = append(prof.Subscriptions, name+"="+u)
				}
			}
		}
	}
	// Rules.
	for _, item := range listOf(doc["rules"]) {
		line, ok := item.(string)
		if !ok {
			continue
		}
		parts := strings.Split(line, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if len(parts) < 2 {
			continue
		}
		kind := strings.ToUpper(parts[0])
		if kind == "MATCH" || kind == "FINAL" {
			if o, ok := mapOut(parts[1]); ok {
				prof.Final = o
			}
			continue
		}
		if len(parts) < 3 {
			continue
		}
		out, ok := mapOut(parts[2])
		if !ok {
			continue
		}
		value := parts[1]
		rule := ProfileRule{Outbound: out}
		switch kind {
		case "DOMAIN":
			rule.Domain = []string{value}
		case "DOMAIN-SUFFIX":
			rule.DomainSuffix = []string{strings.TrimPrefix(value, "+.")}
		case "DOMAIN-KEYWORD":
			rule.DomainKeyword = []string{value}
		case "DOMAIN-WILDCARD":
			rule.DomainKeyword = []string{strings.Trim(value, "*.")}
		case "IP-CIDR", "IP-CIDR6":
			rule.IPCIDR = []string{value}
		case "DST-PORT", "SRC-PORT":
			if p, err := strconv.Atoi(value); err == nil {
				rule.Port = []int{p}
			}
		case "GEOSITE":
			rule.Geosite = strings.ToLower(value)
		case "GEOIP":
			rule.GeoIP = strings.ToLower(value)
		case "RULE-SET":
			tag := sanitizeTag(value)
			if u, ok := providers[value]; ok {
				prof.RuleSetURLs[tag] = u
				rule.RuleSet = []string{tag}
			} else if strings.HasPrefix(value, "geosite-") {
				rule.Geosite = strings.TrimPrefix(value, "geosite-")
			} else if strings.HasPrefix(value, "geoip-") {
				rule.GeoIP = strings.TrimPrefix(value, "geoip-")
			} else {
				continue
			}
		default:
			continue
		}
		prof.Rules = append(prof.Rules, rule)
	}
	if len(prof.RuleSetURLs) == 0 {
		prof.RuleSetURLs = nil
	}
	b, err := json.MarshalIndent(prof, "", "  ")
	return string(b), err
}

func listOf(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func sanitizeTag(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return b.String()
}

func clashProxyLink(p map[string]any) (string, string, error) {
	name, _ := p["name"].(string)
	typ, _ := p["type"].(string)
	server, _ := p["server"].(string)
	port := 443
	switch v := p["port"].(type) {
	case int:
		port = v
	case string:
		port, _ = strconv.Atoi(v)
	}
	if name == "" {
		name = server
	}
	if server == "" {
		return "", name, fmt.Errorf("no server")
	}
	q := url.Values{}
	sni, _ := p["sni"].(string)
	if sni == "" {
		sni, _ = p["servername"].(string)
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	if skip, _ := p["skip-cert-verify"].(bool); skip {
		q.Set("insecure", "1")
	}
	if alpn := listOf(p["alpn"]); len(alpn) > 0 {
		var parts []string
		for _, a := range alpn {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
		q.Set("alpn", strings.Join(parts, ","))
	}
	host := server
	if strings.Contains(server, ":") && !strings.HasPrefix(server, "[") {
		host = "[" + server + "]"
	}
	frag := "#" + url.PathEscape(name)
	switch typ {
	case "hysteria2", "hy2":
		pw, _ := p["password"].(string)
		if obfs, _ := p["obfs"].(string); obfs != "" {
			q.Set("obfs", obfs)
			if op, _ := p["obfs-password"].(string); op != "" {
				q.Set("obfs-password", op)
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s%s", url.PathEscape(pw), host, port, q.Encode(), frag), name, nil
	case "anytls":
		pw, _ := p["password"].(string)
		return fmt.Sprintf("anytls://%s@%s:%d?%s%s", url.PathEscape(pw), host, port, q.Encode(), frag), name, nil
	case "vless":
		uuid, _ := p["uuid"].(string)
		if uuid == "" {
			return "", name, fmt.Errorf("vless no uuid")
		}
		if flow, _ := p["flow"].(string); flow != "" {
			q.Set("flow", flow)
		}
		if fp, _ := p["client-fingerprint"].(string); fp != "" {
			q.Set("fp", fp)
		}
		if ro, ok := p["reality-opts"].(map[string]any); ok {
			q.Set("security", "reality")
			if pk, _ := ro["public-key"].(string); pk != "" {
				q.Set("pbk", pk)
			}
			if sid, _ := ro["short-id"].(string); sid != "" {
				q.Set("sid", sid)
			}
		} else if tlsOn, _ := p["tls"].(bool); tlsOn {
			q.Set("security", "tls")
		}
		if netw, _ := p["network"].(string); netw != "" && netw != "tcp" {
			return "", name, fmt.Errorf("vless transport %s unsupported", netw)
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s%s", uuid, host, port, q.Encode(), frag), name, nil
	}
	return "", name, fmt.Errorf("type %s unsupported", typ)
}
