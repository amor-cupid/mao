package core

import (
	"encoding/base64"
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
// proxies: the full Mihomo set the link form can carry (hy2,
// anytls, vless, vmess, trojan, ss, snell, tuic, hysteria, http,
// socks5, direct, reject, tsubasa). Mihomo-only types without a
// link form (ssr, wireguard, ssh, mieru) stay in the YAML for the
// native engine and are listed in the profile's "skipped" field
// instead of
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
	if v, _ := doc["log-level"].(string); v != "" {
		prof.LogLevel = v
	}
	if v, ok := doc["mixed-port"].(int); ok {
		prof.MixedPort = v
	} else if v, ok := doc["port"].(int); ok {
		prof.MixedPort = v
	}
	if v, _ := doc["external-controller"].(string); v != "" {
		prof.ExternalController = v
	}
	if v, _ := doc["secret"].(string); v != "" {
		prof.Secret = v
	}
	if v, ok := doc["ipv6"].(bool); ok {
		prof.IPv6 = &v
	}
	if v, ok := doc["reject-aaaa"].(bool); ok {
		prof.RejectAAAA = &v
	}
	if v, ok := doc["happy-eyeballs"].(bool); ok {
		prof.HappyEyeballs = &v
	}
	if sn, ok := doc["sniffer"].(map[string]any); ok {
		if v, ok := sn["enable"].(bool); ok {
			prof.Sniffer = &v
		}
	}
	if tun, ok := doc["tun"].(map[string]any); ok {
		if v, ok := tun["enable"].(bool); ok {
			prof.Tun.Enable = &v
		}
		if v, ok := tun["mtu"].(int); ok {
			prof.Tun.MTU = v
		}
		if v, _ := tun["stack"].(string); v != "" {
			prof.Tun.Stack = strings.ToLower(v)
		}
		if v, ok := tun["auto-route"].(bool); ok {
			prof.Tun.AutoRoute = &v
		}
		if v, ok := tun["strict-route"].(bool); ok {
			prof.Tun.StrictRoute = &v
		}
	}
	if hosts, ok := doc["hosts"].(map[string]any); ok {
		prof.Hosts = map[string][]string{}
		for domain, v := range hosts {
			switch t := v.(type) {
			case string:
				prof.Hosts[domain] = []string{t}
			case []any:
				prof.Hosts[domain] = stringList(t)
			}
		}
		if len(prof.Hosts) == 0 {
			prof.Hosts = nil
		}
	}
	if dns, ok := doc["dns"].(map[string]any); ok {
		if v, ok := dns["enable"].(bool); ok {
			prof.DNS.Enable = &v
		}
		if em, _ := dns["enhanced-mode"].(string); em != "" {
			prof.DNS.EnhancedMode = strings.ToLower(em)
			prof.DNS.FakeIP = prof.DNS.EnhancedMode == "fake-ip"
		}
		if v, _ := dns["listen"].(string); v != "" {
			prof.DNS.Listen = v
		}
		if v, ok := dns["ipv6"].(bool); ok {
			prof.DNS.IPv6 = &v
		}
		if v, ok := dns["use-hosts"].(bool); ok {
			prof.DNS.UseHosts = &v
		}
		if v, ok := dns["use-system-hosts"].(bool); ok {
			prof.DNS.UseSystemHosts = &v
		}
		if v, ok := dns["skip-cert-verify"].(bool); ok {
			prof.DNS.SkipCertVerify = &v
		}
		if v, _ := dns["user-agent"].(string); v != "" {
			prof.DNS.UserAgent = v
		}
		if v, ok := dns["respect-rules"].(bool); ok {
			prof.DNS.RespectRules = v
		}
		if v, _ := dns["fake-ip-range"].(string); v != "" {
			prof.DNS.FakeIPRange = v
		}
		if v, _ := dns["fake-ip-range6"].(string); v != "" {
			prof.DNS.FakeIPRange6 = v
		}
		if v, _ := dns["fake-ip-filter-mode"].(string); v != "" {
			prof.DNS.FakeIPFilterMode = strings.ToLower(v)
		}
		prof.DNS.FakeIPFilter = stringList(dns["fake-ip-filter"])
		prof.DNS.DefaultNS = stringList(dns["default-nameserver"])
		prof.DNS.Nameserver = stringList(dns["nameserver"])
		prof.DNS.Fallback = stringList(dns["fallback"])
		prof.DNS.ProxyServerNS = stringList(dns["proxy-server-nameserver"])
		prof.DNS.DirectNS = stringList(dns["direct-nameserver"])
		if v, ok := dns["direct-nameserver-follow-policy"].(bool); ok {
			prof.DNS.DirectNSFollow = v
		}
		if ff, ok := dns["fallback-filter"].(map[string]any); ok {
			filter := &FallbackFilter{
				IPCIDR: stringList(ff["ipcidr"]),
				Domain: stringList(ff["domain"]),
			}
			if v, ok := ff["geoip"].(bool); ok {
				filter.GeoIP = &v
			}
			if v, _ := ff["geoip-code"].(string); v != "" {
				filter.GeoIPCode = v
			}
			prof.DNS.FallbackFilter = filter
		}
		if pol, ok := dns["nameserver-policy"].(map[string]any); ok {
			prof.DNS.NameserverPolicy = NameserverPolicy{}
			for k, v := range pol {
				switch t := v.(type) {
				case string:
					prof.DNS.NameserverPolicy[k] = []string{t}
				case []any:
					prof.DNS.NameserverPolicy[k] = stringList(t)
				}
			}
		}
		// Keep the simple Remote/Local pair in sync for the UI
		// summary: first plain-IP nameserver is local, first https
		// fallback/nameserver host is remote.
		for _, ns := range prof.DNS.Nameserver {
			if !strings.Contains(ns, "://") {
				prof.DNS.Local = strings.Split(ns, "#")[0]
				break
			}
		}
		for _, ns := range append(append([]string{}, prof.DNS.Fallback...), prof.DNS.Nameserver...) {
			if strings.HasPrefix(ns, "https://") {
				if u, err := url.Parse(strings.Split(ns, "#")[0]); err == nil && u.Hostname() != "" {
					prof.DNS.Remote = u.Hostname()
					break
				}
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
		meta := NodeMeta{}
		meta.DialerProxy, _ = p["dialer-proxy"].(string)
		meta.InterfaceName, _ = p["interface-name"].(string)
		meta.Remark, _ = p["remark"].(string)
		meta.DelayTestURL, _ = p["delay-test-url"].(string)
		if meta != (NodeMeta{}) {
			if prof.NodeMeta == nil {
				prof.NodeMeta = map[string]NodeMeta{}
			}
			prof.NodeMeta[name] = meta
		}
	}
	_, hasProviders := doc["proxy-providers"].(map[string]any)
	if len(prof.Nodes) == 0 && !hasProviders && len(listOf(doc["proxies"])) == 0 {
		return "", fmt.Errorf("clash yaml: no supported proxies; skipped: %s", strings.Join(prof.Skipped, ", "))
	}
	known := map[string]bool{"direct": true, "block": true}
	for _, t := range nodeTags {
		known[t] = true
	}
	// Mihomo-only nodes (snell/encryption/unknown types) stay
	// group members offline; the kernel dials them from YAML.
	for _, skipped := range prof.Skipped {
		if name, _, ok := strings.Cut(skipped, " ("); ok && name != "" {
			known[name] = true
		}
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
		includeAllProxies, _ := g["include-all-proxies"].(bool)
		includeAllProviders, _ := g["include-all-providers"].(bool)
		use := stringList(g["use"])
		filter, _ := g["filter"].(string)
		excludeFilter, _ := g["exclude-filter"].(string)
		if includeAll || includeAllProxies || (len(members) == 0 && len(use) == 0 && !includeAllProviders) {
			for _, t := range nodeTags {
				if matchGroupFilter(filter, excludeFilter, t) {
					add(t)
				}
			}
		}
		keepForProviders := includeAll || includeAllProviders || (hasProviders && filter != "")
		if len(members) == 0 && len(use) == 0 && !keepForProviders {
			delete(known, name)
			prof.Skipped = append(prof.Skipped, "group "+name+" (no members)")
			continue
		}
		grp := ProfileGroup{Tag: name, Type: gtype, Outbounds: members, Use: use,
			Filter: filter, ExcludeFilter: excludeFilter,
			IncludeAll: includeAll || includeAllProxies || includeAllProviders}
		if gtype == "selector" && len(members) > 0 {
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
		def := "direct"
		if len(nodeTags) > 0 {
			def = nodeTags[0]
		}
		prof.Groups = []ProfileGroup{{Tag: "Proxy", Type: "selector",
			Outbounds: append(append([]string{}, nodeTags...), "direct"), DefaultTag: def}}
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
					interval := 3600
					if iv, ok := m["interval"].(int); ok && iv > 0 {
						interval = iv
					}
					filter, _ := m["filter"].(string)
					exclude, _ := m["exclude-filter"].(string)
					fingerprint := ""
					if ov, ok := m["override"].(map[string]any); ok {
						fingerprint, _ = ov["client-fingerprint"].(string)
					}
					enc := func(x string) string {
						return base64.RawURLEncoding.EncodeToString([]byte(x))
					}
					prof.Subscriptions = append(prof.Subscriptions,
						fmt.Sprintf("%s=%s|%d|%s|%s|%s", name, u, interval,
							enc(filter), enc(exclude), enc(fingerprint)))
				}
			}
		}
	}
	// Rules. Exact duplicates collapse (first wins): configs in
	// the wild repeat GEOSITE,CN,DIRECT style lines, and the rule
	// list must not show them twice.
	seenRuleLines := map[string]bool{}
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
		lineKey := strings.ToLower(strings.Join(parts, ","))
		if seenRuleLines[lineKey] {
			continue
		}
		seenRuleLines[lineKey] = true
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
		case "DOMAIN-REGEX":
			rule.DomainRegex = []string{value}
		case "NETWORK":
			rule.Network = strings.ToLower(value)
		case "PROCESS-NAME":
			rule.ProcessName = []string{value}
			noteProcessRule(&prof)
		case "PROCESS-PATH":
			rule.ProcessPath = []string{value}
			noteProcessRule(&prof)
		case "UID":
			if uid, err := strconv.Atoi(value); err == nil {
				rule.UID = []int{uid}
			}
			noteProcessRule(&prof)
		case "DOMAIN-WILDCARD":
			rule.DomainKeyword = []string{strings.Trim(value, "*.")}
		case "IP-CIDR", "IP-CIDR6":
			rule.IPCIDR = []string{value}
		case "DST-PORT", "SRC-PORT":
			if p, err := strconv.Atoi(value); err == nil {
				rule.Port = []int{p}
			}
		case "GEOSITE":
			// GEOSITE,CN,DIRECT is the built-in cn_direct default;
			// carrying it as a rule too would duplicate on every
			// YAML round-trip.
			if strings.EqualFold(value, "cn") && out == "direct" {
				continue
			}
			rule.Geosite = strings.ToLower(value)
		case "GEOIP":
			if strings.EqualFold(value, "cn") && out == "direct" {
				continue
			}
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
			prof.Skipped = append(prof.Skipped, "rule "+line)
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

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func clashProxyLink(p map[string]any) (string, string, error) {
	name := scalarString(p["name"])
	typ := strings.ToLower(scalarString(p["type"]))
	server := scalarString(p["server"])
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
	if server == "" && typ != "direct" && typ != "reject" {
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
	case "tsubasa":
		// mao's second kernel as a first-class Clash proxy:
		//   - {name: tsu-1, type: tsubasa, server: 192.0.2.1,
		//      port: 15300, password: xxx, obfs: tls}
		// or url: tsubasa://... verbatim. Selecting it in a group
		// switches the extension to the tsubasa engine.
		if u, _ := p["url"].(string); strings.HasPrefix(u, "tsubasa://") {
			return sanitizeTsubasaLink(u), name, nil
		}
		pw, _ := p["password"].(string)
		if pw == "" {
			return "", name, fmt.Errorf("tsubasa no password")
		}
		if obfs, _ := p["obfs"].(string); obfs != "" {
			q.Set("obfs", obfs)
		}
		if tr, _ := p["transport"].(string); tr != "" &&
			!strings.HasPrefix(strings.ToLower(tr), "faketcp") {
			// faketcp is Linux/Windows only; iOS would hang
			// in connecting. Drop it, keep UDP+obfs.
			q.Set("transport", tr)
		}
		if ip, _ := p["ip"].(string); ip != "" {
			q.Set("ip", ip)
		}
		if look, _ := p["look"].(string); look != "" {
			q.Set("look", strings.ToLower(strings.TrimSpace(look)))
		}
		if sni != "" {
			q.Set("sni", sni)
		} else if ln, _ := p["look-name"].(string); ln != "" {
			q.Set("sni", ln)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("tsubasa://%s@%s:%d%s%s", url.PathEscape(pw), host, port, qs, frag), name, nil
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
		if enc, _ := p["encryption"].(string); enc != "" && enc != "none" {
			// Mihomo dials vless encryption (mlkem) natively
			// from YAML; keep the node visible offline via
			// the link, sing-box fallback cannot dial it.
			q.Set("encryption", enc)
		}
		if netw, _ := p["network"].(string); netw != "" && netw != "tcp" {
			switch strings.ToLower(netw) {
			case "ws", "websocket", "grpc", "httpupgrade":
				q.Set("type", strings.ToLower(netw))
				if ws, ok := p["ws-opts"].(map[string]any); ok {
					if path, _ := ws["path"].(string); path != "" {
						q.Set("path", path)
					}
					if headers, ok := ws["headers"].(map[string]any); ok {
						for k, v := range headers {
							if strings.EqualFold(k, "host") {
								if h := scalarString(v); h != "" {
									q.Set("host", h)
								}
							}
						}
					}
				}
				if grpc, ok := p["grpc-opts"].(map[string]any); ok {
					if svc, _ := grpc["grpc-service-name"].(string); svc != "" {
						q.Set("path", svc)
					}
				}
				if hu, ok := p["httpupgrade-opts"].(map[string]any); ok {
					if path, _ := hu["path"].(string); path != "" {
						q.Set("path", path)
					}
					if h, _ := hu["host"].(string); h != "" {
						q.Set("host", h)
					}
				}
			default:
				return "", name, fmt.Errorf("vless transport %s unsupported", netw)
			}
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s%s", uuid, host, port, q.Encode(), frag), name, nil
	case "snell":
		psk, _ := p["psk"].(string)
		if v, _ := strconv.Atoi(scalarString(p["version"])); v > 0 {
			q.Set("version", strconv.Itoa(v))
		}
		if oo, ok := p["obfs-opts"].(map[string]any); ok {
			if mode, _ := oo["mode"].(string); mode != "" {
				q.Set("obfs", mode)
			}
			if host, _ := oo["host"].(string); host != "" {
				q.Set("obfs-host", host)
			}
		}
		return fmt.Sprintf("snell://%s@%s:%d?%s%s", url.PathEscape(psk), host, port, q.Encode(), frag), name, nil
	case "direct":
		return "direct://direct" + frag, name, nil
	case "reject":
		return "reject://reject" + frag, name, nil
	case "http", "https":
		user, _ := p["username"].(string)
		pw, _ := p["password"].(string)
		scheme := "http"
		if typ == "https" {
			scheme = "https"
		}
		if tlsOn, _ := p["tls"].(bool); tlsOn {
			q.Set("tls", "1")
		}
		auth := ""
		if user != "" {
			auth = url.PathEscape(user) + ":" + url.PathEscape(pw) + "@"
		}
		return fmt.Sprintf("%s://%s%s:%d?%s%s", scheme, auth, host, port, q.Encode(), frag), name, nil
	case "socks5", "socks":
		user, _ := p["username"].(string)
		pw, _ := p["password"].(string)
		auth := ""
		if user != "" {
			auth = url.PathEscape(user) + ":" + url.PathEscape(pw) + "@"
		}
		return fmt.Sprintf("socks5://%s%s:%d%s", auth, host, port, frag), name, nil
	case "ss", "shadowsocks":
		cipher, _ := p["cipher"].(string)
		pw, _ := p["password"].(string)
		q.Set("method", cipher)
		return fmt.Sprintf("ss://%s:%s@%s:%d?%s%s",
			url.PathEscape(cipher), url.PathEscape(pw), host, port, q.Encode(), frag), name, nil
	case "trojan":
		pw, _ := p["password"].(string)
		if netw, _ := p["network"].(string); netw != "" {
			q.Set("type", netw)
			if ws, ok := p["ws-opts"].(map[string]any); ok {
				if path, _ := ws["path"].(string); path != "" {
					q.Set("path", path)
				}
				if headers, ok := ws["headers"].(map[string]any); ok {
					if h, _ := headers["Host"].(string); h != "" {
						q.Set("host", h)
					}
				}
			}
			if grpc, ok := p["grpc-opts"].(map[string]any); ok {
				if svc, _ := grpc["grpc-service-name"].(string); svc != "" {
					q.Set("path", svc)
				}
			}
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s%s", url.PathEscape(pw), host, port, q.Encode(), frag), name, nil
	case "hysteria":
		if auth, _ := p["auth-str"].(string); auth != "" {
			q.Set("auth", auth)
		}
		if v, ok := p["up"].(int); ok {
			q.Set("upmbps", strconv.Itoa(v))
		}
		if v, ok := p["down"].(int); ok {
			q.Set("downmbps", strconv.Itoa(v))
		}
		if obfs, _ := p["obfs"].(string); obfs != "" {
			q.Set("obfs", obfs)
		}
		return fmt.Sprintf("hysteria://%s:%d?%s%s", host, port, q.Encode(), frag), name, nil
	case "vmess":
		uuid, _ := p["uuid"].(string)
		if uuid == "" {
			return "", name, fmt.Errorf("vmess no uuid")
		}
		if cipher, _ := p["cipher"].(string); cipher != "" {
			q.Set("security", cipher)
		}
		if aid, ok := p["alterId"].(int); ok && aid > 0 {
			q.Set("alterId", strconv.Itoa(aid))
		}
		if netw, _ := p["network"].(string); netw != "" && netw != "tcp" {
			q.Set("type", netw)
			if ws, ok := p["ws-opts"].(map[string]any); ok {
				if path, _ := ws["path"].(string); path != "" {
					q.Set("path", path)
				}
				if headers, ok := ws["headers"].(map[string]any); ok {
					if h, _ := headers["Host"].(string); h != "" {
						q.Set("host", h)
					}
				}
			}
			if grpc, ok := p["grpc-opts"].(map[string]any); ok {
				if svc, _ := grpc["grpc-service-name"].(string); svc != "" {
					q.Set("path", svc)
				}
			}
		}
		if tlsOn, _ := p["tls"].(bool); tlsOn {
			q.Set("tls", "1")
		}
		return fmt.Sprintf("vmess://%s@%s:%d?%s%s", uuid, host, port, q.Encode(), frag), name, nil
	case "tuic":
		uuid, _ := p["uuid"].(string)
		pw, _ := p["password"].(string)
		if cc, _ := p["congestion-controller"].(string); cc != "" {
			q.Set("congestion_control", cc)
		}
		if mode, _ := p["udp-relay-mode"].(string); mode != "" {
			q.Set("udp_relay_mode", mode)
		}
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s%s",
			url.PathEscape(uuid), url.PathEscape(pw), host, port, q.Encode(), frag), name, nil
	}
	return "", name, fmt.Errorf("type %s unsupported", typ)
}

func stringList(v any) []string {
	var out []string
	for _, item := range listOf(v) {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// --- profile JSON -> Clash YAML (YAML is the user-facing format) ---

type clashProxyOut struct {
	Name              string            `yaml:"name"`
	Type              string            `yaml:"type"`
	Server            string            `yaml:"server,omitempty"`
	Port              int               `yaml:"port,omitempty"`
	Password          string            `yaml:"password,omitempty"`
	PSK               string            `yaml:"psk,omitempty"`
	Version           int               `yaml:"version,omitempty"`
	ObfsOpts          map[string]any    `yaml:"obfs-opts,omitempty"`
	UUID              string            `yaml:"uuid,omitempty"`
	Flow              string            `yaml:"flow,omitempty"`
	TLS               bool              `yaml:"tls,omitempty"`
	SNI               string            `yaml:"sni,omitempty"`
	ServerName        string            `yaml:"servername,omitempty"`
	SkipCertVerify    bool              `yaml:"skip-cert-verify,omitempty"`
	ALPN              []string          `yaml:"alpn,omitempty"`
	Obfs              string            `yaml:"obfs,omitempty"`
	ObfsPassword      string            `yaml:"obfs-password,omitempty"`
	ClientFingerprint string            `yaml:"client-fingerprint,omitempty"`
	RealityOpts       map[string]string `yaml:"reality-opts,omitempty"`
	Username          string            `yaml:"username,omitempty"`
	Cipher            string            `yaml:"cipher,omitempty"`
	AlterID           int               `yaml:"alterId,omitempty"`
	Network           string            `yaml:"network,omitempty"`
	WSOpts            map[string]any    `yaml:"ws-opts,omitempty"`
	GRPCOpts          map[string]any    `yaml:"grpc-opts,omitempty"`
	AuthStr           string            `yaml:"auth-str,omitempty"`
	Up                int               `yaml:"up,omitempty"`
	Down              int               `yaml:"down,omitempty"`
	Congestion        string            `yaml:"congestion-controller,omitempty"`
	UDPRelayMode      string            `yaml:"udp-relay-mode,omitempty"`
	DialerProxy       string            `yaml:"dialer-proxy,omitempty"`
	InterfaceName     string            `yaml:"interface-name,omitempty"`
	Remark            string            `yaml:"remark,omitempty"`
	DelayTestURL      string            `yaml:"delay-test-url,omitempty"`
}

type clashGroupOut struct {
	Name          string   `yaml:"name"`
	Type          string   `yaml:"type"`
	Proxies       []string `yaml:"proxies,omitempty"`
	Use           []string `yaml:"use,omitempty"`
	IncludeAll    bool     `yaml:"include-all,omitempty"`
	Filter        string   `yaml:"filter,omitempty"`
	ExcludeFilter string   `yaml:"exclude-filter,omitempty"`
	URL           string   `yaml:"url,omitempty"`
	Interval      int      `yaml:"interval,omitempty"`
}

type clashDNSOut struct {
	Enable           bool                `yaml:"enable"`
	Listen           string              `yaml:"listen,omitempty"`
	IPv6             *bool               `yaml:"ipv6,omitempty"`
	UseHosts         *bool               `yaml:"use-hosts,omitempty"`
	UseSystemHosts   *bool               `yaml:"use-system-hosts,omitempty"`
	RespectRules     bool                `yaml:"respect-rules,omitempty"`
	EnhancedMode     string              `yaml:"enhanced-mode"`
	FakeIPRange      string              `yaml:"fake-ip-range,omitempty"`
	FakeIPRange6     string              `yaml:"fake-ip-range6,omitempty"`
	FakeIPFilterMode string              `yaml:"fake-ip-filter-mode,omitempty"`
	FakeIPFilter     []string            `yaml:"fake-ip-filter,omitempty"`
	DefaultNS        []string            `yaml:"default-nameserver,omitempty"`
	Nameserver       []string            `yaml:"nameserver,omitempty"`
	Fallback         []string            `yaml:"fallback,omitempty"`
	FallbackFilter   *clashFallbackOut   `yaml:"fallback-filter,omitempty"`
	ProxyServerNS    []string            `yaml:"proxy-server-nameserver,omitempty"`
	DirectNS         []string            `yaml:"direct-nameserver,omitempty"`
	DirectNSFollow   bool                `yaml:"direct-nameserver-follow-policy,omitempty"`
	NameserverPolicy map[string][]string `yaml:"nameserver-policy,omitempty"`
	SkipCertVerify   *bool               `yaml:"skip-cert-verify,omitempty"`
	UserAgent        string              `yaml:"user-agent,omitempty"`
}

type clashFallbackOut struct {
	GeoIP     *bool    `yaml:"geoip,omitempty"`
	GeoIPCode string   `yaml:"geoip-code,omitempty"`
	IPCIDR    []string `yaml:"ipcidr,omitempty"`
	Domain    []string `yaml:"domain,omitempty"`
}

type clashDocOut struct {
	Mode               string                       `yaml:"mode"`
	LogLevel           string                       `yaml:"log-level,omitempty"`
	IPv6               *bool                        `yaml:"ipv6,omitempty"`
	RejectAAAA         *bool                        `yaml:"reject-aaaa,omitempty"`
	HappyEyeballs      *bool                        `yaml:"happy-eyeballs,omitempty"`
	MixedPort          int                          `yaml:"mixed-port,omitempty"`
	ExternalController string                       `yaml:"external-controller,omitempty"`
	Secret             string                       `yaml:"secret,omitempty"`
	DNS                clashDNSOut                  `yaml:"dns"`
	Hosts              map[string][]string          `yaml:"hosts,omitempty"`
	Tun                map[string]any               `yaml:"tun"`
	Sniffer            map[string]any               `yaml:"sniffer"`
	Proxies            []clashProxyOut              `yaml:"proxies"`
	ProxyGroups        []clashGroupOut              `yaml:"proxy-groups,omitempty"`
	RuleProviders      map[string]map[string]string `yaml:"rule-providers,omitempty"`
	ProxyProviders     map[string]map[string]string `yaml:"proxy-providers,omitempty"`
	Rules              []string                     `yaml:"rules,omitempty"`
}

// ProfileToClashYAML renders the internal profile JSON back as a
// Clash YAML document: the format the editor, config list and
// import/export all speak. JSON stays an internal conversion only.
func ProfileToClashYAML(profileJSON string) (string, error) {
	var prof Profile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return "", fmt.Errorf("profile is not valid JSON: %w", err)
	}
	doc := clashDocOut{Mode: prof.Mode, LogLevel: prof.LogLevel, IPv6: prof.IPv6,
		RejectAAAA: prof.RejectAAAA, HappyEyeballs: prof.HappyEyeballs,
		MixedPort: prof.MixedPort, ExternalController: prof.ExternalController,
		Secret: prof.Secret}
	if doc.Mode == "" {
		doc.Mode = "rule"
	}
	seen := map[string]bool{"direct": true, "block": true}
	for _, link := range prof.Nodes {
		n, err := ParseLink(strings.TrimSpace(link))
		if err != nil {
			continue
		}
		name := uniqueTag(n.Name, seen)
		px := clashProxyOut{Name: name, Type: n.Protocol, Server: n.Server,
			Port: n.Port, Password: n.Password, UUID: n.UUID, Flow: n.Flow,
			SNI: n.SNI, SkipCertVerify: n.Insecure, ALPN: n.ALPN,
			Obfs: n.Obfs, ObfsPassword: n.ObfsPassword,
			ClientFingerprint: n.Fingerprint}
		px.Username = n.Username
		px.Cipher = n.Method
		if n.Protocol == "vmess" {
			px.Cipher = n.Security
			px.AlterID = n.AlterID
		}
		if n.Transport != "" && n.Transport != "tcp" {
			px.Network = n.Transport
			if n.Transport == "ws" {
				px.WSOpts = map[string]any{"path": n.Path}
				if n.HostHeader != "" {
					px.WSOpts["headers"] = map[string]any{"Host": n.HostHeader}
				}
			}
			if n.Transport == "grpc" {
				px.GRPCOpts = map[string]any{"grpc-service-name": n.Path}
			}
		}
		switch n.Protocol {
		case "shadowsocks":
			px.Type = "ss"
		case "socks":
			px.Type = "socks5"
		case "hysteria":
			px.AuthStr = n.Auth
			px.Up = n.UpMbps
			px.Down = n.DownMbps
		case "tuic":
			px.Congestion = n.Congestion
			px.UDPRelayMode = n.UDPMode
		case "direct", "reject":
			px.Server = ""
			px.Port = 0
		case "snell":
			px.PSK = n.Password
			px.Password = ""
			px.Version = n.AlterID
			if n.Obfs != "" {
				px.ObfsOpts = map[string]any{"mode": n.Obfs}
				if n.HostHeader != "" {
					px.ObfsOpts["host"] = n.HostHeader
				}
				px.Obfs = ""
			}
		}
		if meta, ok := prof.NodeMeta[name]; ok {
			px.DialerProxy = meta.DialerProxy
			px.InterfaceName = meta.InterfaceName
			px.Remark = meta.Remark
			px.DelayTestURL = meta.DelayTestURL
		}
		if n.Protocol == "vless" {
			px.ServerName = n.SNI
			px.SNI = ""
			if n.PublicKey != "" {
				px.TLS = true
				px.RealityOpts = map[string]string{
					"public-key": n.PublicKey, "short-id": n.ShortID}
			}
		}
		doc.Proxies = append(doc.Proxies, px)
	}
	mapBack := func(s string) string {
		switch s {
		case "direct":
			return "DIRECT"
		case "block":
			return "REJECT"
		}
		return s
	}
	for _, g := range prof.Groups {
		typ := "select"
		if g.Type == "urltest" {
			typ = "url-test"
		}
		var members []string
		for _, m := range g.Outbounds {
			members = append(members, mapBack(m))
		}
		grp := clashGroupOut{Name: g.Tag, Type: typ, Proxies: members, Use: g.Use,
			IncludeAll: g.IncludeAll, Filter: g.Filter, ExcludeFilter: g.ExcludeFilter, URL: g.URL}
		if g.Interval != "" {
			if secs, err := strconv.Atoi(strings.TrimSuffix(g.Interval, "s")); err == nil {
				grp.Interval = secs
			} else if mins, err := strconv.Atoi(strings.TrimSuffix(g.Interval, "m")); err == nil {
				grp.Interval = mins * 60
			}
		}
		doc.ProxyGroups = append(doc.ProxyGroups, grp)
	}
	enhanced := prof.DNS.EnhancedMode
	if enhanced == "" {
		enhanced = "redir-host"
		if prof.DNS.FakeIP {
			enhanced = "fake-ip"
		}
	}
	ns := prof.DNS.Nameserver
	if len(ns) == 0 && prof.DNS.Local != "" {
		ns = []string{"https://" + prof.DNS.Local + "/dns-query"}
	}
	fallback := prof.DNS.Fallback
	if len(fallback) == 0 && prof.DNS.Remote != "" {
		fallback = []string{"https://" + prof.DNS.Remote + "/dns-query"}
	}
	doc.DNS = clashDNSOut{Enable: true, Listen: prof.DNS.Listen,
		IPv6: prof.DNS.IPv6, UseHosts: prof.DNS.UseHosts,
		UseSystemHosts: prof.DNS.UseSystemHosts,
		RespectRules:   prof.DNS.RespectRules,
		EnhancedMode:   enhanced, FakeIPRange: prof.DNS.FakeIPRange,
		FakeIPRange6:     prof.DNS.FakeIPRange6,
		FakeIPFilterMode: prof.DNS.FakeIPFilterMode,
		FakeIPFilter:     prof.DNS.FakeIPFilter, DefaultNS: prof.DNS.DefaultNS,
		Nameserver: ns, Fallback: fallback,
		ProxyServerNS:    prof.DNS.ProxyServerNS,
		DirectNS:         prof.DNS.DirectNS,
		DirectNSFollow:   prof.DNS.DirectNSFollow,
		NameserverPolicy: prof.DNS.NameserverPolicy,
		SkipCertVerify:   prof.DNS.SkipCertVerify,
		UserAgent:        prof.DNS.UserAgent}
	if prof.DNS.FallbackFilter != nil {
		ff := prof.DNS.FallbackFilter
		doc.DNS.FallbackFilter = &clashFallbackOut{
			GeoIP: ff.GeoIP, GeoIPCode: ff.GeoIPCode,
			IPCIDR: ff.IPCIDR, Domain: ff.Domain}
	}
	if prof.DNS.Enable != nil {
		doc.DNS.Enable = *prof.DNS.Enable
	}
	doc.Hosts = prof.Hosts
	mtu := prof.Tun.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	stack := prof.Tun.Stack
	if stack == "" {
		stack = "gvisor"
	}
	doc.Tun = map[string]any{"enable": true, "stack": stack, "mtu": mtu,
		"auto-route": true, "strict-route": true}
	if prof.Tun.AutoRoute != nil {
		doc.Tun["auto-route"] = *prof.Tun.AutoRoute
	}
	if prof.Tun.StrictRoute != nil {
		doc.Tun["strict-route"] = *prof.Tun.StrictRoute
	}
	sniff := true
	if prof.Sniffer != nil {
		sniff = *prof.Sniffer
	}
	doc.Sniffer = map[string]any{"enable": sniff,
		"sniff": map[string]any{"HTTP": map[string]any{"ports": []int{80, 8080}},
			"TLS": map[string]any{"ports": []int{443, 8443}}}}
	if len(prof.RuleSetURLs) > 0 {
		doc.RuleProviders = map[string]map[string]string{}
		for tag, u := range prof.RuleSetURLs {
			doc.RuleProviders[tag] = map[string]string{
				"type": "http", "url": u, "behavior": "domain", "format": "mrs"}
		}
	}
	if len(prof.Subscriptions) > 0 {
		doc.ProxyProviders = map[string]map[string]string{}
		for _, sub := range prof.Subscriptions {
			if name, rest, ok := strings.Cut(sub, "="); ok {
				fields := strings.Split(rest, "|")
				u := fields[0]
				entry := map[string]string{"type": "http", "url": u}
				if len(fields) > 1 && fields[1] != "" {
					entry["interval"] = fields[1]
				}
				dec := func(i int) string {
					if len(fields) <= i {
						return ""
					}
					b, err := base64.RawURLEncoding.DecodeString(fields[i])
					if err != nil {
						return ""
					}
					return string(b)
				}
				if f := dec(2); f != "" {
					entry["filter"] = f
				}
				if f := dec(3); f != "" {
					entry["exclude-filter"] = f
				}
				doc.ProxyProviders[name] = entry
			}
		}
	}
	for _, r := range prof.Rules {
		out := mapBack(r.Outbound)
		for _, v := range r.Domain {
			doc.Rules = append(doc.Rules, "DOMAIN,"+v+","+out)
		}
		for _, v := range r.DomainSuffix {
			doc.Rules = append(doc.Rules, "DOMAIN-SUFFIX,"+v+","+out)
		}
		for _, v := range r.DomainKeyword {
			doc.Rules = append(doc.Rules, "DOMAIN-KEYWORD,"+v+","+out)
		}
		for _, v := range r.DomainRegex {
			doc.Rules = append(doc.Rules, "DOMAIN-REGEX,"+v+","+out)
		}
		for _, v := range r.IPCIDR {
			doc.Rules = append(doc.Rules, "IP-CIDR,"+v+","+out+",no-resolve")
		}
		for _, v := range r.Port {
			doc.Rules = append(doc.Rules, "DST-PORT,"+strconv.Itoa(v)+","+out)
		}
		if r.Network != "" {
			doc.Rules = append(doc.Rules, "NETWORK,"+strings.ToUpper(r.Network)+","+out)
		}
		for _, v := range r.ProcessName {
			doc.Rules = append(doc.Rules, "PROCESS-NAME,"+v+","+out)
		}
		for _, v := range r.ProcessPath {
			doc.Rules = append(doc.Rules, "PROCESS-PATH,"+v+","+out)
		}
		for _, v := range r.UID {
			doc.Rules = append(doc.Rules, "UID,"+strconv.Itoa(v)+","+out)
		}
		for _, v := range r.RuleSet {
			doc.Rules = append(doc.Rules, "RULE-SET,"+v+","+out)
		}
		if r.Geosite != "" {
			doc.Rules = append(doc.Rules, "GEOSITE,"+strings.ToUpper(r.Geosite)+","+out)
		}
		if r.GeoIP != "" {
			doc.Rules = append(doc.Rules, "GEOIP,"+strings.ToUpper(r.GeoIP)+","+out)
		}
	}
	// Dedupe rendered rules, then add built-in CN-direct only for
	// the half not already present (GEOSITE cn twice bug).
	{
		seen := map[string]bool{}
		uniq := doc.Rules[:0]
		for _, line := range doc.Rules {
			k := strings.ToLower(line)
			if seen[k] {
				continue
			}
			seen[k] = true
			uniq = append(uniq, line)
		}
		doc.Rules = uniq
		if prof.DNS.CNDirect && doc.Mode == "rule" {
			if !seen["geosite,cn,direct"] {
				doc.Rules = append(doc.Rules, "GEOSITE,CN,DIRECT")
			}
			if !seen["geoip,cn,direct"] {
				doc.Rules = append(doc.Rules, "GEOIP,CN,DIRECT")
			}
		}
	}
	final := prof.Final
	if final == "" && len(prof.Groups) > 0 {
		final = prof.Groups[0].Tag
	}
	if final != "" {
		doc.Rules = append(doc.Rules, "MATCH,"+mapBack(final))
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return "# mao Clash YAML 配置（节点/策略组/规则/DNS/嗅探/tun 都可直接改）\n" + string(b), nil
}

// matchGroupFilter applies Clash filter/exclude-filter regexes
// to a node name. Clash filters commonly use lookaheads
// (^(?=.*(香港|HK))(?!.*(回国)).*$), which Go RE2 cannot compile;
// those are decomposed into must-match / must-not-match parts so
// region groups actually fill. Bad regex matches nothing for
// filter and excludes nothing for exclude-filter.
func matchGroupFilter(filter, excludeFilter, name string) bool {
	if filter != "" {
		ok, valid := matchClashRegex(filter, name)
		if !valid || !ok {
			return false
		}
	}
	if excludeFilter != "" {
		if ok, valid := matchClashRegex(excludeFilter, name); valid && ok {
			return false
		}
	}
	return true
}

// validGroupFilter reports whether matchClashRegex can run it.
func validGroupFilter(filter string) bool {
	_, valid := matchClashRegex(filter, "")
	return valid
}

func matchClashRegex(pattern, name string) (bool, bool) {
	rest := pattern
	if m := regexp.MustCompile(`^\^\(\(\?!\((.+)\)\)\.\)\*\$$`).FindStringSubmatch(pattern); m != nil {
		re, err := regexp.Compile(m[1])
		if err != nil {
			return false, false
		}
		return !re.MatchString(name), true
	}
	for _, kind := range []string{"(?=.*", "(?!.*"} {
		for {
			i := strings.Index(rest, kind)
			if i < 0 {
				break
			}
			inner, end, ok := balancedGroup(rest, i)
			inner = strings.TrimPrefix(inner, kind[1:])
			if !ok {
				return false, false
			}
			re, err := regexp.Compile(inner)
			if err != nil {
				return false, false
			}
			matched := re.MatchString(name)
			if kind == "(?=.*" && !matched {
				return false, true
			}
			if kind == "(?!.*" && matched {
				return false, true
			}
			rest = rest[:i] + rest[end:]
		}
	}
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "^.*$" || rest == "^$" && name == "" {
		return true, true
	}
	re, err := regexp.Compile(rest)
	if err != nil {
		return false, false
	}
	return re.MatchString(name), true
}

// balancedGroup returns the contents of the parenthesised group
// starting at s[start]=='(' and the index just past its ')'.
func balancedGroup(s string, start int) (string, int, bool) {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[start+1 : i], i + 1, true
			}
		}
	}
	return "", 0, false
}

// decodeSubscriptionBase64 tolerates wrapped lines, url-safe
// alphabet and missing padding, as airports emit all three.
func decodeSubscriptionBase64(s string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if compact == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil {
			if text := strings.TrimSpace(string(b)); text != "" {
				return text, true
			}
		}
	}
	return "", false
}

// MergeProviderNodes merges one fetched proxy-provider body into
// the profile: body may be a Clash YAML with proxies, a base64
// link subscription, or plain share links. Fetched nodes join
// every group whose Use lists this provider (and the Proxy
// selector when no group uses it, so they are reachable).
func MergeProviderNodes(profileJSON, providerName, body string) (string, error) {
	var prof Profile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return "", fmt.Errorf("profile is not valid JSON: %w", err)
	}
	var links []string
	trimmed := strings.TrimSpace(body)
	// Airport bodies are often base64 (wrapped lines, url-safe,
	// missing padding) when the client UA is not Clash-like.
	// Decode here so every caller gets it, not just Swift.
	if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "proxies:") {
		if decoded, ok := decodeSubscriptionBase64(trimmed); ok {
			trimmed = decoded
		}
	}
	var skipped []string
	if strings.Contains(trimmed, "proxies:") {
		// Parse proxies directly: an airport body may carry groups
		// or rules we do not need, and one unsupported node type
		// must not reject the whole subscription.
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
			return "", fmt.Errorf("provider %s: %w", providerName, err)
		}
		for _, item := range listOf(doc["proxies"]) {
			proxy, ok := item.(map[string]any)
			if !ok {
				continue
			}
			link, name, err := clashProxyLink(proxy)
			if err != nil {
				skipped = append(skipped, name+" ("+err.Error()+")")
				continue
			}
			links = append(links, link)
		}
	} else {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "://") {
				links = append(links, line)
			}
		}
	}
	if len(links) == 0 {
		if len(skipped) > 0 {
			shown := skipped
			if len(shown) > 3 {
				shown = shown[:3]
			}
			return "", fmt.Errorf("provider %s: no supported nodes; skipped %d: %s",
				providerName, len(skipped), strings.Join(shown, ", "))
		}
		return "", fmt.Errorf("provider %s: no supported nodes in response (%d chars)",
			providerName, len(trimmed))
	}
	// Provider-level filter/exclude-filter/override from the Clash
	// config (e.g. BaseProvider anchor + override fingerprint).
	providerFilter, providerExclude, providerFingerprint := "", "", ""
	for _, sub := range prof.Subscriptions {
		name, rest, ok := strings.Cut(sub, "=")
		if !ok || name != providerName {
			continue
		}
		fields := strings.Split(rest, "|")
		dec := func(i int) string {
			if len(fields) <= i {
				return ""
			}
			b, err := base64.RawURLEncoding.DecodeString(fields[i])
			if err != nil {
				return ""
			}
			return string(b)
		}
		providerFilter, providerExclude, providerFingerprint = dec(2), dec(3), dec(4)
	}
	existing := map[string]string{} // link -> its tag
	seenTags := map[string]bool{"direct": true, "block": true}
	for _, link := range prof.Nodes {
		if n, err := ParseLink(link); err == nil {
			existing[link] = uniqueTag(n.Name, seenTags)
		}
	}
	var newTags []string
	queued := map[string]bool{}
	for _, link := range links {
		n, err := ParseLink(link)
		if err != nil {
			continue
		}
		if !matchGroupFilter(providerFilter, providerExclude, n.Name) {
			continue
		}
		if providerFingerprint != "" && n.Protocol == "vless" &&
			!strings.Contains(link, "fp=") {
			sep := "&"
			if !strings.Contains(link, "?") {
				sep = "?"
			}
			if i := strings.Index(link, "#"); i >= 0 {
				link = link[:i] + sep + "fp=" + url.QueryEscape(providerFingerprint) + link[i:]
			} else {
				link += sep + "fp=" + url.QueryEscape(providerFingerprint)
			}
		}
		tag, dup := existing[link]
		if !dup {
			tag = uniqueTag(n.Name, seenTags)
			existing[link] = tag
			prof.Nodes = append(prof.Nodes, link)
		}
		// Already-known nodes still join the groups: a re-fetch
		// after groups were rebuilt must not leave them at 0.
		if !queued[tag] {
			queued[tag] = true
			newTags = append(newTags, tag)
		}
	}
	joined := false
	for i, g := range prof.Groups {
		for _, use := range g.Use {
			if use == providerName {
				joined = true
				have := map[string]bool{}
				for _, m := range g.Outbounds {
					have[m] = true
				}
				for _, t := range newTags {
					if have[t] || !matchGroupFilter(g.Filter, g.ExcludeFilter, t) {
						continue
					}
					prof.Groups[i].Outbounds = append(prof.Groups[i].Outbounds, t)
					if prof.Groups[i].Type == "selector" && prof.Groups[i].DefaultTag == "" {
						prof.Groups[i].DefaultTag = t
					}
				}
			}
		}
	}
	if !joined {
		for i, g := range prof.Groups {
			if g.Tag == "Proxy" && g.Type == "selector" {
				prof.Groups[i].Outbounds = append(prof.Groups[i].Outbounds, newTags...)
				break
			}
		}
	}
	b, err := json.MarshalIndent(prof, "", "  ")
	return string(b), err
}

// noteProcessRule records the iOS limit once: a packet tunnel
// extension gets IP packets with no originating-app identity
// (no public API; FindConnectionOwner cannot answer on iOS), so
// PROCESS-NAME/PROCESS-PATH/UID rules are parsed, kept in the
// YAML and mapped to sing-box process_name/user_id, but they
// cannot match on iPhone. Domain/IP rules are the iOS way to
// split per app (e.g. GEOSITE categories per service).
func noteProcessRule(prof *Profile) {
	const note = "PROCESS-NAME/UID 应用分流: iOS 隧道拿不到来源应用，规则已保留但在 iPhone 上不生效，请用域名/GEOSITE 规则分流"
	for _, existing := range prof.Skipped {
		if existing == note {
			return
		}
	}
	prof.Skipped = append(prof.Skipped, note)
}

// LinkToProxyJSON converts one share link to a Clash proxy
// mapping JSON, so paste/QR-added nodes can be written into
// the authoritative YAML (profile-only nodes never reach
// Mihomo).
func LinkToProxyJSON(link string) (string, error) {
	prof, _ := json.Marshal(map[string]any{"nodes": []string{link}})
	yamlText, err := ProfileToClashYAML(string(prof))
	if err != nil {
		return "", err
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", err
	}
	if len(doc.Proxies) == 0 {
		return "", fmt.Errorf("link did not produce a proxy")
	}
	out, err := json.Marshal(doc.Proxies[0])
	return string(out), err
}
