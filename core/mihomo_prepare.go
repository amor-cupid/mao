package core

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// PrepareMihomo turns the user's Clash YAML into the runtime YAML
// the mihomo kernel starts with on iOS, plus the tsubasa node
// proxy TOML found in it (name -> toml) so the app can derive keys.
//
// The YAML is used natively: proxies (including type tsubasa,
// handled by the outbound adapter in mihomo.go), proxy-groups,
// proxy-providers, rule-providers (.mrs/.list), rules and dns all
// go to mihomo untouched. Only the parts the packet-tunnel
// extension owns are forced:
//   - tun: enabled, gVisor stack, the packetFlow fd, no
//     auto-route (NE settings own routing), dns-hijack any:53
//   - external-controller on 127.0.0.1:9090 with no secret, the
//     clash API the app already speaks for delay/select/stats
//   - profile.store-selected off, so a stale stored selection
//     cannot override the YAML default (same trap as sing-box
//     cache_file, 2026-12-28)
//   - allow-lan off, log-level warning (info logs every
//     connection into the extension jetsam budget)
//
// Anchors and merge keys are resolved by the YAML decoder; the
// result is runtime-only and never written back over the user's
// file. fd <= 0 leaves file-descriptor out (validation runs).
func PrepareMihomo(yamlText string, fd int) (string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if doc == nil {
		return "", fmt.Errorf("yaml: empty config")
	}
	tsubasa := map[string]string{}
	if proxies, ok := doc["proxies"].([]any); ok {
		for _, raw := range proxies {
			p, ok := raw.(map[string]any)
			if !ok || !strings.EqualFold(scalarString(p["type"]), "tsubasa") {
				continue
			}
			link, name, err := clashProxyLink(p)
			if err != nil {
				return "", fmt.Errorf("tsubasa node %s: %w", name, err)
			}
			node, err := ParseLink(link)
			if err != nil {
				return "", fmt.Errorf("tsubasa node %s: %w", name, err)
			}
			toml, err := node.YamabikoProxyConfig()
			if err != nil {
				return "", err
			}
			tsubasa[name] = toml
		}
	}
	// One bad node must not kill the whole config: mihomo's
	// config parser fails the entire startup on the first
	// proxy it cannot build ("proxy 25: snell version error: 4"
	// on device 2026-12-29, tunnel stuck in connecting).
	// Normalize type aliases the kernel does not know
	// (hy2/shadowsocks/socks/https), degrade snell v1/v2 UDP
	// off, and drop nodes the pinned kernel cannot parse at
	// all (snell version outside 1-3, unknown type), removing
	// them from groups, rules and dialer-proxy references.
	// The user's YAML is untouched; dropped names are reported
	// back so the app can say which nodes will not work.
	dropped := dropUnsupportedProxies(doc)
	// type: smart is vernesong/mihomo-only (LightGBM weight
	// prediction). Upstream mihomo rejects the whole config
	// with "unsupport group type: smart", so degrade smart
	// groups to url-test here: same members, latency-based
	// selection, no model. Switching the CI clone to the
	// vernesong fork is the true-smart option; even then
	// uselightgbm/collectdata stay off in the extension
	// (Model.bin + a 100 MB collector CSV do not fit the
	// ~50 MB jetsam budget).
	if groups, ok := doc["proxy-groups"].([]any); ok {
		for _, raw := range groups {
			g, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			// OpenClash url-test/fallback groups may omit
			// url/interval (router defaults); mihomo needs
			// them or health checks never run.
			// vernesong-only fields on any group type: upstream
			// mihomo does not know them, and collectdata would
			// write a huge CSV in the extension if it did.
			for _, k := range []string{"uselightgbm", "collectdata",
				"sample-rate", "prefer-asn", "policy-priority"} {
				delete(g, k)
			}
			gt := strings.ToLower(scalarString(g["type"]))
			if gt == "url-test" || gt == "fallback" || gt == "load-balance" {
				if _, ok := g["url"]; !ok {
					g["url"] = "https://www.gstatic.com/generate_204"
				}
				if _, ok := g["interval"]; !ok {
					g["interval"] = 300
				}
				// Lazy health checks: a dozen url-test groups
				// over ~200 provider nodes otherwise all dial
				// at parse time inside the ~50 MB extension,
				// which can jetsam before the tunnel connects
				// (真机 2026-12-29 连不上). Lazy groups check
				// when first used / delay-tested.
				g["lazy"] = true
			}
			if !strings.EqualFold(scalarString(g["type"]), "smart") {
				continue
			}
			g["type"] = "url-test"
			delete(g, "uselightgbm")
			delete(g, "collectdata")
			delete(g, "sample-rate")
			delete(g, "prefer-asn")
			delete(g, "policy-priority")
			if _, ok := g["url"]; !ok {
				g["url"] = "https://www.gstatic.com/generate_204"
			}
			if _, ok := g["interval"]; !ok {
				g["interval"] = 300
			}
		}
	}
	// Airports branch on User-Agent: mihomo's default UA can
	// get a base64 blob or HTML instead of Clash YAML, leaving
	// the provider with zero nodes (真机 2026-12-28/29). Give
	// every http proxy-provider a Clash UA unless the user set
	// their own header.
	if pp, ok := doc["proxy-providers"].(map[string]any); ok {
		for _, raw := range pp {
			prov, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			header, _ := prov["header"].(map[string]any)
			if header == nil {
				header = map[string]any{}
			}
			hasUA := false
			for key := range header {
				if strings.EqualFold(key, "User-Agent") {
					hasUA = true
				}
			}
			if !hasUA {
				header["User-Agent"] = []any{"clash-verge/v2.0.0"}
				prov["header"] = header
			}
		}
	}
	// Global mode goes straight through the PROXY group
	// (user decision: no arbitrary node picker). Mihomo's own
	// global mode uses its auto GLOBAL group, so rewrite to
	// rule mode with a single MATCH rule instead.
	if strings.EqualFold(scalarString(doc["mode"]), "global") {
		tag := "PROXY"
		if groups, ok := doc["proxy-groups"].([]any); ok {
			for _, raw := range groups {
				g, ok := raw.(map[string]any)
				if ok && strings.EqualFold(scalarString(g["name"]), "proxy") {
					tag = scalarString(g["name"])
					break
				}
			}
		}
		doc["mode"] = "rule"
		doc["rules"] = []any{"MATCH," + tag}
	}
	delete(doc, "lgbm-auto-update")
	delete(doc, "lgbm-update-interval")
	delete(doc, "lgbm-url")
	// GEOSITE/GEOIP rules make mihomo download and load the
	// full geosite.dat / geoip.metadb at parse time (tens of
	// MB, fatal if the download fails). Rewrite them to
	// per-category .mrs rule-providers from meta-rules-dat:
	// same data, only the categories actually used, fetched
	// and cached by mihomo itself.
	providers, _ := doc["rule-providers"].(map[string]any)
	if providers == nil {
		providers = map[string]any{}
	}
	addGeoProvider := func(kind, category string) string {
		name := "mao-" + kind + "-" + category
		if _, exists := providers[name]; !exists {
			behavior := "domain"
			if kind == "geoip" {
				behavior = "ipcidr"
			}
			providers[name] = map[string]any{
				"type": "http", "behavior": behavior, "format": "mrs",
				"interval": 86400,
				"url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/" +
					kind + "/" + category + ".mrs",
				"path": "./ruleset/" + name + ".mrs",
			}
		}
		return name
	}
	if rules, ok := doc["rules"].([]any); ok {
		for i, raw := range rules {
			rule, ok := raw.(string)
			if !ok {
				continue
			}
			parts := strings.Split(rule, ",")
			if len(parts) < 3 {
				continue
			}
			kind := strings.ToUpper(strings.TrimSpace(parts[0]))
			if kind != "GEOSITE" && kind != "GEOIP" {
				continue
			}
			category := strings.ToLower(strings.TrimSpace(parts[1]))
			name := addGeoProvider(strings.ToLower(kind), category)
			parts[0] = "RULE-SET"
			parts[1] = name
			rules[i] = strings.Join(parts, ",")
		}
	}
	doc["geodata-mode"] = false
	tun, _ := doc["tun"].(map[string]any)
	if tun == nil {
		tun = map[string]any{}
	}
	tun["enable"] = true
	tun["stack"] = "gvisor"
	tun["auto-route"] = false
	tun["auto-detect-interface"] = false
	tun["dns-hijack"] = []any{"any:53"}
	if _, ok := tun["inet4-address"]; !ok {
		tun["inet4-address"] = []any{"198.18.0.1/30"}
	}
	if _, ok := tun["mtu"]; !ok {
		tun["mtu"] = 1500
	}
	if fd > 0 {
		tun["file-descriptor"] = fd
	} else {
		delete(tun, "file-descriptor")
	}
	doc["tun"] = tun
	// Inbound listeners the extension does not own: a stale
	// mixed-port/dns listen bind failure must not kill start,
	// and allow-lan is off anyway. TUN + clash API only.
	for _, k := range []string{"mixed-port", "port", "socks-port",
		"redir-port", "tproxy-port", "bind-address"} {
		delete(doc, k)
	}
	delete(tun, "device")
	doc["external-controller"] = "127.0.0.1:9090"
	delete(doc, "secret")
	doc["allow-lan"] = false
	doc["log-level"] = "warning"
	doc["geo-auto-update"] = false
	profile, _ := doc["profile"].(map[string]any)
	if profile == nil {
		profile = map[string]any{}
	}
	profile["store-selected"] = false
	profile["store-fake-ip"] = false
	doc["profile"] = profile
	dns, _ := doc["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{
			"enable":        true,
			"enhanced-mode": "fake-ip",
			"fake-ip-range": "198.18.0.1/16",
			"nameserver":    []any{"223.5.5.5", "119.29.29.29"},
			"fallback":      []any{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		}
	} else {
		dns["enable"] = true
		delete(dns, "listen")
		// NE settings put the tunnel at 198.18.0.1/30 with DNS
		// 198.18.0.2 hijacked by mihomo; a user fake-ip range
		// elsewhere (e.g. 198.20.0.1/16) still routes via the
		// default route, but aligning avoids fake IPs that
		// look like real LAN hosts to the system.
		if strings.EqualFold(scalarString(dns["enhanced-mode"]), "fake-ip") {
			dns["fake-ip-range"] = "198.18.0.1/16"
		}
	}
	// fallback-filter geoip loads the full MMDB at parse time;
	// off in the extension (memory), domain/ipcidr filters stay.
	if ff, ok := dns["fallback-filter"].(map[string]any); ok {
		ff["geoip"] = false
	} else {
		dns["fallback-filter"] = map[string]any{"geoip": false}
	}
	// nameserver-policy / fake-ip-filter geosite: references
	// also load the full geosite.dat; point them at the same
	// per-category rule-providers.
	rewriteGeoRef := func(v string) string {
		for _, kind := range []string{"geosite", "geoip"} {
			if strings.HasPrefix(strings.ToLower(v), kind+":") {
				category := strings.ToLower(strings.TrimSpace(v[len(kind)+1:]))
				return "rule-set:" + addGeoProvider(kind, category)
			}
		}
		return v
	}
	if policy, ok := dns["nameserver-policy"].(map[string]any); ok {
		for key, value := range policy {
			if nk := rewriteGeoRef(key); nk != key {
				policy[nk] = value
				delete(policy, key)
			}
		}
	}
	for _, field := range []string{"fake-ip-filter", "nameserver-policy"} {
		if list, ok := dns[field].([]any); ok {
			for i, raw := range list {
				if str, ok := raw.(string); ok {
					list[i] = rewriteGeoRef(str)
				}
			}
		}
	}
	doc["dns"] = dns
	if len(providers) > 0 {
		doc["rule-providers"] = providers
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	links, _ := json.Marshal(tsubasa)
	result, err := json.Marshal(map[string]string{
		"yaml":    string(out),
		"tsubasa": string(links),
		"dropped": strings.Join(dropped, ", "),
	})
	return string(result), err
}

// InjectTunFD sets tun.file-descriptor on already-prepared
// runtime YAML. The app runs PrepareMihomo (fd unknown there)
// and hands the extension the prepared text; the extension
// only injects the packetFlow fd instead of re-running the
// full prepare (anchor expansion, tsubasa link parsing) in
// the jetsam-limited extension, where a stall there left the
// tunnel stuck in 连接中 with only "start engine=mihomo" in
// the log (真机 2026-12-29).
func InjectTunFD(yamlText string, fd int) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("yaml: empty config")
	}
	root := doc.Content[0]
	var tun *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "tun" {
			tun = root.Content[i+1]
		}
	}
	if tun == nil || tun.Kind != yaml.MappingNode {
		tun = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tun"}, tun)
	}
	for i := 0; i+1 < len(tun.Content); i += 2 {
		if tun.Content[i].Value == "file-descriptor" {
			tun.Content[i+1].Value = fmt.Sprint(fd)
			tun.Content[i+1].Tag = "!!int"
			out, err := yaml.Marshal(&doc)
			return string(out), err
		}
	}
	tun.Content = append(tun.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "file-descriptor"},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(fd)})
	out, err := yaml.Marshal(&doc)
	return string(out), err
}

// mihomoProxyTypes mirrors adapter.ParseProxy in the pinned
// kernel plus our tsubasa outbound. Anything else fails the
// whole config parse, so Prepare drops it instead.
var mihomoProxyTypes = map[string]bool{
	"ss": true, "ssr": true, "socks5": true, "http": true,
	"vmess": true, "vless": true, "snell": true, "trojan": true,
	"hysteria": true, "hysteria2": true, "wireguard": true,
	"tuic": true, "direct": true, "dns": true, "reject": true,
	"ssh": true, "mieru": true, "anytls": true, "tsubasa": true,
}

var proxyTypeAliases = map[string]string{
	"hy2": "hysteria2", "hy1": "hysteria",
	"shadowsocks": "ss", "socks": "socks5", "https": "http",
}

// snellSupported reports whether the pinned kernel can build
// this snell node, degrading v1/v2 UDP off in place (the
// kernel rejects udp:true below version 3).
func snellSupported(p map[string]any) bool {
	v, _ := strconv.Atoi(scalarString(p["version"]))
	if v == 0 {
		return true // kernel default version
	}
	if v < 1 || v > 3 {
		return false
	}
	if v < 3 {
		if udp, ok := p["udp"].(bool); ok && udp {
			p["udp"] = false
		}
	}
	return true
}

func dropUnsupportedProxies(doc map[string]any) []string {
	droppedSet := map[string]bool{}
	var dropped []string
	filterList := func(list []any) []any {
		kept := list[:0]
		for _, raw := range list {
			p, ok := raw.(map[string]any)
			if !ok {
				kept = append(kept, raw)
				continue
			}
			typ := strings.ToLower(scalarString(p["type"]))
			if alias, ok := proxyTypeAliases[typ]; ok {
				typ = alias
				p["type"] = alias
			}
			if !mihomoProxyTypes[typ] ||
				(typ == "snell" && !snellSupported(p)) {
				if name := scalarString(p["name"]); name != "" &&
					!droppedSet[name] {
					droppedSet[name] = true
					dropped = append(dropped, name)
				}
				continue
			}
			kept = append(kept, raw)
		}
		return kept
	}
	if proxies, ok := doc["proxies"].([]any); ok {
		doc["proxies"] = filterList(proxies)
	}
	// Inline provider payloads go through the same kernel
	// parser; a bad node there fails the provider load.
	if pp, ok := doc["proxy-providers"].(map[string]any); ok {
		for _, raw := range pp {
			prov, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if payload, ok := prov["payload"].([]any); ok {
				prov["payload"] = filterList(payload)
			}
		}
	}
	if len(droppedSet) == 0 {
		return nil
	}
	// Remove dropped members from groups; a group left with
	// no members and no provider/include-all gets DIRECT so
	// group parsing cannot fail either.
	if groups, ok := doc["proxy-groups"].([]any); ok {
		for _, raw := range groups {
			g, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			members, _ := g["proxies"].([]any)
			kept := members[:0]
			for _, m := range members {
				if !droppedSet[scalarString(m)] {
					kept = append(kept, m)
				}
			}
			if len(kept) == 0 {
				_, hasUse := g["use"]
				includeAll, _ := g["include-all"].(bool)
				if !hasUse && !includeAll {
					kept = []any{"DIRECT"}
				}
			}
			if members != nil {
				g["proxies"] = kept
			}
		}
	}
	// Rules pointing at a dropped node go to the main group
	// (or DIRECT) instead of dangling.
	fallback := "DIRECT"
	if groups, ok := doc["proxy-groups"].([]any); ok {
		for _, raw := range groups {
			if g, ok := raw.(map[string]any); ok &&
				strings.EqualFold(scalarString(g["name"]), "proxy") {
				fallback = scalarString(g["name"])
				break
			}
		}
	}
	if rules, ok := doc["rules"].([]any); ok {
		for i, raw := range rules {
			rule, ok := raw.(string)
			if !ok {
				continue
			}
			parts := strings.Split(rule, ",")
			for j := range parts {
				parts[j] = strings.TrimSpace(parts[j])
			}
			target := len(parts) - 1
			for target > 1 && (parts[target] == "no-resolve" ||
				parts[target] == "src") {
				target--
			}
			if target >= 1 && droppedSet[parts[target]] {
				parts[target] = fallback
				rules[i] = strings.Join(parts, ",")
			}
		}
	}
	// dialer-proxy chains through a dropped node: drop the
	// chain reference, keep the node itself.
	if proxies, ok := doc["proxies"].([]any); ok {
		for _, raw := range proxies {
			if p, ok := raw.(map[string]any); ok &&
				droppedSet[scalarString(p["dialer-proxy"])] {
				delete(p, "dialer-proxy")
			}
		}
	}
	return dropped
}
