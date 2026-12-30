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
	// all (snell version outside 1-6, unknown type), removing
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
	// Preserve a valid loopback mixed-port when configured by the user,
	// avoiding reserved internal ports (clash API 9090, tsubasa 18081,
	// MitM upstream 18082, MitM listen 18083). Always pin allow-lan off.
	if rawPort, hasMP := doc["mixed-port"]; hasMP {
		port := intFromAny(rawPort, 0)
		if port < 1024 || port > 65535 || port == 9090 ||
			port == TsubasaSocksPort || port == MitMUpstreamPort || port == MitMListenPort {
			delete(doc, "mixed-port")
		} else {
			doc["mixed-port"] = port
		}
	}
	for _, k := range []string{"port", "socks-port",
		"redir-port", "tproxy-port", "bind-address"} {
		delete(doc, k)
	}
	delete(tun, "device")
	doc["external-controller"] = "127.0.0.1:9090"
	delete(doc, "secret")
	doc["allow-lan"] = false
	doc["log-level"] = "warning"
	if _, explicit := doc["geo-auto-update"]; !explicit {
		doc["geo-auto-update"] = false
	}
	profile, _ := doc["profile"].(map[string]any)
	if profile == nil {
		profile = map[string]any{}
	}
	if _, explicit := profile["store-selected"]; !explicit {
		profile["store-selected"] = false
	}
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
	"ssh": true, "mieru": true, "anytls": true, "tsubasa": true, "mitm": true,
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
	if v < 1 || v > 6 {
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

// ApplyMihomoMitM injects the loopback MitM upstream mixed listener
// (127.0.0.1:18082), the raw-TCP mao-mitm outbound (127.0.0.1:18083),
// and loop-guarded intercept rules into prepared Mihomo runtime YAML.
// Decrypted traffic re-enters through the mitm-upstream listener and
// bypasses the MitM rules via NOT(IN-NAME,mitm-upstream), continuing
// through normal Clash rules, proxy groups, and tsubasa nodes.
func ApplyMihomoMitM(yamlText, mitmJSON string) (string, error) {
	if strings.TrimSpace(mitmJSON) == "" {
		return yamlText, nil
	}
	var m ProfileMitM
	if err := json.Unmarshal([]byte(mitmJSON), &m); err != nil {
		return "", fmt.Errorf("mitm json: %w", err)
	}
	if !m.Enabled {
		return yamlText, nil
	}
	mitmRules := buildMihomoMitMRules(&m)
	if len(mitmRules) == 0 {
		return yamlText, nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if doc == nil {
		return "", fmt.Errorf("yaml: empty config")
	}

	// Ensure loopback upstream mixed listener exists once.
	listeners, _ := doc["listeners"].([]any)
	hasUpstream := false
	for _, raw := range listeners {
		if l, ok := raw.(map[string]any); ok && scalarString(l["name"]) == "mitm-upstream" {
			hasUpstream = true
			break
		}
	}
	if !hasUpstream {
		listeners = append(listeners, map[string]any{
			"name":   "mitm-upstream",
			"type":   "mixed",
			"port":   MitMUpstreamPort,
			"listen": "127.0.0.1",
		})
		doc["listeners"] = listeners
	}

	// Ensure mao-mitm outbound exists once.
	proxies, _ := doc["proxies"].([]any)
	hasMitMProxy := false
	for _, raw := range proxies {
		if px, ok := raw.(map[string]any); ok && scalarString(px["name"]) == "mao-mitm" {
			hasMitMProxy = true
			break
		}
	}
	if !hasMitMProxy {
		proxies = append(proxies, map[string]any{
			"name":   "mao-mitm",
			"type":   "mitm",
			"server": "127.0.0.1",
			"port":   MitMListenPort,
		})
		doc["proxies"] = proxies
	}

	// Prepend MitM rules so they win over user rules and MATCH,PROXY.
	existingRules, _ := doc["rules"].([]any)
	prepended := make([]any, 0, len(mitmRules)+len(existingRules))
	for _, r := range mitmRules {
		prepended = append(prepended, r)
	}
	prepended = append(prepended, existingRules...)
	doc["rules"] = prepended

	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// buildMihomoMitMRules compiles ProfileMitM host patterns into Mihomo
// logic rules with exclusions and IN-NAME loop prevention.
func buildMihomoMitMRules(m *ProfileMitM) []string {
	patterns := parseMitMHosts(m.Hosts)
	var incTerms, excTerms []string
	seenInc := make(map[string]bool, len(patterns))
	seenExc := make(map[string]bool, len(patterns))
	for _, pt := range patterns {
		kind := "DOMAIN"
		if pt.wild {
			kind = "DOMAIN-SUFFIX"
		}
		term := "(" + kind + "," + pt.suffix + ")"
		if pt.exclude {
			if !seenExc[term] {
				seenExc[term] = true
				excTerms = append(excTerms, term)
			}
		} else {
			if !seenInc[term] {
				seenInc[term] = true
				incTerms = append(incTerms, term)
			}
		}
	}
	if len(incTerms) == 0 {
		return nil
	}
	incExpr := incTerms[0]
	if len(incTerms) > 1 {
		incExpr = "(OR,(" + strings.Join(incTerms, ",") + "))"
	}
	clauses := []string{incExpr}
	if len(excTerms) == 1 {
		clauses = append(clauses, "(NOT,("+excTerms[0]+"))")
	} else if len(excTerms) > 1 {
		clauses = append(clauses, "(NOT,((OR,("+strings.Join(excTerms, ",")+"))))")
	}
	loopGuard := "(NOT,((IN-NAME,mitm-upstream)))"
	var out []string
	if m.BlockQUIC {
		q := append(append([]string{}, clauses...), "(NETWORK,UDP)", "(DST-PORT,443)", loopGuard)
		out = append(out, "AND,("+strings.Join(q, ",")+"),REJECT")
	}
	t := append(append([]string{}, clauses...), "(NETWORK,TCP)", "(OR,((DST-PORT,80),(DST-PORT,443)))", loopGuard)
	out = append(out, "AND,("+strings.Join(t, ",")+"),mao-mitm")
	return out
}

// ApplyMihomoOverrides merges enabled JSON override fragments
// (the same schema produced by FeatureStore.enabledOverridesJSON)
// into Clash YAML before PrepareMihomo runs. Supports Profile JSON
// fields (groups, rules, dns, hosts, mode, final, rule_set_urls)
// as well as native Clash fragment keys (prepend-rules, proxy-groups,
// proxies, rule-providers).
func ApplyMihomoOverrides(yamlText, overridesJSON string) (string, error) {
	trimmed := strings.TrimSpace(overridesJSON)
	if trimmed == "" || trimmed == "[]" {
		return yamlText, nil
	}
	var frags []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &frags); err != nil {
		return "", fmt.Errorf("overrides json: %w", err)
	}
	if len(frags) == 0 {
		return yamlText, nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	for _, frag := range frags {
		raw, _ := json.Marshal(frag)
		var pf Profile
		_ = json.Unmarshal(raw, &pf)

		// Profile rules -> Clash rule syntax prepended at front
		if len(pf.Rules) > 0 {
			var newRules []any
			for _, r := range pf.Rules {
				for _, line := range compileProfileRuleToClash(r) {
					newRules = append(newRules, line)
				}
			}
			if len(newRules) > 0 {
				existing, _ := doc["rules"].([]any)
				doc["rules"] = append(newRules, existing...)
			}
		}

		// Native Clash prepend-rules array of strings
		if prRaw, ok := frag["prepend-rules"]; ok {
			var pr []string
			if json.Unmarshal(prRaw, &pr) == nil && len(pr) > 0 {
				existing, _ := doc["rules"].([]any)
				pre := make([]any, 0, len(pr)+len(existing))
				for _, s := range pr {
					if s = strings.TrimSpace(s); s != "" {
						pre = append(pre, s)
					}
				}
				doc["rules"] = append(pre, existing...)
			}
		}

		// Profile groups -> proxy-groups (replace by name or append)
		if len(pf.Groups) > 0 {
			groups, _ := doc["proxy-groups"].([]any)
			for _, g := range pf.Groups {
				if g.Tag == "" {
					continue
				}
				gt := strings.ToLower(g.Type)
				switch gt {
				case "selector", "":
					gt = "select"
				case "urltest":
					gt = "url-test"
				}
				entry := map[string]any{
					"name": g.Tag,
					"type": gt,
				}
				if len(g.Outbounds) > 0 {
					m := make([]any, len(g.Outbounds))
					for i, ob := range g.Outbounds {
						m[i] = mapOverridePolicy(ob)
					}
					entry["proxies"] = m
				}
				if g.URL != "" {
					entry["url"] = g.URL
				}
				if len(g.Use) > 0 {
					entry["use"] = g.Use
				}
				if g.Filter != "" {
					entry["filter"] = g.Filter
				}
				if g.ExcludeFilter != "" {
					entry["exclude-filter"] = g.ExcludeFilter
				}
				if g.IncludeAll {
					entry["include-all"] = true
				}
				replaced := false
				for i, rawG := range groups {
					if eg, ok := rawG.(map[string]any); ok && scalarString(eg["name"]) == g.Tag {
						groups[i] = entry
						replaced = true
						break
					}
				}
				if !replaced {
					groups = append(groups, entry)
				}
			}
			doc["proxy-groups"] = groups
		}

		// Native Clash proxy-groups / proxies / rule-providers
		if pgRaw, ok := frag["proxy-groups"]; ok {
			var pg []map[string]any
			if json.Unmarshal(pgRaw, &pg) == nil && len(pg) > 0 {
				groups, _ := doc["proxy-groups"].([]any)
				for _, entry := range pg {
					name := scalarString(entry["name"])
					replaced := false
					for i, rawG := range groups {
						if eg, ok := rawG.(map[string]any); ok && name != "" && scalarString(eg["name"]) == name {
							groups[i] = entry
							replaced = true
							break
						}
					}
					if !replaced {
						groups = append(groups, entry)
					}
				}
				doc["proxy-groups"] = groups
			}
		}
		if pxRaw, ok := frag["proxies"]; ok {
			var px []map[string]any
			if json.Unmarshal(pxRaw, &px) == nil && len(px) > 0 {
				proxies, _ := doc["proxies"].([]any)
				for _, entry := range px {
					proxies = append(proxies, entry)
				}
				doc["proxies"] = proxies
			}
		}
		if rpRaw, ok := frag["rule-providers"]; ok {
			var rp map[string]any
			if json.Unmarshal(rpRaw, &rp) == nil && len(rp) > 0 {
				existing, _ := doc["rule-providers"].(map[string]any)
				if existing == nil {
					existing = map[string]any{}
				}
				for k, v := range rp {
					existing[k] = v
				}
				doc["rule-providers"] = existing
			}
		}

		// DNS overrides when "dns" key is present
		if _, hasDNS := frag["dns"]; hasDNS {
			dns, _ := doc["dns"].(map[string]any)
			if dns == nil {
				dns = map[string]any{"enable": true}
			}
			if pf.DNS.EnhancedMode != "" {
				dns["enhanced-mode"] = pf.DNS.EnhancedMode
			}
			if len(pf.DNS.Nameserver) > 0 {
				dns["nameserver"] = pf.DNS.Nameserver
			}
			if len(pf.DNS.Fallback) > 0 {
				dns["fallback"] = pf.DNS.Fallback
			}
			if len(pf.DNS.DefaultNS) > 0 {
				dns["default-nameserver"] = pf.DNS.DefaultNS
			}
			if len(pf.DNS.DirectNS) > 0 {
				dns["direct-nameserver"] = pf.DNS.DirectNS
			}
			if len(pf.DNS.ProxyServerNS) > 0 {
				dns["proxy-server-nameserver"] = pf.DNS.ProxyServerNS
			}
			if len(pf.DNS.FakeIPFilter) > 0 {
				dns["fake-ip-filter"] = pf.DNS.FakeIPFilter
			}
			if len(pf.DNS.NameserverPolicy) > 0 {
				pol, _ := dns["nameserver-policy"].(map[string]any)
				if pol == nil {
					pol = map[string]any{}
				}
				for k, v := range pf.DNS.NameserverPolicy {
					pol[k] = v
				}
				dns["nameserver-policy"] = pol
			}
			doc["dns"] = dns
		}

		// Hosts merge
		if len(pf.Hosts) > 0 {
			hosts, _ := doc["hosts"].(map[string]any)
			if hosts == nil {
				hosts = map[string]any{}
			}
			for k, v := range pf.Hosts {
				if len(v) == 1 {
					hosts[k] = v[0]
				} else if len(v) > 1 {
					hosts[k] = v
				}
			}
			doc["hosts"] = hosts
		}

		// Rule-set URLs -> rule-providers
		if len(pf.RuleSetURLs) > 0 {
			providers, _ := doc["rule-providers"].(map[string]any)
			if providers == nil {
				providers = map[string]any{}
			}
			for tag, u := range pf.RuleSetURLs {
				format := "yaml"
				if strings.HasSuffix(strings.ToLower(u), ".mrs") {
					format = "mrs"
				}
				providers[tag] = map[string]any{
					"type": "http", "behavior": "domain", "format": format,
					"interval": 86400, "url": u,
					"path": "./ruleset/" + tag + "." + format,
				}
			}
			doc["rule-providers"] = providers
		}

		if pf.Mode != "" {
			doc["mode"] = pf.Mode
		}

		// Override trailing MATCH rule when final is specified
		if pf.Final != "" {
			target := mapOverridePolicy(pf.Final)
			rules, _ := doc["rules"].([]any)
			updated := false
			for i := len(rules) - 1; i >= 0; i-- {
				if s, ok := rules[i].(string); ok && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s)), "MATCH,") {
					rules[i] = "MATCH," + target
					updated = true
					break
				}
			}
			if !updated {
				rules = append(rules, "MATCH,"+target)
			}
			doc["rules"] = rules
		}
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func mapOverridePolicy(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "direct":
		return "DIRECT"
	case "block", "reject":
		return "REJECT"
	default:
		return strings.TrimSpace(p)
	}
}

func compileProfileRuleToClash(r ProfileRule) []string {
	policy := mapOverridePolicy(r.Outbound)
	if policy == "" {
		return nil
	}
	var out []string
	for _, v := range r.Domain {
		out = append(out, "DOMAIN,"+v+","+policy)
	}
	for _, v := range r.DomainSuffix {
		out = append(out, "DOMAIN-SUFFIX,"+v+","+policy)
	}
	for _, v := range r.DomainKeyword {
		out = append(out, "DOMAIN-KEYWORD,"+v+","+policy)
	}
	for _, v := range r.DomainRegex {
		out = append(out, "DOMAIN-REGEX,"+v+","+policy)
	}
	for _, v := range r.IPCIDR {
		out = append(out, "IP-CIDR,"+v+","+policy+",no-resolve")
	}
	for _, p := range r.Port {
		out = append(out, "DST-PORT,"+strconv.Itoa(p)+","+policy)
	}
	for _, v := range r.ProcessName {
		out = append(out, "PROCESS-NAME,"+v+","+policy)
	}
	for _, v := range r.RuleSet {
		out = append(out, "RULE-SET,"+v+","+policy)
	}
	if r.GeoIP != "" {
		out = append(out, "GEOIP,"+r.GeoIP+","+policy+",no-resolve")
	}
	if r.Geosite != "" {
		out = append(out, "GEOSITE,"+r.Geosite+","+policy)
	}
	return out
}

func intFromAny(v any, fallback int) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return n
		}
	}
	return fallback
}

// ApplyMihomoGeoIP configures a custom GeoIP MMDB URL and optional weekly
// auto-update on the runtime Mihomo YAML without enabling geodata-mode.
func ApplyMihomoGeoIP(yamlText, customURL string, autoUpdate bool) (string, error) {
	trimmedURL := strings.TrimSpace(customURL)
	if trimmedURL == "" && !autoUpdate {
		return yamlText, nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &doc); err != nil {
		return "", fmt.Errorf("yaml: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if trimmedURL != "" {
		geox, _ := doc["geox-url"].(map[string]any)
		if geox == nil {
			geox = map[string]any{}
		}
		geox["mmdb"] = trimmedURL
		doc["geox-url"] = geox
	}
	if autoUpdate {
		doc["geo-auto-update"] = true
		doc["geo-update-interval"] = 168
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}
