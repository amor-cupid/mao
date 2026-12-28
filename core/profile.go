package core

// Clash-style editable profile: the document the app shows in its
// config editor and the user can import/export. It is JSON aligned
// with sing-box vocabulary (outbound tags, selector/urltest groups,
// domain_suffix/ip_cidr/rule_set rules, DNS servers) and BuildProfile
// compiles it to a complete sing-box configuration: tun inbound,
// fake-ip + split DoH DNS, rule-set based CN-direct routing.
//
// Node entries are share links (hysteria2/anytls/vless); a node's tag
// is its link name, deduplicated. Groups reference node tags, other
// groups, "direct" or "block". Rules are evaluated top to bottom;
// mode global/direct bypasses the CN-direct defaults.

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Profile struct {
	Name   string         `json:"name"`
	Mode   string         `json:"mode"` // rule | global | direct
	Nodes  []string       `json:"nodes"`
	Groups []ProfileGroup `json:"groups,omitempty"`
	DNS    ProfileDNS     `json:"dns"`
	Rules  []ProfileRule  `json:"rules,omitempty"`
	Final  string         `json:"final,omitempty"`
	// RuleSetURLs: remote rule-set tag -> download URL (from Clash
	// rule-providers). Compiled as remote sets via the proxy.
	RuleSetURLs map[string]string `json:"rule_set_urls,omitempty"`
	// Subscriptions: "name=url" proxy-providers carried from Clash
	// YAML so the app can offer them as remote resources.
	Subscriptions []string `json:"subscriptions,omitempty"`
	// Skipped: Clash entries the converter could not carry over,
	// surfaced to the user instead of silently dropped.
	Skipped []string `json:"skipped,omitempty"`
	// ExternalAccess exposes clash API + mixed proxy on the LAN.
	ExternalAccess bool `json:"external_access,omitempty"`
}

type ProfileGroup struct {
	Tag       string   `json:"tag"`
	Type      string   `json:"type"` // selector | urltest
	Outbounds []string `json:"outbounds"`
	// DefaultTag, not Default: gobind would emit an ObjC property
	// named "default", a C keyword, and the generated header does
	// not compile (Codemagic 2026-12-28, Core.objc.h:259).
	DefaultTag string `json:"default,omitempty"`
	URL        string `json:"url,omitempty"`
	Interval   string `json:"interval,omitempty"`
}

type ProfileDNS struct {
	FakeIP   bool   `json:"fake_ip"`
	Remote   string `json:"remote"` // DoH server IP/host, via proxy
	Local    string `json:"local"`  // DoH server IP/host, direct (CN domains)
	CNDirect bool   `json:"cn_direct"`
}

type ProfileRule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	Port          []int    `json:"port,omitempty"`
	Protocol      string   `json:"protocol,omitempty"`
	RuleSet       []string `json:"rule_set,omitempty"`
	GeoIP         string   `json:"geoip,omitempty"`   // e.g. "cn" -> geoip-cn rule set
	Geosite       string   `json:"geosite,omitempty"` // e.g. "cn" -> geosite-cn rule set
	Outbound      string   `json:"outbound"`
}

const (
	geoipCNURL   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
	geositeCNURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
)

// DefaultProfile builds the starter profile from pasted links: every
// sing-box node, one selector group "Proxy", fake-ip on, CN direct.
func DefaultProfile(linksBlob string) (string, error) {
	var links []string
	var tags []string
	seen := map[string]bool{}
	for _, line := range strings.Split(linksBlob, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "://") {
			continue
		}
		n, err := ParseLink(line)
		if err != nil || n.Engine() != "singbox" {
			continue
		}
		links = append(links, line)
		tag := uniqueTag(n.Name, seen)
		tags = append(tags, tag)
	}
	if len(links) == 0 {
		return "", fmt.Errorf("no sing-box nodes (hysteria2/anytls/vless) in links")
	}
	prof := Profile{
		Name:  "mao",
		Mode:  "rule",
		Nodes: links,
		Groups: []ProfileGroup{
			{Tag: "Proxy", Type: "selector", Outbounds: append(tags, "direct"), DefaultTag: tags[0]},
			{Tag: "Auto", Type: "urltest", Outbounds: tags, URL: "https://www.gstatic.com/generate_204", Interval: "3m"},
		},
		DNS:   ProfileDNS{FakeIP: true, Remote: "1.1.1.1", Local: "223.5.5.5", CNDirect: true},
		Final: "Proxy",
		Rules: []ProfileRule{
			{DomainSuffix: []string{"example.com"}, Outbound: "direct"},
		},
	}
	b, err := json.MarshalIndent(prof, "", "  ")
	return string(b), err
}

func uniqueTag(name string, seen map[string]bool) string {
	tag := strings.TrimSpace(name)
	if tag == "" {
		tag = "node"
	}
	base := tag
	for i := 2; seen[tag]; i++ {
		tag = fmt.Sprintf("%s-%d", base, i)
	}
	seen[tag] = true
	return tag
}

// BuildProfile compiles profile JSON to {"engine":"singbox","config":...}
// for the extension, validating every reference on the way.
func BuildProfile(profileJSON string) (string, error) {
	var prof Profile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return "", fmt.Errorf("profile is not valid JSON: %w", err)
	}
	cfg, err := prof.compile()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]string{"engine": "singbox", "config": cfg})
	return string(b), err
}

func (prof *Profile) compile() (string, error) {
	if prof.Mode == "" {
		prof.Mode = "rule"
	}
	if prof.Mode != "rule" && prof.Mode != "global" && prof.Mode != "direct" {
		return "", fmt.Errorf("mode must be rule, global or direct, got %q", prof.Mode)
	}
	if len(prof.Nodes) == 0 {
		return "", fmt.Errorf("profile has no nodes")
	}
	seen := map[string]bool{"direct": true, "block": true}
	var outbounds []any
	var nodeTags []string
	for _, link := range prof.Nodes {
		n, err := ParseLink(strings.TrimSpace(link))
		if err != nil {
			return "", fmt.Errorf("bad node link: %w", err)
		}
		if n.Engine() != "singbox" {
			return "", fmt.Errorf("node %s is %s; profiles run sing-box nodes only (tsubasa nodes start from the node list)", n.Name, n.Protocol)
		}
		tag := uniqueTag(n.Name, seen)
		nodeTags = append(nodeTags, tag)
		out, err := n.outboundTag(tag)
		if err != nil {
			return "", err
		}
		outbounds = append(outbounds, out)
	}
	known := map[string]bool{"direct": true, "block": true}
	for _, t := range nodeTags {
		known[t] = true
	}
	for _, g := range prof.Groups {
		if g.Tag == "" || known[g.Tag] && g.Tag != "direct" && g.Tag != "block" {
			// group tag colliding with a node tag is ambiguous
			if g.Tag == "" {
				return "", fmt.Errorf("group with empty tag")
			}
		}
		known[g.Tag] = true
	}
	for _, g := range prof.Groups {
		if g.Type != "selector" && g.Type != "urltest" {
			return "", fmt.Errorf("group %s: type must be selector or urltest", g.Tag)
		}
		if len(g.Outbounds) == 0 {
			return "", fmt.Errorf("group %s has no outbounds", g.Tag)
		}
		for _, ref := range g.Outbounds {
			if !known[ref] {
				return "", fmt.Errorf("group %s references unknown outbound %q", g.Tag, ref)
			}
		}
		grp := map[string]any{"type": g.Type, "tag": g.Tag, "outbounds": g.Outbounds}
		if g.Type == "selector" && g.DefaultTag != "" {
			grp["default"] = g.DefaultTag
		}
		if g.Type == "urltest" {
			url := g.URL
			if url == "" {
				url = "https://www.gstatic.com/generate_204"
			}
			interval := g.Interval
			if interval == "" {
				interval = "3m"
			}
			grp["url"] = url
			grp["interval"] = interval
			grp["tolerance"] = 50
		}
		outbounds = append(outbounds, grp)
	}
	outbounds = append(outbounds,
		map[string]any{"type": "direct", "tag": "direct"},
		map[string]any{"type": "block", "tag": "block"})

	final := prof.Final
	if final == "" {
		if len(prof.Groups) > 0 {
			final = prof.Groups[0].Tag
		} else {
			final = nodeTags[0]
		}
	}
	if !known[final] {
		return "", fmt.Errorf("final references unknown outbound %q", final)
	}
	proxyTag := final
	if prof.Mode == "direct" {
		proxyTag = "direct"
	}

	// DNS: remote DoH through the proxy (foreign domains, no leak),
	// local DoH direct for CN domains (fast CDN scheduling), fake-ip
	// for everything else so routing sees domains, not polluted IPs.
	remote := prof.DNS.Remote
	if remote == "" {
		remote = "1.1.1.1"
	}
	local := prof.DNS.Local
	if local == "" {
		local = "223.5.5.5"
	}
	// No "detour": "direct" on dns-local: sing-box v1.12 refuses to
	// start with it ("detour to an empty direct outbound makes no
	// sense", verified with the real binary 2026-12-28 — this alone
	// killed every sing-box node on the phone while `sing-box check`
	// passed). Omitting detour already means direct.
	dnsRemote := map[string]any{"type": "https", "tag": "dns-remote", "server": remote}
	if proxyTag != "direct" {
		// Same trap as dns-local: in direct mode proxyTag is
		// "direct" and an explicit detour to it is fatal at start.
		dnsRemote["detour"] = proxyTag
	}
	dnsServers := []any{
		dnsRemote,
		map[string]any{"type": "https", "tag": "dns-local", "server": local},
		map[string]any{"type": "local", "tag": "dns-system"},
	}
	var dnsRules []any
	needRuleSets := prof.DNS.CNDirect && prof.Mode == "rule"
	if needRuleSets {
		dnsRules = append(dnsRules, map[string]any{"rule_set": "geosite-cn", "server": "dns-local"})
	}
	if prof.DNS.FakeIP {
		dnsServers = append(dnsServers, map[string]any{
			"type": "fakeip", "tag": "dns-fakeip",
			"inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18",
		})
		dnsRules = append(dnsRules, map[string]any{
			"query_type": []string{"A", "AAAA"}, "server": "dns-fakeip",
		})
	}
	dns := map[string]any{
		"servers": dnsServers, "final": "dns-remote", "strategy": "prefer_ipv4",
	}
	if len(dnsRules) > 0 {
		dns["rules"] = dnsRules
	}

	// Route rules.
	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"ip_is_private": true, "outbound": "direct"},
	}
	ruleSets := map[string]string{}
	for tag, u := range prof.RuleSetURLs {
		ruleSets[tag] = u
	}
	addRuleSet := func(tag, url string) {
		ruleSets[tag] = url
	}
	if needRuleSets {
		addRuleSet("geosite-cn", geositeCNURL)
		addRuleSet("geoip-cn", geoipCNURL)
	}
	for i, r := range prof.Rules {
		if r.Outbound == "" || !known[r.Outbound] {
			return "", fmt.Errorf("rule %d references unknown outbound %q", i+1, r.Outbound)
		}
		rule := map[string]any{"outbound": r.Outbound}
		if len(r.Domain) > 0 {
			rule["domain"] = r.Domain
		}
		if len(r.DomainSuffix) > 0 {
			rule["domain_suffix"] = r.DomainSuffix
		}
		if len(r.DomainKeyword) > 0 {
			rule["domain_keyword"] = r.DomainKeyword
		}
		if len(r.IPCIDR) > 0 {
			rule["ip_cidr"] = r.IPCIDR
		}
		if len(r.Port) > 0 {
			rule["port"] = r.Port
		}
		if r.Protocol != "" {
			rule["protocol"] = r.Protocol
		}
		sets := append([]string{}, r.RuleSet...)
		if r.GeoIP != "" {
			tag := "geoip-" + r.GeoIP
			addRuleSet(tag, "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/"+tag+".srs")
			sets = append(sets, tag)
		}
		if r.Geosite != "" {
			tag := "geosite-" + r.Geosite
			addRuleSet(tag, "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/"+tag+".srs")
			sets = append(sets, tag)
		}
		if len(sets) > 0 {
			rule["rule_set"] = sets
		}
		if len(rule) == 1 {
			return "", fmt.Errorf("rule %d has no matcher (domain/domain_suffix/ip_cidr/geoip/...)", i+1)
		}
		rules = append(rules, rule)
	}
	if prof.Mode == "rule" && prof.DNS.CNDirect {
		rules = append(rules,
			map[string]any{"rule_set": "geosite-cn", "outbound": "direct"},
			map[string]any{"rule_set": "geoip-cn", "outbound": "direct"})
	}
	route := map[string]any{
		"rules": rules, "final": proxyTag,
		"auto_detect_interface": true, "default_domain_resolver": "dns-local",
	}
	if len(ruleSets) > 0 {
		var sets []any
		for tag, url := range ruleSets {
			if _, bundled := bundledRuleSets[tag]; bundled {
				// Local file the extension writes from the embedded
				// copy before start (WriteRuleSets). A remote set
				// whose first download fails aborts the whole
				// service start in sing-box, so the CN sets the
				// default profile always needs must not be remote.
				sets = append(sets, map[string]any{
					"type": "local", "tag": tag, "format": "binary",
					"path": "rulesets/" + tag + ".srs",
				})
				continue
			}
			sets = append(sets, map[string]any{
				"type": "remote", "tag": tag, "format": "binary",
				"url": url, "download_detour": proxyTag, "update_interval": "7d",
			})
		}
		route["rule_set"] = sets
	}

	inbounds := []any{map[string]any{
		"type": "tun", "tag": "tun-in",
		"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
		"mtu":     1400, "auto_route": true, "strict_route": true, "stack": "gvisor",
	}}
	if prof.ExternalAccess {
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": "mixed-in",
			"listen": "0.0.0.0", "listen_port": 7890,
		})
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": "info", "timestamp": true},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     route,
		"experimental": map[string]any{
			"cache_file": map[string]any{"enabled": true, "store_fakeip": true},
			// Local-only dashboard API (traffic/connections) for the
			// app home page; never exposed off-device.
			"clash_api": map[string]any{
				"external_controller": controllerAddr(prof.ExternalAccess),
				"default_mode":        prof.Mode,
			},
		},
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

func controllerAddr(external bool) string {
	if external {
		return "0.0.0.0:9090"
	}
	return "127.0.0.1:9090"
}
