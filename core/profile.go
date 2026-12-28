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
	"net"
	"net/url"
	"sort"
	"strconv"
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
	// GlobalOutbound: node/group picked on the global-mode page.
	// Global mode sends everything there and skips user rules.
	GlobalOutbound string `json:"global_outbound,omitempty"`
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
	// Clash YAML full-field carry-over (dns/sniffer/tun/log etc.),
	// mapped to sing-box in compile. Pointers distinguish unset
	// (use defaults) from an explicit false in the YAML.
	LogLevel           string  `json:"log_level,omitempty"`
	MixedPort          int     `json:"mixed_port,omitempty"`
	ExternalController string  `json:"external_controller,omitempty"`
	Secret             string  `json:"secret,omitempty"`
	Sniffer            *bool   `json:"sniffer,omitempty"`
	Tun                TunOpts `json:"tun,omitempty"`
	IPv6               *bool   `json:"ipv6,omitempty"`
	// RejectAAAA: answer AAAA queries with reject (Stash 网络设置).
	RejectAAAA *bool `json:"reject_aaaa,omitempty"`
	// HappyEyeballs: route default_domain_strategy prefer_ipv4 +
	// default_fallback_delay, sing-box dual-stack dial racing.
	HappyEyeballs *bool `json:"happy_eyeballs,omitempty"`
	// Hosts: Clash top-level hosts map, domain -> IP list.
	// Compiled to a sing-box hosts DNS server (predefined).
	Hosts map[string][]string `json:"hosts,omitempty"`
	// NodeMeta: per-node form fields from the add-proxy page
	// (proxy chain, interface, remark, delay-test URL), keyed by
	// node tag. DialerProxy compiles to sing-box detour,
	// InterfaceName to bind_interface.
	NodeMeta map[string]NodeMeta `json:"node_meta,omitempty"`
	// MitM: injected by the app at start from the MitM page
	// (never stored in the YAML); compiles to intercept route
	// rules plus a loopback upstream inbound. See mitm.go.
	MitM *ProfileMitM `json:"mitm,omitempty"`
}

type NodeMeta struct {
	DialerProxy   string `json:"dialer_proxy,omitempty"`
	InterfaceName string `json:"interface_name,omitempty"`
	Remark        string `json:"remark,omitempty"`
	DelayTestURL  string `json:"delay_test_url,omitempty"`
}

type TunOpts struct {
	Enable      *bool  `json:"enable,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
	Stack       string `json:"stack,omitempty"`
	AutoRoute   *bool  `json:"auto_route,omitempty"`
	StrictRoute *bool  `json:"strict_route,omitempty"`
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
	// Use: proxy-provider names whose fetched nodes join this
	// group (Clash use:). Members materialise on provider fetch.
	Use []string `json:"use,omitempty"`
	// Filter/ExcludeFilter: Clash group regexes matched against
	// node names (region groups: filter "(?i)香港|HK"). Applied
	// to include-all members and to provider nodes joining via Use.
	Filter        string `json:"filter,omitempty"`
	ExcludeFilter string `json:"exclude_filter,omitempty"`
	IncludeAll    bool   `json:"include_all,omitempty"`
}

type ProfileDNS struct {
	FakeIP   bool   `json:"fake_ip"`
	Remote   string `json:"remote"` // DoH server IP/host, via proxy
	Local    string `json:"local"`  // DoH server IP/host, direct (CN domains)
	CNDirect bool   `json:"cn_direct"`
	// Full Clash dns carry-over (Stash/Clash-Client DNS page fields).
	Enable           *bool            `json:"enable,omitempty"`
	EnhancedMode     string           `json:"enhanced_mode,omitempty"` // fake-ip | redir-host
	Listen           string           `json:"listen,omitempty"`
	IPv6             *bool            `json:"ipv6,omitempty"`
	UseHosts         *bool            `json:"use_hosts,omitempty"`
	UseSystemHosts   *bool            `json:"use_system_hosts,omitempty"`
	RespectRules     bool             `json:"respect_rules,omitempty"`
	FakeIPRange      string           `json:"fake_ip_range,omitempty"`
	FakeIPRange6     string           `json:"fake_ip_range6,omitempty"`
	FakeIPFilter     []string         `json:"fake_ip_filter,omitempty"`
	FakeIPFilterMode string           `json:"fake_ip_filter_mode,omitempty"` // blacklist | whitelist
	DefaultNS        []string         `json:"default_nameserver,omitempty"`
	Nameserver       []string         `json:"nameserver,omitempty"`
	Fallback         []string         `json:"fallback,omitempty"`
	FallbackFilter   *FallbackFilter  `json:"fallback_filter,omitempty"`
	ProxyServerNS    []string         `json:"proxy_server_nameserver,omitempty"`
	DirectNS         []string         `json:"direct_nameserver,omitempty"`
	DirectNSFollow   bool             `json:"direct_nameserver_follow_policy,omitempty"`
	NameserverPolicy NameserverPolicy `json:"nameserver_policy,omitempty"`
	SkipCertVerify   *bool            `json:"skip_cert_verify,omitempty"`
	UserAgent        string           `json:"user_agent,omitempty"`
}

type FallbackFilter struct {
	GeoIP     *bool    `json:"geoip,omitempty"`
	GeoIPCode string   `json:"geoip_code,omitempty"`
	IPCIDR    []string `json:"ipcidr,omitempty"`
	Domain    []string `json:"domain,omitempty"`
}

// NameserverPolicy maps a domain/geosite key to its DNS servers.
// Clash YAML allows a single string or a list per key, and older
// mao profiles stored a plain string, so unmarshal accepts both.
type NameserverPolicy map[string][]string

func (p *NameserverPolicy) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := NameserverPolicy{}
	for k, v := range raw {
		var list []string
		if err := json.Unmarshal(v, &list); err == nil {
			out[k] = list
			continue
		}
		var single string
		if err := json.Unmarshal(v, &single); err != nil {
			return err
		}
		out[k] = []string{single}
	}
	*p = out
	return nil
}

func (d ProfileDNS) fakeIPEnabled() bool {
	if d.EnhancedMode != "" {
		return d.EnhancedMode == "fake-ip"
	}
	return d.FakeIP
}

func (d ProfileDNS) enabled() bool { return d.Enable == nil || *d.Enable }

type ProfileRule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	Network       string   `json:"network,omitempty"`
	ProcessName   []string `json:"process_name,omitempty"`
	ProcessPath   []string `json:"process_path,omitempty"`
	UID           []int    `json:"uid,omitempty"`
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
		if err != nil {
			continue
		}
		links = append(links, line)
		tag := uniqueTag(n.Name, seen)
		tags = append(tags, tag)
	}
	if len(links) == 0 {
		return "", fmt.Errorf("no supported nodes in links")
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
	cfg, manifest, tsubasa, err := prof.compile()
	if err != nil {
		return "", err
	}
	manifestJSON := "{}"
	if len(manifest) > 0 {
		mb, merr := json.Marshal(manifest)
		if merr != nil {
			return "", merr
		}
		manifestJSON = string(mb)
	}
	tsubasaJSON := "{}"
	if len(tsubasa) > 0 {
		tb, terr := json.Marshal(tsubasa)
		if terr != nil {
			return "", terr
		}
		tsubasaJSON = string(tb)
	}
	out := map[string]string{
		"engine": "singbox", "config": cfg, "rulesets": manifestJSON,
		"tsubasa": tsubasaJSON}
	if prof.MitM != nil && prof.MitM.Enabled {
		out["mitmUpstream"] = fmt.Sprintf("%d", mitmUpstreamPort(&prof))
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// compile returns the sing-box config plus a rule-set download
// manifest (tag to URL) for every non-bundled set. All sets are
// compiled as LOCAL files: sing-box remote sets fetch
// synchronously in Router.Start (concurrency 5, no HTTP timeout,
// cache_file off so every start refetches) through
// download_detour, and a slow/dead detour hangs the whole tunnel
// in "connecting" (真机 2026-12-28: WARN router initialize
// rule-set take too much time). The extension prefetches the
// manifest with timeouts before start instead (WriteRuleSets).
func (prof *Profile) compile() (string, map[string]string, map[string]string, error) {
	if prof.Mode == "" {
		prof.Mode = "rule"
	}
	if prof.Mode != "rule" && prof.Mode != "global" && prof.Mode != "direct" {
		return "", nil, nil, fmt.Errorf("mode must be rule, global or direct, got %q", prof.Mode)
	}
	if len(prof.Nodes) == 0 {
		return "", nil, nil, fmt.Errorf("profile has no nodes")
	}
	seen := map[string]bool{"direct": true, "block": true}
	var outbounds []any
	var nodeTags []string
	tsubasaTags := map[string]bool{}
	tsubasaConfigs := map[string]string{}
	skippedTags := map[string]bool{}
	for _, link := range prof.Nodes {
		n, err := ParseLink(strings.TrimSpace(link))
		if err != nil {
			return "", nil, nil, fmt.Errorf("bad node link: %w", err)
		}
		tag := uniqueTag(n.Name, seen)
		nodeTags = append(nodeTags, tag)
		if n.Protocol == "snell" {
			// Mihomo-native only; the sing-box fallback cannot dial
			// it. Skip the outbound (groups/rules referencing it are
			// pruned below) instead of failing the whole compile.
			skippedTags[tag] = true
			continue
		}
		if !n.SupportedBySingBox() {
			// tsubasa as a sing-box outbound: yamabiko proxy mode
			// runs inside the extension on a loopback SOCKS5 port
			// and sing-box dials it like any node, so groups,
			// rules and urltest select it freely. One proxy
			// instance at a time (mobile.Start); the extension
			// restarts it with the chosen node's TOML on select.
			tsubasaTags[tag] = true
			toml, terr := n.YamabikoProxyConfig()
			if terr != nil {
				return "", nil, nil, terr
			}
			tsubasaConfigs[tag] = toml
			outbounds = append(outbounds, map[string]any{
				"type": "socks", "tag": tag, "server": "127.0.0.1",
				"server_port": TsubasaSocksPort, "version": "5",
			})
			continue
		}
		out, err := n.outboundTag(tag)
		if err != nil {
			return "", nil, nil, err
		}
		if meta, ok := prof.NodeMeta[tag]; ok {
			if meta.DialerProxy != "" && meta.DialerProxy != tag {
				// Proxy chain: dial this node through another
				// outbound/group. DIRECT means no detour key.
				if meta.DialerProxy == "DIRECT" {
					delete(out, "detour")
				} else {
					out["detour"] = meta.DialerProxy
				}
			}
			if meta.InterfaceName != "" {
				out["bind_interface"] = meta.InterfaceName
			}
		}
		outbounds = append(outbounds, out)
	}
	if len(outbounds) == 0 {
		return "", nil, nil, fmt.Errorf("profile has no nodes")
	}
	known := map[string]bool{"direct": true, "block": true}
	for _, t := range nodeTags {
		known[t] = true
	}
	for _, g := range prof.Groups {
		if g.Tag == "" || known[g.Tag] && g.Tag != "direct" && g.Tag != "block" {
			// group tag colliding with a node tag is ambiguous
			if g.Tag == "" {
				return "", nil, nil, fmt.Errorf("group with empty tag")
			}
		}
		known[g.Tag] = true
	}
	for _, g := range prof.Groups {
		if g.Type != "selector" && g.Type != "urltest" {
			return "", nil, nil, fmt.Errorf("group %s: type must be selector or urltest", g.Tag)
		}
		if len(g.Outbounds) == 0 && len(g.Use) == 0 {
			return "", nil, nil, fmt.Errorf("group %s has no outbounds", g.Tag)
		}
		for _, ref := range g.Outbounds {
			if !known[ref] {
				return "", nil, nil, fmt.Errorf("group %s references unknown outbound %q", g.Tag, ref)
			}
		}
		var members []string
		for _, m := range g.Outbounds {
			if !skippedTags[m] {
				members = append(members, m)
			}
		}
		if len(members) == 0 {
			members = []string{"direct"}
		}
		grp := map[string]any{"type": g.Type, "tag": g.Tag, "outbounds": members}
		if g.Type == "selector" && g.DefaultTag != "" {
			def := g.DefaultTag
			if skippedTags[def] {
				def = members[0]
			}
			grp["default"] = def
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
		return "", nil, nil, fmt.Errorf("final references unknown outbound %q", final)
	}
	if skippedTags[final] {
		if len(prof.Groups) > 0 {
			final = prof.Groups[0].Tag
		} else {
			final = "direct"
		}
	}
	proxyTag := final
	if prof.Mode == "direct" {
		proxyTag = "direct"
	}
	if prof.Mode == "global" && prof.GlobalOutbound != "" &&
		known[prof.GlobalOutbound] && !skippedTags[prof.GlobalOutbound] {
		proxyTag = prof.GlobalOutbound
	}

	// DNS, Clash/mihomo semantics mapped to sing-box:
	// nameserver = primary (direct unless respect-rules), fallback
	// = foreign resolver through the proxy, default-nameserver =
	// bootstrap for DoH hostnames, proxy-server-nameserver =
	// resolves outbound server domains (route default resolver),
	// nameserver-policy pins domains/geosites to specific servers,
	// hosts predefined answers, fake-ip for A/AAAA so routing sees
	// domains. No detour "direct" anywhere: sing-box v1.12 FATALs
	// at start on it ("detour to an empty direct outbound"), while
	// check passes; omitting detour already means direct.
	dnsCfg := prof.DNS
	remote := dnsCfg.Remote
	if remote == "" {
		remote = "1.1.1.1"
	}
	local := dnsCfg.Local
	if local == "" {
		local = "223.5.5.5"
	}
	var dnsServers []any
	var dnsRules []any
	var addRuleSetLater []string
	needRuleSets := dnsCfg.CNDirect && prof.Mode == "rule" && dnsCfg.enabled()
	defaultResolver := "dns-local"
	strategy := "prefer_ipv4"
	if dnsCfg.IPv6 != nil && !*dnsCfg.IPv6 {
		strategy = "ipv4_only"
	}
	if !dnsCfg.enabled() {
		dnsServers = []any{map[string]any{"type": "local", "tag": "dns-system"}}
		defaultResolver = "dns-system"
	} else {
		bootstrapTag := ""
		for i, entry := range dnsCfg.DefaultNS {
			tag := fmt.Sprintf("dns-default-%d", i)
			if i == 0 {
				bootstrapTag = tag
			}
			dnsServers = append(dnsServers, dnsServerEntry(entry, tag, "", "", known))
		}
		nsDetour := ""
		if dnsCfg.RespectRules {
			nsDetour = proxyTag
		}
		nsEntries := dnsCfg.Nameserver
		if len(nsEntries) == 0 {
			nsEntries = []string{"https://" + local + "/dns-query"}
		}
		for i, entry := range nsEntries {
			tag := "dns-local"
			if i > 0 {
				tag = fmt.Sprintf("dns-ns-%d", i)
			}
			dnsServers = append(dnsServers, dnsServerEntry(entry, tag, nsDetour, bootstrapTag, known))
		}
		fbEntries := dnsCfg.Fallback
		if len(fbEntries) == 0 {
			fbEntries = []string{"https://" + remote + "/dns-query"}
		}
		for i, entry := range fbEntries {
			tag := "dns-remote"
			if i > 0 {
				tag = fmt.Sprintf("dns-fb-%d", i)
			}
			dnsServers = append(dnsServers, dnsServerEntry(entry, tag, proxyTag, bootstrapTag, known))
		}
		for i, entry := range dnsCfg.ProxyServerNS {
			tag := fmt.Sprintf("dns-proxy-%d", i)
			if i == 0 {
				defaultResolver = tag
			}
			dnsServers = append(dnsServers, dnsServerEntry(entry, tag, "", bootstrapTag, known))
		}
		directTag := "dns-local"
		for i, entry := range dnsCfg.DirectNS {
			tag := fmt.Sprintf("dns-direct-%d", i)
			if i == 0 {
				directTag = tag
			}
			dnsServers = append(dnsServers, dnsServerEntry(entry, tag, "", bootstrapTag, known))
		}
		dnsServers = append(dnsServers, map[string]any{"type": "local", "tag": "dns-system"})
		// hosts: predefined answers win over everything.
		if len(prof.Hosts) > 0 && (dnsCfg.UseHosts == nil || *dnsCfg.UseHosts) {
			predefined := map[string][]string{}
			var domains []string
			for domain, ips := range prof.Hosts {
				predefined[domain] = ips
				domains = append(domains, domain)
			}
			sort.Strings(domains)
			dnsServers = append(dnsServers, map[string]any{
				"type": "hosts", "tag": "dns-hosts", "predefined": predefined})
			dnsRules = append(dnsRules, map[string]any{
				"domain": domains, "server": "dns-hosts"})
		}
		// nameserver-policy: pin to the configured server, not
		// blindly dns-local (the old code ignored the value).
		policyServers := map[string]string{}
		policyTag := func(entry string) string {
			if tag, ok := policyServers[entry]; ok {
				return tag
			}
			tag := fmt.Sprintf("dns-policy-%d", len(policyServers))
			policyServers[entry] = tag
			dnsServers = append(dnsServers,
				dnsServerEntry(entry, tag, nsDetour, bootstrapTag, known))
			return tag
		}
		policyKeys := make([]string, 0, len(dnsCfg.NameserverPolicy))
		for k := range dnsCfg.NameserverPolicy {
			policyKeys = append(policyKeys, k)
		}
		sort.Strings(policyKeys)
		for _, key := range policyKeys {
			servers := dnsCfg.NameserverPolicy[key]
			if len(servers) == 0 {
				continue
			}
			rule := map[string]any{"server": policyTag(servers[0])}
			switch {
			case strings.HasPrefix(key, "geosite:"):
				tag := "geosite-" + strings.TrimPrefix(key, "geosite:")
				rule["rule_set"] = tag
				addRuleSetLater = append(addRuleSetLater, tag)
			case strings.HasPrefix(key, "rule-set:"):
				rule["rule_set"] = sanitizeTag(strings.TrimPrefix(key, "rule-set:"))
			default:
				rule["domain_suffix"] = []string{
					strings.TrimPrefix(strings.TrimPrefix(key, "+."), "*.")}
			}
			dnsRules = append(dnsRules, rule)
		}
		if needRuleSets {
			dnsRules = append(dnsRules, map[string]any{
				"rule_set": "geosite-cn", "server": directTag})
		}
		// fallback-filter domain list goes straight to fallback;
		// geoip/ipcidr filtering is approximated by the CN split
		// above plus final=dns-remote (sing-box cannot race two
		// resolvers and compare result IPs like mihomo).
		if ff := dnsCfg.FallbackFilter; ff != nil && len(ff.Domain) > 0 {
			var suffixes []string
			for _, d := range ff.Domain {
				suffixes = append(suffixes,
					strings.TrimPrefix(strings.TrimPrefix(d, "+."), "*."))
			}
			dnsRules = append(dnsRules, map[string]any{
				"domain_suffix": suffixes, "server": "dns-remote"})
		}
		if dnsCfg.fakeIPEnabled() {
			range4 := dnsCfg.FakeIPRange
			if range4 == "" {
				range4 = "198.18.0.0/15"
			}
			range6 := dnsCfg.FakeIPRange6
			if range6 == "" {
				range6 = "fc00::/18"
			}
			dnsServers = append(dnsServers, map[string]any{
				"type": "fakeip", "tag": "dns-fakeip",
				"inet4_range": range4, "inet6_range": range6,
			})
			if dnsCfg.FakeIPFilterMode == "whitelist" {
				// Only listed domains get fake IPs.
				var suffixes []string
				for _, f := range dnsCfg.FakeIPFilter {
					f = strings.TrimSpace(f)
					if f == "" || strings.HasPrefix(f, "geosite:") {
						continue
					}
					suffixes = append(suffixes,
						strings.TrimPrefix(strings.TrimPrefix(f, "+."), "*."))
				}
				if len(suffixes) > 0 {
					dnsRules = append(dnsRules, map[string]any{
						"domain_suffix": suffixes,
						"query_type":    []string{"A", "AAAA"},
						"server":        "dns-fakeip"})
				}
			} else {
				// blacklist (default): filter domains resolve for
				// real, never fake (LAN/NTP/STUN entries).
				for _, f := range dnsCfg.FakeIPFilter {
					f = strings.TrimSpace(f)
					if f == "" {
						continue
					}
					if strings.HasPrefix(f, "geosite:") {
						tag := "geosite-" + strings.TrimPrefix(f, "geosite:")
						dnsRules = append(dnsRules, map[string]any{
							"rule_set": tag, "server": directTag})
						addRuleSetLater = append(addRuleSetLater, tag)
					} else {
						dnsRules = append(dnsRules, map[string]any{
							"domain_suffix": []string{
								strings.TrimPrefix(strings.TrimPrefix(f, "+."), "*.")},
							"server": directTag})
					}
				}
				dnsRules = append(dnsRules, map[string]any{
					"query_type": []string{"A", "AAAA"}, "server": "dns-fakeip",
				})
			}
		}
	}
	// Skip-cert-verify / UA apply to every encrypted DNS server.
	if dnsCfg.SkipCertVerify != nil && *dnsCfg.SkipCertVerify || dnsCfg.UserAgent != "" {
		for _, srv := range dnsServers {
			m, ok := srv.(map[string]any)
			if !ok {
				continue
			}
			typ, _ := m["type"].(string)
			if typ != "https" && typ != "tls" && typ != "quic" {
				continue
			}
			if dnsCfg.SkipCertVerify != nil && *dnsCfg.SkipCertVerify {
				m["tls"] = map[string]any{"enabled": true, "insecure": true}
			}
			if dnsCfg.UserAgent != "" && typ == "https" {
				m["headers"] = map[string]any{"User-Agent": dnsCfg.UserAgent}
			}
		}
	}
	if prof.RejectAAAA != nil && *prof.RejectAAAA {
		dnsRules = append([]any{map[string]any{
			"query_type": []string{"AAAA"}, "action": "reject",
		}}, dnsRules...)
	}
	dnsFinal := "dns-remote"
	if !dnsCfg.enabled() {
		dnsFinal = "dns-system"
	}
	dns := map[string]any{
		"servers": dnsServers, "final": dnsFinal, "strategy": strategy,
	}
	if len(dnsRules) > 0 {
		dns["rules"] = dnsRules
	}

	// Route rules.
	rules := []any{}
	// Always sniff: domain rules must see TLS SNI / HTTP Host for
	// traffic that arrives by IP (DoH clients, QUIC, direct IPs).
	// Clash sniffer.enable=false still routes by fake-ip domain;
	// sing-box without sniff sends those flows to final only.
	rules = append(rules, map[string]any{"action": "sniff"})
	if dnsCfg.enabled() {
		rules = append(rules,
			map[string]any{"protocol": "dns", "action": "hijack-dns"})
	}
	// MitM intercept rules sit right after sniff/hijack-dns so
	// they win over user split rules (Surge semantics: listed
	// hostnames decrypt regardless of policy), but only match
	// tun-in flows; upstream re-entry cannot loop.
	if prof.MitM != nil && prof.MitM.Enabled {
		rules = append(rules, mitmRouteRules(prof.MitM)...)
	}
	rules = append(rules,
		map[string]any{"ip_is_private": true, "outbound": "direct"})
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
	for _, tag := range addRuleSetLater {
		if strings.HasPrefix(tag, "geosite-") {
			addRuleSet(tag, "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/"+tag+".srs")
		}
	}
	seenRules := map[string]bool{}
	hasGeositeCN := false
	hasGeoIPCN := false
	userRules := prof.Rules
	if prof.Mode != "rule" {
		// Global/direct: everything follows final, user split
		// rules must not divert traffic (global picker bug).
		userRules = nil
	}
	for i, r := range userRules {
		// Exact duplicates (screenshot 2026-12-28: GEOSITE cn
		// twice) collapse to one; first occurrence wins so rule
		// order semantics stay.
		if key, err := json.Marshal(r); err == nil {
			k := strings.ToLower(string(key))
			if seenRules[k] {
				continue
			}
			seenRules[k] = true
		}
		if strings.EqualFold(r.Geosite, "cn") && r.Outbound == "direct" {
			hasGeositeCN = true
		}
		if strings.EqualFold(r.GeoIP, "cn") && r.Outbound == "direct" {
			hasGeoIPCN = true
		}
		if r.Outbound == "" || !known[r.Outbound] {
			return "", nil, nil, fmt.Errorf("rule %d references unknown outbound %q", i+1, r.Outbound)
		}
		outbound := r.Outbound
		if tsubasaTags[outbound] || skippedTags[outbound] {
			outbound = proxyTag
		}
		rule := map[string]any{"outbound": outbound}
		if len(r.Domain) > 0 {
			rule["domain"] = r.Domain
		}
		if len(r.DomainSuffix) > 0 {
			rule["domain_suffix"] = r.DomainSuffix
		}
		if len(r.DomainKeyword) > 0 {
			rule["domain_keyword"] = r.DomainKeyword
		}
		if len(r.DomainRegex) > 0 {
			rule["domain_regex"] = r.DomainRegex
		}
		if r.Network != "" {
			rule["network"] = r.Network
		}
		if len(r.ProcessName) > 0 {
			rule["process_name"] = r.ProcessName
		}
		if len(r.ProcessPath) > 0 {
			rule["process_path"] = r.ProcessPath
		}
		if len(r.UID) > 0 {
			rule["user_id"] = r.UID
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
			tag := "geoip-" + strings.ToLower(r.GeoIP)
			addRuleSet(tag, "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/"+tag+".srs")
			sets = append(sets, tag)
		}
		if r.Geosite != "" {
			tag := "geosite-" + strings.ToLower(r.Geosite)
			addRuleSet(tag, "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/"+tag+".srs")
			sets = append(sets, tag)
		}
		if len(sets) > 0 {
			rule["rule_set"] = sets
		}
		if len(rule) == 1 {
			return "", nil, nil, fmt.Errorf("rule %d has no matcher (domain/domain_suffix/ip_cidr/geoip/...)", i+1)
		}
		rules = append(rules, rule)
	}
	if prof.Mode == "rule" && prof.DNS.CNDirect {
		// Built-in CN-direct only for the half the user rules do
		// not already cover, else the list shows GEOSITE cn twice.
		if !hasGeositeCN {
			rules = append(rules,
				map[string]any{"rule_set": "geosite-cn", "outbound": "direct"})
		}
		if !hasGeoIPCN {
			rules = append(rules,
				map[string]any{"rule_set": "geoip-cn", "outbound": "direct"})
		}
	}
	route := map[string]any{
		"rules": rules, "final": proxyTag,
		"auto_detect_interface": true, "default_domain_resolver": defaultResolver,
	}
	if prof.HappyEyeballs == nil || *prof.HappyEyeballs {
		// Happy Eyeballs: prefer IPv4, race the other family
		// after 300ms (sing-box resolver strategy +
		// default_fallback_delay; there is no route-level
		// default_domain_strategy field in v1.12).
		route["default_domain_resolver"] = map[string]any{
			"server": defaultResolver, "strategy": "prefer_ipv4",
		}
		route["default_fallback_delay"] = "300ms"
	}
	manifest := map[string]string{}
	if len(ruleSets) > 0 {
		var sets []any
		for tag, url := range ruleSets {
			// Every set is a local file. Bundled CN sets are
			// written from the embedded copy; the rest go in
			// the manifest for WriteRuleSets to prefetch with
			// timeouts before start. A sing-box remote set
			// fetches synchronously during Router.Start with
			// no HTTP timeout through download_detour, so one
			// slow detour (or 27 sets through a chain node)
			// hangs the tunnel in connecting indefinitely.
			sets = append(sets, map[string]any{
				"type": "local", "tag": tag, "format": "binary",
				"path": "rulesets/" + tag + ".srs",
			})
			if !isBundledRuleSet(tag) && url != "" {
				manifest[tag] = url
			}
		}
		route["rule_set"] = sets
	}

	mtu := prof.Tun.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	stack := prof.Tun.Stack
	if stack != "gvisor" && stack != "system" && stack != "mixed" {
		stack = "gvisor"
	}
	autoRoute := prof.Tun.AutoRoute == nil || *prof.Tun.AutoRoute
	strictRoute := prof.Tun.StrictRoute == nil || *prof.Tun.StrictRoute
	inbounds := []any{map[string]any{
		"type": "tun", "tag": "tun-in",
		"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
		"mtu":     mtu, "auto_route": autoRoute, "strict_route": strictRoute, "stack": stack,
	}}
	// One mixed inbound only: external access widens the listen
	// address of the configured mixed port (default 7890).
	if prof.MixedPort > 0 || prof.ExternalAccess {
		port := prof.MixedPort
		if port <= 0 {
			port = 7890
		}
		listen := "127.0.0.1"
		if prof.ExternalAccess {
			listen = "0.0.0.0"
		}
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": "mixed-in",
			"listen": listen, "listen_port": port,
		})
	}
	// MitM upstream re-entry: the interception server CONNECTs
	// back through this loopback mixed inbound so decrypted
	// traffic follows the normal groups/rules/final. Reuse the
	// configured mixed port when one exists.
	if prof.MitM != nil && prof.MitM.Enabled && prof.MixedPort <= 0 && !prof.ExternalAccess {
		inbounds = append(inbounds, map[string]any{
			"type": "mixed", "tag": "mitm-upstream",
			"listen": "127.0.0.1", "listen_port": MitMUpstreamPort,
		})
	}
	cfg := map[string]any{
		// warn, not info: at info sing-box logs every connection and
		// DNS query through WriteLog into the extension, which then
		// rewrote its whole log file per line; under real traffic
		// that churn is a prime suspect for the extension being
		// jetsammed under a minute after connecting (2026-12-28).
		"log":       map[string]any{"level": logLevel(prof.LogLevel), "timestamp": false},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route":     route,
		"experimental": map[string]any{
			// cache_file OFF entirely: with it enabled, sing-box
			// selector Start() restores the previously stored
			// selection from cache.db and ignores the config
			// default (protocol/group/selector.go LoadSelected),
			// so the app UI shows vless-reality selected while
			// final actually dials whatever was picked in an
			// earlier session - connected, no traffic, exit
			// query fails (真机 2026-12-28). The profile default
			// is the source of truth here; fake-ip mappings and
			// rdrc also rebuild per session, and no bbolt mmap
			// helps the extension memory budget.
			"cache_file": map[string]any{"enabled": false},
			// Local-only dashboard API (traffic/connections) for the
			// app home page; never exposed off-device.
			"clash_api": clashAPI(prof),
		},
	}
	b, err := json.Marshal(cfg)
	return string(b), manifest, tsubasaConfigs, err
}

func controllerAddr(external bool) string {
	if external {
		return "0.0.0.0:9090"
	}
	return "127.0.0.1:9090"
}

func logLevel(v string) string {
	switch strings.ToLower(v) {
	case "debug", "info", "warn", "error", "fatal", "panic":
		// info/debug in the extension log every connection through
		// WriteLog; cap at warn unless the user explicitly set it
		// in YAML (then honour it, they asked).
		return strings.ToLower(v)
	}
	return "warn"
}

func clashAPI(prof *Profile) map[string]any {
	addr := prof.ExternalController
	if addr == "" {
		addr = controllerAddr(prof.ExternalAccess)
	}
	api := map[string]any{"external_controller": addr, "default_mode": prof.Mode}
	if prof.Secret != "" {
		api["secret"] = prof.Secret
	}
	return api
}

// dnsServerEntry converts one Clash nameserver entry to a sing-box
// DNS server. Entries: plain IP or host[:port] (UDP), https:// DoH,
// tls:// DoT, quic://, tcp://, system, dhcp://. A trailing
// #<group> fragment (mihomo syntax) pins the detour outbound.
// detour "" or "direct" emits no detour key (fatal at start, see
// compile). Hostname servers get domain_resolver=bootstrapTag when
// default-nameserver provided one.
func dnsServerEntry(entry, tag, detour, bootstrapTag string, known map[string]bool) map[string]any {
	entry = strings.TrimSpace(entry)
	if entry == "" || entry == "system" {
		return map[string]any{"type": "local", "tag": tag}
	}
	if i := strings.LastIndex(entry, "#"); i >= 0 {
		frag := entry[i+1:]
		entry = entry[:i]
		if frag == "DIRECT" {
			detour = ""
		} else if known[frag] {
			detour = frag
		}
	}
	server := map[string]any{"tag": tag}
	host := entry
	if strings.Contains(entry, "://") {
		u, err := url.Parse(entry)
		if err == nil && u.Host != "" {
			host = u.Hostname()
			switch strings.ToLower(u.Scheme) {
			case "https", "http":
				server["type"] = "https"
				if u.Path != "" && u.Path != "/dns-query" {
					server["path"] = u.Path
				}
			case "tls":
				server["type"] = "tls"
			case "quic":
				server["type"] = "quic"
			case "tcp":
				server["type"] = "tcp"
			case "dhcp":
				return map[string]any{"type": "dhcp", "tag": tag}
			default:
				server["type"] = "udp"
			}
			if port := u.Port(); port != "" {
				if n, err := strconv.Atoi(port); err == nil {
					server["server_port"] = n
				}
			}
		}
	}
	if _, ok := server["type"]; !ok {
		server["type"] = "udp"
		if h, port, err := net.SplitHostPort(entry); err == nil {
			host = h
			if n, err := strconv.Atoi(port); err == nil {
				server["server_port"] = n
			}
		}
	}
	server["server"] = strings.Trim(host, "[]")
	if detour != "" && detour != "direct" {
		server["detour"] = detour
	}
	if bootstrapTag != "" && tag != bootstrapTag &&
		net.ParseIP(strings.Trim(host, "[]")) == nil {
		server["domain_resolver"] = bootstrapTag
	}
	return server
}

// mitmUpstreamPort is where the MitM server CONNECTs back into
// sing-box: the configured mixed port when present, else the
// dedicated loopback inbound compile adds.
func mitmUpstreamPort(prof *Profile) int {
	if prof.MixedPort > 0 {
		return prof.MixedPort
	}
	if prof.ExternalAccess {
		return 7890
	}
	return MitMUpstreamPort
}
