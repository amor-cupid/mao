package core

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigIssue is one save-time validation finding. Line is 1-based
// in the text the user edited (0 when not locatable). Severity
// "error" blocks saving; "warning" is shown but does not block.
type ConfigIssue struct {
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// ValidateConfig checks a config about to be saved (Clash YAML or
// mao profile JSON) and returns a JSON array of ConfigIssue.
// Checks: parse errors with line numbers, duplicate node/group
// names and node-vs-group collisions, dangling references from
// groups/rules/final/use/RULE-SET, invalid ports, bad filter
// regexes, missing name/type/server. Proxy types the Mihomo core
// cannot parse are errors (startup would fail on the whole config).
func ValidateConfig(text string) (string, error) {
	trimmed := strings.TrimSpace(text)
	var issues []ConfigIssue
	if trimmed == "" {
		issues = append(issues, ConfigIssue{1, "error", "配置为空"})
	} else if strings.HasPrefix(trimmed, "{") {
		issues = validateProfileJSON(text)
	} else {
		issues = validateClashYAML(text)
	}
	if issues == nil {
		issues = []ConfigIssue{}
	}
	sort.SliceStable(issues, func(i, j int) bool { return issues[i].Line < issues[j].Line })
	b, err := json.Marshal(issues)
	return string(b), err
}

func lineOfOffset(text string, off int64) int {
	if off > int64(len(text)) {
		off = int64(len(text))
	}
	return strings.Count(text[:off], "\n") + 1
}

func validateProfileJSON(text string) []ConfigIssue {
	var prof Profile
	if err := json.Unmarshal([]byte(text), &prof); err != nil {
		line := 0
		if se, ok := err.(*json.SyntaxError); ok {
			line = lineOfOffset(text, se.Offset)
		}
		return []ConfigIssue{{line, "error", "JSON 解析失败: " + err.Error()}}
	}
	var issues []ConfigIssue
	errf := func(format string, a ...any) {
		issues = append(issues, ConfigIssue{0, "error", fmt.Sprintf(format, a...)})
	}
	tags := map[string]bool{"direct": true, "block": true}
	seen := map[string]bool{}
	for _, link := range prof.Nodes {
		n, err := ParseLink(link)
		if err != nil {
			errf("节点链接无法解析: %v", err)
			continue
		}
		if seen[n.Name] {
			errf("节点重名: %s", n.Name)
		}
		seen[n.Name] = true
		tags[n.Name] = true
		if n.Port < 1 || n.Port > 65535 {
			errf("节点 %s 端口无效: %d", n.Name, n.Port)
		}
	}
	for _, g := range prof.Groups {
		if tags[g.Tag] && g.Tag != "direct" && g.Tag != "block" {
			errf("策略组与节点重名或组重名: %s", g.Tag)
		}
		tags[g.Tag] = true
	}
	for _, g := range prof.Groups {
		for _, o := range g.Outbounds {
			if !tags[o] && len(g.Use) == 0 && !g.IncludeAll {
				errf("策略组 %s 引用不存在的成员: %s", g.Tag, o)
			}
		}
		if g.DefaultTag != "" && !tags[g.DefaultTag] {
			errf("策略组 %s 默认成员不存在: %s", g.Tag, g.DefaultTag)
		}
		for _, f := range []string{g.Filter, g.ExcludeFilter} {
			if f != "" {
				if !validGroupFilter(f) {
					errf("策略组 %s filter 正则无效: %s", g.Tag, f)
				}
			}
		}
	}
	for i, r := range prof.Rules {
		if r.Outbound != "" && !tags[r.Outbound] {
			errf("第 %d 条规则指向不存在的出站: %s", i+1, r.Outbound)
		}
		for _, p := range r.Port {
			if p < 1 || p > 65535 {
				errf("第 %d 条规则端口无效: %d", i+1, p)
			}
		}
		for _, rs := range r.RuleSet {
			if _, ok := prof.RuleSetURLs[rs]; !ok && !strings.HasPrefix(rs, "geo") {
				issues = append(issues, ConfigIssue{0, "warning",
					fmt.Sprintf("第 %d 条规则的规则集 %s 没有下载地址", i+1, rs)})
			}
		}
	}
	if prof.Final != "" && !tags[prof.Final] {
		errf("final 指向不存在的出站: %s", prof.Final)
	}
	if prof.MixedPort != 0 && (prof.MixedPort < 1 || prof.MixedPort > 65535) {
		errf("mixed_port 无效: %d", prof.MixedPort)
	}
	return issues
}

// --- Clash YAML, walked as yaml.Node so every finding has a line ---

func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// fields returns mapping key -> value node, resolving << merges
// (explicit keys win over merged ones).
func fields(n *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if k == "<<" {
			for mk, mv := range fields(v) {
				if _, ok := out[mk]; !ok {
					out[mk] = mv
				}
			}
			continue
		}
		out[k] = v
	}
	return out
}

func scalar(n *yaml.Node) string {
	n = deref(n)
	if n == nil {
		return ""
	}
	return n.Value
}

func seqItems(n *yaml.Node) []*yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

var builtinOutbounds = map[string]bool{
	"DIRECT": true, "REJECT": true, "REJECT-DROP": true,
	"PASS": true, "COMPATIBLE": true, "GLOBAL": true,
	"direct": true, "block": true,
}

// supportedProxyTypes mirrors the pinned Mihomo core's outbound
// parser (adapter/parser.go) plus our tsubasa outbound and the
// converter aliases. The YAML runs natively in Mihomo, so a type
// Mihomo can dial must never warn here even when the internal
// sing-box converter cannot represent it (snell, ssr, wireguard,
// ssh, mieru). Keep in sync with clashProxyLink and ParseLink.
var supportedProxyTypes = map[string]bool{
	"hysteria2": true, "hy2": true, "hysteria": true, "hy1": true,
	"anytls": true, "vless": true, "vmess": true, "trojan": true,
	"ss": true, "shadowsocks": true, "ssr": true, "snell": true,
	"tuic": true, "tsubasa": true, "socks5": true, "socks": true,
	"http": true, "https": true, "wireguard": true, "ssh": true,
	"mieru": true, "direct": true, "dns": true, "reject": true,
	"rematch": true,
}

func validateClashYAML(text string) []ConfigIssue {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		line := 0
		if te, ok := err.(*yaml.TypeError); ok && len(te.Errors) > 0 {
			_ = te
		}
		if m := regexp.MustCompile(`line (\d+)`).FindStringSubmatch(err.Error()); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
		return []ConfigIssue{{line, "error", "YAML 解析失败: " + err.Error()}}
	}
	if len(root.Content) == 0 {
		return []ConfigIssue{{1, "error", "配置为空"}}
	}
	doc := deref(root.Content[0])
	if doc.Kind != yaml.MappingNode {
		return []ConfigIssue{{doc.Line, "error", "顶层不是键值映射（不是 Clash 配置）"}}
	}
	var issues []ConfigIssue
	errAt := func(line int, format string, a ...any) {
		issues = append(issues, ConfigIssue{line, "error", fmt.Sprintf(format, a...)})
	}
	warnAt := func(line int, format string, a ...any) {
		issues = append(issues, ConfigIssue{line, "warning", fmt.Sprintf(format, a...)})
	}
	// duplicate top-level keys
	seenKey := map[string]int{}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k := doc.Content[i]
		if prev, ok := seenKey[k.Value]; ok {
			errAt(k.Line, "顶层键 %s 重复（首次在第 %d 行）", k.Value, prev)
		}
		seenKey[k.Value] = k.Line
	}
	top := fields(doc)

	checkPort := func(line int, what, v string) {
		p, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || p < 1 || p > 65535 {
			errAt(line, "%s 端口无效: %s（应为 1-65535）", what, v)
		}
	}
	for _, key := range []string{"mixed-port", "port", "socks-port", "redir-port", "tproxy-port"} {
		if v, ok := top[key]; ok {
			checkPort(v.Line, key, scalar(v))
		}
	}
	if v, ok := top["external-controller"]; ok {
		if _, port, err := net.SplitHostPort(scalar(v)); err == nil {
			checkPort(v.Line, "external-controller", port)
		}
	}
	if dns, ok := top["dns"]; ok {
		if listen, ok := fields(dns)["listen"]; ok {
			if _, port, err := net.SplitHostPort(scalar(listen)); err == nil {
				checkPort(listen.Line, "dns.listen", port)
			}
		}
	}

	// providers
	proxyProviders := map[string]bool{}
	if pp, ok := top["proxy-providers"]; ok {
		for name, node := range fields(pp) {
			proxyProviders[name] = true
			f := fields(node)
			if u, ok := f["url"]; ok {
				if !strings.HasPrefix(scalar(u), "http") {
					warnAt(u.Line, "proxy-provider %s 的 url 不是 http(s)", name)
				}
			} else if scalar(f["type"]) == "http" {
				errAt(node.Line, "proxy-provider %s 缺 url", name)
			}
		}
	}
	ruleProviders := map[string]bool{}
	if rp, ok := top["rule-providers"]; ok {
		for name := range fields(rp) {
			ruleProviders[name] = true
		}
	}

	// proxies
	names := map[string]int{} // name -> first line
	for _, item := range seqItems(top["proxies"]) {
		f := fields(item)
		name := scalar(f["name"])
		if name == "" {
			errAt(item.Line, "节点缺 name")
			continue
		}
		if prev, ok := names[name]; ok {
			errAt(item.Line, "节点重名: %s（首次在第 %d 行）", name, prev)
		} else {
			names[name] = item.Line
		}
		typ := strings.ToLower(scalar(f["type"]))
		if typ == "" {
			errAt(item.Line, "节点 %s 缺 type", name)
		} else if !supportedProxyTypes[typ] {
			// PrepareMihomo drops nodes the kernel cannot parse
			// (one bad node otherwise fails the whole startup),
			// so this warns instead of blocking the save.
			warnAt(item.Line, "节点 %s 类型 %s 内核不支持，连接时会被剔除", name, typ)
		}
		if typ == "snell" {
			// Mihomo v1.19.36 supports Snell v1-v6 (matching
			// snellSupported in mihomo_prepare.go); only v<1 or v>6
			// is dropped, and v1/v2 degrade udp:true to false.
			if v, err := strconv.Atoi(scalar(f["version"])); err == nil &&
				v != 0 && (v < 1 || v > 6) {
				warnAt(item.Line,
					"节点 %s 是 Snell v%d，内核只支持 v1-v6，连接时会被剔除",
					name, v)
			} else if err == nil && v >= 1 && v < 3 &&
				scalar(f["udp"]) == "true" {
				warnAt(item.Line,
					"节点 %s Snell v%d 不支持 UDP，连接时会自动关 UDP",
					name, v)
			}
		}
		if typ != "direct" && typ != "dns" && typ != "reject" && typ != "rematch" {
			if scalar(f["server"]) == "" {
				errAt(item.Line, "节点 %s 缺 server", name)
			}
			if p, ok := f["port"]; ok {
				checkPort(p.Line, "节点 "+name, scalar(p))
			} else {
				errAt(item.Line, "节点 %s 缺 port", name)
			}
		}
		if dp := scalar(f["dialer-proxy"]); dp != "" {
			defer func(line int, node, ref string) {
				if _, ok := names[ref]; !ok && !builtinOutbounds[ref] {
					errAt(line, "节点 %s 的 dialer-proxy 指向不存在的节点: %s", node, ref)
				}
			}(item.Line, name, dp)
		}
	}

	// groups
	groupNames := map[string]int{}
	type groupRef struct {
		line int
		from string
		ref  string
	}
	var refs []groupRef
	for _, item := range seqItems(top["proxy-groups"]) {
		f := fields(item)
		name := scalar(f["name"])
		if name == "" {
			errAt(item.Line, "策略组缺 name")
			continue
		}
		if prev, ok := groupNames[name]; ok {
			errAt(item.Line, "策略组重名: %s（首次在第 %d 行）", name, prev)
		} else if prev, ok := names[name]; ok {
			errAt(item.Line, "策略组与节点重名: %s（节点在第 %d 行）", name, prev)
		} else {
			groupNames[name] = item.Line
		}
		if scalar(f["type"]) == "" {
			errAt(item.Line, "策略组 %s 缺 type", name)
		}
		for _, m := range seqItems(f["proxies"]) {
			refs = append(refs, groupRef{m.Line, name, scalar(m)})
		}
		for _, u := range seqItems(f["use"]) {
			if !proxyProviders[scalar(u)] {
				errAt(u.Line, "策略组 %s use 了不存在的 proxy-provider: %s", name, scalar(u))
			}
		}
		for _, key := range []string{"filter", "exclude-filter"} {
			if v, ok := f[key]; ok && scalar(v) != "" {
				if !validGroupFilter(scalar(v)) {
					errAt(v.Line, "策略组 %s 的 %s 正则无效: %s", name, key, scalar(v))
				}
			}
		}
	}
	known := func(ref string) bool {
		if builtinOutbounds[ref] {
			return true
		}
		_, isNode := names[ref]
		_, isGroup := groupNames[ref]
		return isNode || isGroup
	}
	for _, r := range refs {
		if r.ref == "" {
			errAt(r.line, "策略组 %s 有空成员", r.from)
		} else if !known(r.ref) {
			if len(proxyProviders) > 0 {
				warnAt(r.line, "策略组 %s 成员 %s 不在配置里（若是机场节点需拉取后才有）", r.from, r.ref)
			} else {
				errAt(r.line, "策略组 %s 引用不存在的成员: %s", r.from, r.ref)
			}
		}
	}

	// rules
	ruleOpts := map[string]bool{"no-resolve": true, "src": true}
	for _, item := range seqItems(top["rules"]) {
		raw := scalar(item)
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if len(parts) < 2 {
			errAt(item.Line, "规则格式不对: %s", raw)
			continue
		}
		typ := strings.ToUpper(parts[0])
		target := parts[len(parts)-1]
		for ruleOpts[target] && len(parts) > 2 {
			parts = parts[:len(parts)-1]
			target = parts[len(parts)-1]
		}
		if typ == "MATCH" || typ == "FINAL" {
			target = parts[1]
		}
		if !known(target) {
			errAt(item.Line, "规则指向不存在的策略组/节点: %s（%s）", target, raw)
		}
		switch typ {
		case "RULE-SET":
			if len(parts) >= 2 && !ruleProviders[parts[1]] {
				errAt(item.Line, "RULE-SET %s 没有对应的 rule-provider", parts[1])
			}
		case "DST-PORT", "SRC-PORT":
			if len(parts) >= 2 {
				for _, seg := range strings.Split(parts[1], "/") {
					if strings.Contains(seg, "-") {
						ab := strings.SplitN(seg, "-", 2)
						checkPort(item.Line, "规则 "+typ, ab[0])
						checkPort(item.Line, "规则 "+typ, ab[1])
					} else {
						checkPort(item.Line, "规则 "+typ, seg)
					}
				}
			}
		case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
			if len(parts) >= 2 {
				if _, _, err := net.ParseCIDR(parts[1]); err != nil {
					errAt(item.Line, "规则 CIDR 无效: %s", parts[1])
				}
			}
		}
	}
	if len(names) == 0 && len(proxyProviders) == 0 {
		warnAt(1, "没有节点也没有机场订阅，连接时会无节点可用")
	}
	return issues
}
