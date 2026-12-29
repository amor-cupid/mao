package core

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Surge-style module parsing for the 模块 page. Supports:
//   - [Rule] (or bare rule lines) mapped to Clash rule syntax
//   - [MITM] hostname entries (%APPEND%, %INSERT%, wildcards, exclusions)
//   - [URL Rewrite] redirects and reject* mock rules
//   - [Header Rewrite] header-add / header-replace / header-del
//   - [Body Rewrite] http-response regex/literal body replacements
//   - [Map Local] local mock responses
//
// [Script] and other unknown sections are reported honestly in
// unsupported and never silently pretended to execute.

var moduleRuleKinds = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true,
	"DOMAIN-REGEX": true, "IP-CIDR": true, "IP-CIDR6": true,
	"GEOIP": true, "GEOSITE": true, "DST-PORT": true,
	"SRC-IP-CIDR": true, "PROCESS-NAME": true, "RULE-SET": true,
}

var supportedModuleSections = map[string]bool{
	"rule":           true,
	"mitm":           true,
	"url rewrite":    true,
	"header rewrite": true,
	"body rewrite":   true,
	"map local":      true,
}

type moduleParseResult struct {
	Rules         []string      `json:"rules"`
	Skipped       []string      `json:"skipped"`
	Unsupported   []string      `json:"unsupported"`
	Name          string        `json:"name"`
	Desc          string        `json:"desc,omitempty"`
	MitMHostnames []string      `json:"mitm_hostnames,omitempty"`
	Rewrites      []RewriteRule `json:"rewrites,omitempty"`
}

// ModuleRules parses Surge-style module text and returns JSON with
// rules, skipped, unsupported, name, desc, mitm_hostnames, and rewrites.
func ModuleRules(text string) string {
	res := moduleParseResult{
		Rules:       []string{},
		Skipped:     []string{},
		Unsupported: []string{},
	}
	section := ""
	seenUnsupported := map[string]bool{}
	seenHosts := map[string]bool{}
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#!name") {
			if eq := strings.Index(line, "="); eq >= 0 {
				res.Name = strings.TrimSpace(line[eq+1:])
			}
			continue
		}
		if strings.HasPrefix(line, "#!desc") {
			if eq := strings.Index(line, "="); eq >= 0 {
				res.Desc = strings.TrimSpace(line[eq+1:])
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if !supportedModuleSections[section] && !seenUnsupported[section] {
				seenUnsupported[section] = true
				res.Unsupported = append(res.Unsupported, section)
			}
			continue
		}
		lineNo := "第" + itoa(i+1) + "行: " + line
		switch section {
		case "", "rule":
			if rule, ok := parseModuleRuleLine(line); ok {
				res.Rules = append(res.Rules, rule)
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		case "mitm":
			if hosts, ok := parseModuleMITMLine(line); ok {
				for _, h := range hosts {
					if !seenHosts[h] {
						seenHosts[h] = true
						res.MitMHostnames = append(res.MitMHostnames, h)
					}
				}
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		case "url rewrite":
			if rw, ok := parseModuleURLRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		case "header rewrite":
			if rw, ok := parseModuleHeaderRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		case "body rewrite":
			if rw, ok := parseModuleBodyRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		case "map local":
			if rw, ok := parseModuleMapLocal(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else {
				res.Skipped = append(res.Skipped, lineNo)
			}
		default:
			continue
		}
	}
	out, _ := json.Marshal(res)
	return string(out)
}

func parseModuleRuleLine(line string) (string, bool) {
	parts := strings.Split(line, ",")
	for j := range parts {
		parts[j] = strings.TrimSpace(parts[j])
	}
	if len(parts) < 3 || !moduleRuleKinds[strings.ToUpper(parts[0])] {
		return "", false
	}
	kind := strings.ToUpper(parts[0])
	value := parts[1]
	policy := parts[2]
	switch strings.ToUpper(policy) {
	case "DIRECT":
		policy = "DIRECT"
	case "REJECT", "REJECT-DROP", "REJECT-TINYGIF":
		policy = "REJECT"
	case "PROXY":
		policy = "PROXY"
	}
	rule := kind + "," + value + "," + policy
	if kind == "IP-CIDR" || kind == "IP-CIDR6" {
		rule += ",no-resolve"
	}
	return rule, true
}

func parseModuleMITMLine(line string) ([]string, bool) {
	eq := strings.Index(line, "=")
	if eq < 0 {
		return nil, false
	}
	key := strings.ToLower(strings.TrimSpace(line[:eq]))
	if key != "hostname" && key != "hostname-disabled" {
		return nil, false
	}
	val := strings.TrimSpace(line[eq+1:])
	// Ignore hostname-disabled lists gracefully without failing.
	if key == "hostname-disabled" {
		return nil, true
	}
	for _, marker := range []string{"%APPEND%", "%INSERT%", "%append%", "%insert%"} {
		val = strings.ReplaceAll(val, marker, "")
	}
	var out []string
	for _, item := range strings.Split(val, ",") {
		h := strings.TrimSpace(item)
		if h != "" {
			out = append(out, h)
		}
	}
	return out, len(out) > 0
}

func parseModuleURLRewrite(line string) (RewriteRule, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return RewriteRule{}, false
	}
	pattern := fields[0]
	second := fields[1]
	action := ""
	if len(fields) >= 3 {
		action = strings.ToLower(fields[2])
	}
	// Reject forms: "^regex - reject", "^regex reject-dict", etc.
	rejectKind := ""
	switch {
	case second == "-" && strings.HasPrefix(action, "reject"):
		rejectKind = action
	case strings.HasPrefix(strings.ToLower(second), "reject"):
		rejectKind = strings.ToLower(second)
	}
	if rejectKind != "" {
		status := 200
		body := ""
		switch rejectKind {
		case "reject", "reject-drop":
			status = 403
		case "reject-dict":
			body = "{}"
		case "reject-array":
			body = "[]"
		}
		return RewriteRule{
			Type:    "mock",
			Pattern: pattern,
			Status:  status,
			Body:    body,
			Enabled: true,
		}, true
	}
	if action == "" || action == "302" || action == "307" || action == "header" {
		return RewriteRule{
			Type:        "url",
			Pattern:     pattern,
			Replacement: second,
			Enabled:     true,
		}, true
	}
	return RewriteRule{}, false
}

func parseModuleHeaderRewrite(line string) (RewriteRule, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return RewriteRule{}, false
	}
	idx := 0
	lead := strings.ToLower(fields[0])
	if lead == "http-request" || lead == "http-response" {
		idx = 1
	}
	if len(fields)-idx < 3 {
		return RewriteRule{}, false
	}
	pattern := fields[idx]
	op := strings.ToLower(fields[idx+1])
	headerName := http.CanonicalHeaderKey(fields[idx+2])
	switch op {
	case "header-del":
		return RewriteRule{
			Type:    "header",
			Pattern: pattern,
			Header:  headerName,
			Value:   "",
			Enabled: true,
		}, true
	case "header-add", "header-replace":
		if len(fields)-idx < 4 {
			return RewriteRule{}, false
		}
		val := strings.Join(fields[idx+3:], " ")
		return RewriteRule{
			Type:    "header",
			Pattern: pattern,
			Header:  headerName,
			Value:   val,
			Enabled: true,
		}, true
	default:
		return RewriteRule{}, false
	}
}

func parseModuleBodyRewrite(line string) (RewriteRule, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return RewriteRule{}, false
	}
	kind := strings.ToLower(fields[0])
	if kind != "http-response" {
		return RewriteRule{}, false
	}
	pattern := fields[1]
	search := fields[2]
	repl := strings.Join(fields[3:], " ")
	if repl == `""` {
		repl = ""
	}
	return RewriteRule{
		Type:        "body",
		Pattern:     pattern,
		Replacement: search,
		Value:       repl,
		Enabled:     true,
	}, true
}

func parseModuleMapLocal(line string) (RewriteRule, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return RewriteRule{}, false
	}
	pattern := fields[0]
	status := 200
	body := ""
	hasData := false
	rest := strings.TrimSpace(line[len(pattern):])
	if idx := strings.Index(rest, "data="); idx >= 0 {
		valPart := rest[idx+len("data="):]
		if strings.HasPrefix(valPart, `"`) {
			if end := strings.Index(valPart[1:], `"`); end >= 0 {
				body = valPart[1 : 1+end]
				hasData = true
			}
		} else {
			sp := strings.Fields(valPart)
			if len(sp) > 0 {
				body = sp[0]
				hasData = true
			}
		}
	}
	if idx := strings.Index(rest, "status-code="); idx >= 0 {
		sp := strings.Fields(rest[idx+len("status-code="):])
		if len(sp) > 0 {
			if n, err := strconv.Atoi(strings.Trim(sp[0], `",`)); err == nil && n >= 100 && n <= 599 {
				status = n
			}
		}
	}
	if !hasData {
		return RewriteRule{}, false
	}
	return RewriteRule{
		Type:    "mock",
		Pattern: pattern,
		Status:  status,
		Body:    body,
		Enabled: true,
	}, true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := ""
	for n > 0 {
		digits = string(rune('0'+n%10)) + digits
		n /= 10
	}
	return digits
}
