package core

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Surge (.sgmodule INI) and Stash (.stoverride YAML) module parsing for the 模块 page.
// Supports:
//   - [Rule] (or bare rule lines / YAML rules) mapped to Clash rule syntax
//   - [MITM] hostname entries (%APPEND%, %INSERT%, wildcards, exclusions) / YAML mitm.hostname
//   - [URL Rewrite] / YAML http.rewrite or rewrite redirects and reject* mock rules
//   - [Header Rewrite] header-add / header-replace / header-del
//   - [Body Rewrite] http-response regex/literal body replacements
//   - [Map Local] local mock responses
//   - [Script] / YAML http.script + script-providers (http-request and http-response)
//
// Unsupported script types (e.g. cron in background) and unknown sections are
// reported honestly in unsupported and never silently pretended to execute.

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
	"script":         true,
}

// MitMScriptRule describes one Phase 1 HTTP request/response JS script rule
// parsed from a .sgmodule [Script] section or a .stoverride http.script list.
type MitMScriptRule struct {
	Name         string `json:"name,omitempty"`
	Type         string `json:"type"` // "http-request" or "http-response"
	Pattern      string `json:"pattern"`
	ScriptPath   string `json:"script_path"`
	Code         string `json:"code,omitempty"`
	RequiresBody bool   `json:"requires_body,omitempty"`
	MaxSize      int    `json:"max_size,omitempty"`
	Timeout      int    `json:"timeout,omitempty"`
	Argument     string `json:"argument,omitempty"`
	Enabled      bool   `json:"enabled"`
}

type moduleParseResult struct {
	Rules         []string         `json:"rules"`
	Skipped       []string         `json:"skipped"`
	Unsupported   []string         `json:"unsupported"`
	Name          string           `json:"name"`
	Desc          string           `json:"desc,omitempty"`
	MitMHostnames []string         `json:"mitm_hostnames,omitempty"`
	Rewrites      []RewriteRule    `json:"rewrites,omitempty"`
	Scripts       []MitMScriptRule `json:"scripts,omitempty"`
}

// ModuleRules parses Surge-style (.sgmodule) or Stash-style (.stoverride YAML)
// module text and returns JSON with rules, skipped, unsupported, name, desc,
// mitm_hostnames, rewrites, and scripts.
func ModuleRules(text string) string {
	res := moduleParseResult{
		Rules:       []string{},
		Skipped:     []string{},
		Unsupported: []string{},
	}
	if looksLikeYAMLOverride(text) {
		if parseYAMLOverride(text, &res) {
			out, _ := json.Marshal(res)
			return string(out)
		}
	}
	section := ""
	seenUnsupported := map[string]bool{}
	seenHosts := map[string]bool{}
	addUnsupported := func(label string) {
		if label != "" && !seenUnsupported[label] {
			seenUnsupported[label] = true
			res.Unsupported = append(res.Unsupported, label)
		}
	}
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
			if !supportedModuleSections[section] {
				addUnsupported(section)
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
		case "script":
			sc, unsup, ok := parseModuleScriptLine(line)
			if unsup != "" {
				addUnsupported(unsup)
				continue
			}
			if ok {
				res.Scripts = append(res.Scripts, sc)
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

func looksLikeYAMLOverride(text string) bool {
	hasSection := false
	hasYAMLKey := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			hasSection = true
			break
		}
		// Only check top-level (non-indented) YAML keys.
		if len(raw) > 0 && raw[0] != ' ' && raw[0] != '\t' {
			if idx := strings.Index(line, ":"); idx > 0 {
				k := strings.ToLower(strings.TrimSpace(line[:idx]))
				switch k {
				case "name", "desc", "mitm", "http", "rewrite", "script-providers", "rules":
					hasYAMLKey = true
				}
			}
		}
	}
	return !hasSection && hasYAMLKey
}

func parseYAMLOverride(text string, res *moduleParseResult) bool {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil || len(doc) == 0 {
		return false
	}
	seenHosts := map[string]bool{}
	seenUnsupported := map[string]bool{}
	addHost := func(h string) {
		for _, marker := range []string{"%APPEND%", "%INSERT%", "%append%", "%insert%"} {
			h = strings.ReplaceAll(h, marker, "")
		}
		for _, item := range strings.Split(h, ",") {
			t := strings.TrimSpace(item)
			if t != "" && !seenHosts[t] {
				seenHosts[t] = true
				res.MitMHostnames = append(res.MitMHostnames, t)
			}
		}
	}
	addUnsupported := func(label string) {
		if label != "" && !seenUnsupported[label] {
			seenUnsupported[label] = true
			res.Unsupported = append(res.Unsupported, label)
		}
	}

	if n := scalarString(doc["name"]); n != "" {
		res.Name = n
	}
	if d := scalarString(doc["desc"]); d != "" {
		res.Desc = d
	}

	// mitm.hostname (string or []any)
	if mitm, ok := doc["mitm"].(map[string]any); ok {
		if rawHosts, exists := mitm["hostname"]; exists {
			switch v := rawHosts.(type) {
			case string:
				addHost(v)
			case []any:
				for _, item := range v {
					if s := scalarString(item); s != "" {
						addHost(s)
					}
				}
			}
		}
	}

	// rules ([]any of strings)
	if rules, ok := doc["rules"].([]any); ok {
		for i, item := range rules {
			line := strings.TrimSpace(scalarString(item))
			if line == "" {
				continue
			}
			if r, ok := parseModuleRuleLine(line); ok {
				res.Rules = append(res.Rules, r)
			} else {
				res.Skipped = append(res.Skipped, "rules["+itoa(i)+"]: "+line)
			}
		}
	}

	// rewrite (top-level or http.rewrite)
	parseRewriteList := func(list []any) {
		for i, item := range list {
			line := strings.TrimSpace(scalarString(item))
			if line == "" {
				continue
			}
			if rw, ok := parseModuleURLRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else if rw, ok := parseModuleHeaderRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else if rw, ok := parseModuleBodyRewrite(line); ok {
				res.Rewrites = append(res.Rewrites, rw)
			} else {
				res.Skipped = append(res.Skipped, "rewrite["+itoa(i)+"]: "+line)
			}
		}
	}
	if list, ok := doc["rewrite"].([]any); ok {
		parseRewriteList(list)
	}

	// script-providers: name -> {url: ..., ...}
	providerURLs := map[string]string{}
	if sp, ok := doc["script-providers"].(map[string]any); ok {
		for name, raw := range sp {
			if m, ok := raw.(map[string]any); ok {
				if u := strings.TrimSpace(scalarString(m["url"])); u != "" {
					providerURLs[name] = u
				}
			}
		}
	}

	// http section: http.mitm, http.rewrite, http.script
	if httpSec, ok := doc["http"].(map[string]any); ok {
		if rawHosts, exists := httpSec["mitm"]; exists {
			switch v := rawHosts.(type) {
			case string:
				addHost(v)
			case []any:
				for _, item := range v {
					if s := scalarString(item); s != "" {
						addHost(s)
					}
				}
			}
		}
		if list, ok := httpSec["rewrite"].([]any); ok {
			parseRewriteList(list)
		}
		if scripts, ok := httpSec["script"].([]any); ok {
			for i, item := range scripts {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				kind := strings.ToLower(strings.TrimSpace(scalarString(m["type"])))
				if kind == "" {
					kind = "http-response"
				}
				switch kind {
				case "request":
					kind = "http-request"
				case "response":
					kind = "http-response"
				}
				if kind != "http-request" && kind != "http-response" {
					addUnsupported("script:" + kind)
					continue
				}
				name := strings.TrimSpace(scalarString(m["name"]))
				pattern := strings.TrimSpace(scalarString(m["match"]))
				if pattern == "" {
					pattern = strings.TrimSpace(scalarString(m["pattern"]))
				}
				scriptPath := strings.TrimSpace(scalarString(m["script-path"]))
				if scriptPath == "" && name != "" {
					scriptPath = providerURLs[name]
				}
				if scriptPath == "" {
					res.Skipped = append(res.Skipped, "http.script["+itoa(i)+"]: missing script-path/provider")
					continue
				}
				reqBody := parseBoolish(m["require-body"]) || parseBoolish(m["requires-body"])
				maxSize := parseIntish(m["max-size"], 0)
				timeout := parseIntish(m["timeout"], 0)
				arg := scalarString(m["argument"])
				res.Scripts = append(res.Scripts, MitMScriptRule{
					Name:         name,
					Type:         kind,
					Pattern:      pattern,
					ScriptPath:   scriptPath,
					RequiresBody: reqBody,
					MaxSize:      maxSize,
					Timeout:      timeout,
					Argument:     arg,
					Enabled:      true,
				})
			}
		}
	}

	// Top-level cron / tiles reported honestly as unsupported in background.
	if _, ok := doc["cron"]; ok {
		addUnsupported("script:cron")
	}
	if _, ok := doc["tiles"]; ok {
		addUnsupported("tiles")
	}
	return true
}

func parseModuleScriptLine(line string) (MitMScriptRule, string, bool) {
	eq := strings.Index(line, "=")
	if eq < 0 {
		return MitMScriptRule{}, "", false
	}
	name := strings.TrimSpace(line[:eq])
	rest := strings.TrimSpace(line[eq+1:])
	if rest == "" {
		return MitMScriptRule{}, "", false
	}
	params := splitCSVRespectQuotes(rest)
	kv := map[string]string{}
	for _, p := range params {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kIdx := strings.Index(p, "=")
		if kIdx < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(p[:kIdx]))
		v := strings.TrimSpace(p[kIdx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		kv[k] = v
	}
	kind := strings.ToLower(strings.TrimSpace(kv["type"]))
	if kind == "" {
		return MitMScriptRule{}, "", false
	}
	switch kind {
	case "http-request", "http-response":
	default:
		return MitMScriptRule{}, "script:" + kind, false
	}
	scriptPath := kv["script-path"]
	if scriptPath == "" {
		return MitMScriptRule{}, "", false
	}
	reqBody := parseBoolString(kv["requires-body"]) || parseBoolString(kv["require-body"])
	maxSize, _ := strconv.Atoi(kv["max-size"])
	timeout, _ := strconv.Atoi(kv["timeout"])
	return MitMScriptRule{
		Name:         name,
		Type:         kind,
		Pattern:      kv["pattern"],
		ScriptPath:   scriptPath,
		RequiresBody: reqBody,
		MaxSize:      maxSize,
		Timeout:      timeout,
		Argument:     kv["argument"],
		Enabled:      true,
	}, "", true
}

func splitCSVRespectQuotes(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != 0 {
			escaped = true
			cur.WriteByte(c)
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	out = append(out, cur.String())
	return out
}

func parseBoolString(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseBoolish(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case string:
		return parseBoolString(x)
	default:
		return false
	}
}

func parseIntish(v any, def int) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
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
	if len(fields) < 3 {
		return RewriteRule{}, false
	}
	kind := strings.ToLower(fields[0])
	if kind == "http-response-jq" {
		pattern := fields[1]
		idx := strings.Index(line, pattern)
		if idx < 0 {
			return RewriteRule{}, false
		}
		expr := strings.TrimSpace(line[idx+len(pattern):])
		if len(expr) >= 2 && ((expr[0] == '\'' && expr[len(expr)-1] == '\'') || (expr[0] == '"' && expr[len(expr)-1] == '"')) {
			expr = expr[1 : len(expr)-1]
		}
		if expr == "" {
			return RewriteRule{}, false
		}
		return RewriteRule{
			Type:        "body-jq",
			Pattern:     pattern,
			Replacement: expr,
			Enabled:     true,
		}, true
	}
	if len(fields) < 4 || kind != "http-response" {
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
