package core

import (
	"encoding/json"
	"strings"
)

// Surge-style module parsing for the 模块 page. Only the [Rule]
// section (or bare rule lines) is executed: lines that map to
// Clash rule syntax become prepended rules at connect time.
// [Script]/[MITM]/rewrite sections are reported as unsupported
// and ignored, never silently pretended to work. Unmappable
// rule lines are reported by line number.

var moduleRuleKinds = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true,
	"DOMAIN-REGEX": true, "IP-CIDR": true, "IP-CIDR6": true,
	"GEOIP": true, "GEOSITE": true, "DST-PORT": true,
	"SRC-IP-CIDR": true, "PROCESS-NAME": true, "RULE-SET": true,
}

type moduleParseResult struct {
	Rules       []string `json:"rules"`
	Skipped     []string `json:"skipped"`
	Unsupported []string `json:"unsupported"`
	Name        string   `json:"name"`
}

// ModuleRules parses module text and returns JSON
// {rules, skipped, unsupported, name}.
func ModuleRules(text string) string {
	res := moduleParseResult{Rules: []string{}, Skipped: []string{}, Unsupported: []string{}}
	section := ""
	seenUnsupported := map[string]bool{}
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#!name") {
			if eq := strings.Index(line, "="); eq >= 0 {
				res.Name = strings.TrimSpace(line[eq+1:])
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			if section != "rule" && !seenUnsupported[section] {
				seenUnsupported[section] = true
				res.Unsupported = append(res.Unsupported, section)
			}
			continue
		}
		if section != "" && section != "rule" {
			continue
		}
		// Strip trailing comment/options after policy.
		parts := strings.Split(line, ",")
		for j := range parts {
			parts[j] = strings.TrimSpace(parts[j])
		}
		if len(parts) < 3 || !moduleRuleKinds[strings.ToUpper(parts[0])] {
			res.Skipped = append(res.Skipped, "第"+itoa(i+1)+"行: "+line)
			continue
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
		res.Rules = append(res.Rules, rule)
	}
	out, _ := json.Marshal(res)
	return string(out)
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
