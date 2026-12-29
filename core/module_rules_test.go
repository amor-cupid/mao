package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestModuleRulesSurge(t *testing.T) {
	text := "#!name=Test Ads\n[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\nIP-CIDR,192.0.2.0/24,DIRECT\nURL-REGEX,^https://x,REJECT\n[Script]\nfoo = type=http-request,script-path=x.js\n[MITM]\nhostname = *.example.com\n"
	var res moduleParseResult
	if err := json.Unmarshal([]byte(ModuleRules(text)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Name != "Test Ads" || len(res.Rules) != 2 {
		t.Fatalf("name/rules: %+v", res)
	}
	if !strings.Contains(res.Rules[1], "no-resolve") {
		t.Errorf("ip-cidr missing no-resolve: %v", res.Rules)
	}
	if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0], "URL-REGEX") {
		t.Errorf("skipped: %v", res.Skipped)
	}
	if len(res.Unsupported) != 2 {
		t.Errorf("unsupported: %v", res.Unsupported)
	}
}
