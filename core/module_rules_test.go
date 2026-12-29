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
	// [MITM] is now supported; only [Script] remains unsupported.
	if len(res.Unsupported) != 1 || res.Unsupported[0] != "script" {
		t.Errorf("unsupported = %v, want [script]", res.Unsupported)
	}
	if len(res.MitMHostnames) != 1 || res.MitMHostnames[0] != "*.example.com" {
		t.Errorf("mitm_hostnames = %v", res.MitMHostnames)
	}
}

func TestModuleRulesExtendedSections(t *testing.T) {
	text := strings.Join([]string{
		"#!name=Full Module",
		"#!desc=MITM + Rewrite + Map Local",
		"[MITM]",
		"hostname = %APPEND% *.example.com, api.foo.com, -no.example.com",
		"[URL Rewrite]",
		"^https://old\.example\.com/(.*) https://new.example.com/$1 302",
		"^https://ads\.example\.com/ - reject-dict",
		"[Header Rewrite]",
		"http-request ^https://api\.foo\.com/ header-add x-test ok",
		"http-response ^https://api\.foo\.com/ header-del x-remove",
		"[Body Rewrite]",
		"http-response ^https://api\.foo\.com/v1 old_val new_val",
		"[Map Local]",
		`^https://mock\.example\.com/ping data="{\"ok\":true}" status-code=201`,
		"[Script]",
		"demo = type=http-response,script-path=demo.js",
	}, "\n")

	var res moduleParseResult
	if err := json.Unmarshal([]byte(ModuleRules(text)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Name != "Full Module" || res.Desc != "MITM + Rewrite + Map Local" {
		t.Fatalf("meta mismatch: %+v", res)
	}
	if len(res.MitMHostnames) != 3 || res.MitMHostnames[2] != "-no.example.com" {
		t.Fatalf("mitm hosts: %v", res.MitMHostnames)
	}
	if len(res.Rewrites) != 6 {
		t.Fatalf("expected 6 rewrites, got %d: %+v", len(res.Rewrites), res.Rewrites)
	}
	if res.Rewrites[0].Type != "url" || res.Rewrites[1].Type != "mock" || res.Rewrites[1].Body != "{}" {
		t.Errorf("url rewrites mismatch: %+v", res.Rewrites[:2])
	}
	if res.Rewrites[2].Type != "header" || res.Rewrites[2].Header != "X-Test" || res.Rewrites[3].Value != "" {
		t.Errorf("header rewrites mismatch: %+v", res.Rewrites[2:4])
	}
	if res.Rewrites[4].Type != "body" || res.Rewrites[4].Replacement != "old_val" || res.Rewrites[4].Value != "new_val" {
		t.Errorf("body rewrite mismatch: %+v", res.Rewrites[4])
	}
	if res.Rewrites[5].Type != "mock" || res.Rewrites[5].Status != 201 {
		t.Errorf("map local mismatch: %+v", res.Rewrites[5])
	}
	if len(res.Unsupported) != 1 || res.Unsupported[0] != "script" {
		t.Errorf("unsupported = %v, want [script]", res.Unsupported)
	}
}
