package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestModuleRulesSurge(t *testing.T) {
	text := "#!name=Test Ads\n[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\nIP-CIDR,192.0.2.0/24,DIRECT\nURL-REGEX,^https://x,REJECT\n[Script]\nfoo = type=http-request,pattern=^https://example.com/,requires-body=1,max-size=131072,timeout=8,script-path=x.js,argument=\"k=v,a=b\"\nbar = type=cron,cronexp=\"0 * * * *\",script-path=y.js\n[MITM]\nhostname = *.example.com\n"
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
	if len(res.Scripts) != 1 {
		t.Fatalf("scripts = %+v, want 1", res.Scripts)
	}
	sc := res.Scripts[0]
	if sc.Name != "foo" || sc.Type != "http-request" || !sc.RequiresBody || sc.MaxSize != 131072 || sc.Timeout != 8 || sc.Argument != "k=v,a=b" {
		t.Errorf("script mismatch: %+v", sc)
	}
	if len(res.Unsupported) != 1 || res.Unsupported[0] != "script:cron" {
		t.Errorf("unsupported = %v, want [script:cron]", res.Unsupported)
	}
	if len(res.MitMHostnames) != 1 || res.MitMHostnames[0] != "*.example.com" {
		t.Errorf("mitm_hostnames = %v", res.MitMHostnames)
	}
}

func TestModuleRulesExtendedSections(t *testing.T) {
	text := strings.Join([]string{
		"#!name=Full Module",
		"#!desc=MITM + Rewrite + Map Local + Script",
		"[MITM]",
		"hostname = %APPEND% *.example.com, api.foo.com, -no.example.com",
		"[URL Rewrite]",
		`^https://old\.example\.com/(.*) https://new.example.com/$1 302`,
		`^https://ads\.example\.com/ - reject-dict`,
		"[Header Rewrite]",
		`http-request ^https://api\.foo\.com/ header-add x-test ok`,
		`http-response ^https://api\.foo\.com/ header-del x-remove`,
		"[Body Rewrite]",
		`http-response ^https://api\.foo\.com/v1 old_val new_val`,
		"[Map Local]",
		`^https://mock\.example\.com/ping data="{\"ok\":true}" status-code=201`,
		"[Script]",
		"demo = type=http-response,pattern=^https://api.foo.com/v1,requires-body=true,script-path=https://example.com/demo.js",
	}, "\n")

	var res moduleParseResult
	if err := json.Unmarshal([]byte(ModuleRules(text)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Name != "Full Module" || res.Desc != "MITM + Rewrite + Map Local + Script" {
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
	if len(res.Scripts) != 1 || res.Scripts[0].Type != "http-response" || !res.Scripts[0].RequiresBody {
		t.Errorf("scripts mismatch: %+v", res.Scripts)
	}
	if len(res.Unsupported) != 0 {
		t.Errorf("unsupported = %v, want []", res.Unsupported)
	}
}

func TestModuleRulesStoverrideYAML(t *testing.T) {
	yamlText := strings.Join([]string{
		"name: Stash Demo",
		"desc: YAML override with script-providers",
		"mitm:",
		"  hostname:",
		"    - api.example.com",
		"    - '*.cdn.example.com'",
		"http:",
		"  rewrite:",
		`    - ^https://ads\.example\.com/ - reject-dict`,
		"  script:",
		"    - match: ^https://api\\.example\\.com/v1/user",
		"      name: user-hook",
		"      type: response",
		"      require-body: true",
		"      max-size: 65536",
		"      timeout: 5",
		"      argument: foo=bar",
		"    - match: ^https://api\\.example\\.com/bg",
		"      name: bg-job",
		"      type: cron",
		"script-providers:",
		"  user-hook:",
		"    url: https://example.com/user-hook.js",
	}, "\n")

	var res moduleParseResult
	if err := json.Unmarshal([]byte(ModuleRules(yamlText)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Name != "Stash Demo" || len(res.MitMHostnames) != 2 {
		t.Fatalf("meta/mitm mismatch: %+v", res)
	}
	if len(res.Rewrites) != 1 || res.Rewrites[0].Type != "mock" {
		t.Fatalf("rewrites mismatch: %+v", res.Rewrites)
	}
	if len(res.Scripts) != 1 {
		t.Fatalf("scripts = %+v, want 1", res.Scripts)
	}
	sc := res.Scripts[0]
	if sc.Type != "http-response" || sc.ScriptPath != "https://example.com/user-hook.js" || sc.MaxSize != 65536 || sc.Argument != "foo=bar" {
		t.Errorf("script mismatch: %+v", sc)
	}
	if len(res.Unsupported) != 1 || res.Unsupported[0] != "script:cron" {
		t.Errorf("unsupported = %v, want [script:cron]", res.Unsupported)
	}
}
