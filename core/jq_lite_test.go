package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJQLitePinterestFilter(t *testing.T) {
	body := `{"data":[{"id":"1","is_promoted":false},{"id":"2","is_promoted":true},{"id":"3","is_promoted":"false"},{"id":"4","is_promoted":"true"}]}`
	expr := `.data |= map(select(.is_promoted == false or .is_promoted == "false"))`
	out, changed, err := ApplyJQLite([]byte(body), expr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true")
	}
	var doc struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("invalid output json: %v", err)
	}
	if len(doc.Data) != 2 || doc.Data[0]["id"] != "1" || doc.Data[1]["id"] != "3" {
		t.Fatalf("unexpected filtered data: %+v", doc.Data)
	}
}

func TestJQLiteDelAndDelpaths(t *testing.T) {
	body := `{"materialsList":[1,2],"advertParam":{"x":1},"meta":{"ad":true,"ok":1},"keep":"yes"}`
	out, changed, err := ApplyJQLite([]byte(body), `delpaths([["materialsList"], ["advertParam"]]) | del(.meta.ad)`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true")
	}
	s := string(out)
	for _, gone := range []string{"materialsList", "advertParam", `"ad"`} {
		if strings.Contains(s, gone) {
			t.Errorf("expected %s to be deleted in %s", gone, s)
		}
	}
	if !strings.Contains(s, `"keep":"yes"`) || !strings.Contains(s, `"ok":1`) {
		t.Errorf("expected kept fields in %s", s)
	}
}

func TestJQLiteContainsTestHasAndNot(t *testing.T) {
	body := `{"items":[{"title":"normal post","url":"https://ok.example"},{"title":"sponsored ad","url":"https://ads.example","ad":true}]}`
	expr := `.items |= map(select((.title | contains("sponsored") | not) and (has("ad") | not) and (.url | test("ok\\.example"))))`
	out, changed, err := ApplyJQLite([]byte(body), expr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true")
	}
	var doc struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(out, &doc)
	if len(doc.Items) != 1 || doc.Items[0]["title"] != "normal post" {
		t.Fatalf("unexpected items: %+v", doc.Items)
	}
}

func TestJQLiteGuardsInvalidAndUnsupported(t *testing.T) {
	if out, changed, err := ApplyJQLite([]byte("not json"), `del(.a)`); err == nil || changed || string(out) != "not json" {
		t.Errorf("invalid json guard failed: out=%q changed=%v err=%v", out, changed, err)
	}
	if out, changed, err := ApplyJQLite([]byte(`{"a":1}`), `reduce .[] as $x (0; . + $x)`); err == nil || changed || string(out) != `{"a":1}` {
		t.Errorf("unsupported jq guard failed: out=%q changed=%v err=%v", out, changed, err)
	}
}

func TestModuleBodyRewriteJQParsing(t *testing.T) {
	text := strings.Join([]string{
		"#!name=Pinterest Ads",
		"[Body Rewrite]",
		`http-response-jq (?i)^https:\/\/api\.pinterest\.com\/v\d\/feeds\/home\/\? '.data |= map(select(.is_promoted == false or .is_promoted == "false"))'`,
	}, "\n")
	raw := ModuleRules(text)
	var res moduleParseResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(res.Rewrites) != 1 {
		t.Fatalf("expected 1 rewrite, got %+v", res.Rewrites)
	}
	rw := res.Rewrites[0]
	if rw.Type != "body-jq" {
		t.Errorf("type = %q, want body-jq", rw.Type)
	}
	if rw.Pattern != `(?i)^https:\/\/api\.pinterest\.com\/v\d\/feeds\/home\/\?` {
		t.Errorf("pattern = %q", rw.Pattern)
	}
	if rw.Replacement != `.data |= map(select(.is_promoted == false or .is_promoted == "false"))` {
		t.Errorf("replacement = %q", rw.Replacement)
	}
}
