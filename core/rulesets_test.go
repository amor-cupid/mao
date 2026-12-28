package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Remote rule sets must compile to local files plus a download
// manifest, never sing-box remote sets (synchronous fetch in
// Router.Start hung the tunnel in connecting, 2026-12-28).
func TestRuleSetsCompileLocalWithManifest(t *testing.T) {
	prof := `{"name":"t","mode":"rule","nodes":["` + hy2Link + `"],
		"groups":[{"tag":"Proxy","type":"selector","outbounds":["hy2-node"],"default":"hy2-node"}],
		"dns":{"fake_ip":true,"cn_direct":true},
		"rules":[{"geosite":"youtube","outbound":"Proxy"}],
		"final":"Proxy"}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `\"type\":\"remote\"`) ||
		strings.Contains(out, "download_detour") {
		t.Fatalf("remote rule set leaked into config\n%s", out)
	}
	if !strings.Contains(out, `rulesets/geosite-youtube.srs`) ||
		!strings.Contains(out, `"rulesets":`) ||
		!strings.Contains(out, "geosite-youtube.srs") {
		t.Fatalf("local path or manifest missing\n%s", out)
	}
}

func TestWriteRuleSetsPrefetchCacheEmpty(t *testing.T) {
	good := append([]byte("SRS\x01"), []byte("payload")...)
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "good") {
				w.Write(good)
				return
			}
			http.NotFound(w, r)
		}))
	defer srv.Close()
	dir := t.TempDir()
	manifest := `{"good-set":"` + srv.URL + `/good.srs",` +
		`"bad-set":"` + srv.URL + `/bad.srs"}`
	summary, err := WriteRuleSets(dir, "", manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "1 downloaded") ||
		!strings.Contains(summary, "1 empty") ||
		!strings.Contains(summary, "bad-set") {
		t.Fatalf("summary = %q", summary)
	}
	data, err := os.ReadFile(filepath.Join(dir, "rulesets", "good-set.srs"))
	if err != nil || string(data) != string(good) {
		t.Fatalf("good set = %q err %v", data, err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "rulesets", "bad-set.srs"))
	if err != nil || !isEmptyRuleSet(data) {
		t.Fatalf("bad set not empty fallback: %q err %v", data, err)
	}
	// Second run: good set is fresh cache, bad set retries.
	summary, err = WriteRuleSets(dir, "", manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "1 cached") {
		t.Fatalf("second summary = %q", summary)
	}
}

func TestMirrorURL(t *testing.T) {
	got := mirrorURL("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs")
	want := "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-youtube.srs"
	if got != want {
		t.Fatalf("mirror = %q want %q", got, want)
	}
	if mirrorURL("https://example.com/x.srs") != "" {
		t.Fatal("non-raw URL must have no mirror")
	}
}
