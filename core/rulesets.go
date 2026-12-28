package core

// Bundled CN rule sets (SagerNet sing-geosite / sing-geoip, ~97 KB
// base64 in rulesets_data.go). Decoded lazily one at a time in
// WriteRuleSets and never retained: the old package-level map
// decoded both at init in every process (app and extension) and
// held the bytes for the process lifetime, pure jetsam waste in
// the extension. Local files also avoid a remote rule-set whose
// initial download failure is a FATAL sing-box start error.

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

var bundledRuleSetB64 = map[string]string{
	"geosite-cn": geositeCNB64,
	"geoip-cn":   geoipCNB64,
}

func isBundledRuleSet(tag string) bool {
	_, ok := bundledRuleSetB64[tag]
	return ok
}

// WriteRuleSets writes only the bundled rule sets the config
// actually references (config is the sing-box JSON; empty means
// all), under <dir>/rulesets/. Existing files of the right size
// are left alone, so a restart does not re-decode or rewrite.
func WriteRuleSets(dir string, config string) error {
	out := filepath.Join(dir, "rulesets")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for tag, encoded := range bundledRuleSetB64 {
		if config != "" && !strings.Contains(config, "rulesets/"+tag+".srs") {
			continue
		}
		path := filepath.Join(out, tag+".srs")
		want := base64.StdEncoding.DecodedLen(len(encoded))
		if info, err := os.Stat(path); err == nil && int(info.Size()) >= want-2 && int(info.Size()) <= want {
			continue
		}
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
