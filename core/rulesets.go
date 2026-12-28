package core

// Bundled CN rule sets (SagerNet sing-geosite / sing-geoip, rule-set
// branch, fetched 2026-12-28; ~97 KB total, base64 in
// rulesets_data.go because the GitHub snapshot push only carries
// UTF-8 text). They ship inside the Go core and are written to the
// extension's working directory before sing-box starts, so first
// start never depends on downloading them: a remote rule-set whose
// initial download fails is a FATAL start error in sing-box
// (verified with the v1.12.7 binary 2026-12-28), which is exactly
// how the tunnel died on the phone. Refreshing them is a later,
// non-blocking step; stale CN lists only misroute a few domains, a
// dead tunnel routes nothing.

import (
	"encoding/base64"
	"os"
	"path/filepath"
)

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// bundledRuleSets maps rule-set tag to its .srs bytes.
var bundledRuleSets = map[string][]byte{
	"geosite-cn": mustB64(geositeCNB64),
	"geoip-cn":   mustB64(geoipCNB64),
}

// WriteRuleSets writes the bundled rule sets under <dir>/rulesets/,
// where the generated config's local rule-set paths point (relative
// to the libbox working directory, which the extension sets to dir).
// Called by the extension before StartSingBox; safe to call every
// start (files are small).
func WriteRuleSets(dir string) error {
	out := filepath.Join(dir, "rulesets")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for tag, data := range bundledRuleSets {
		if err := os.WriteFile(filepath.Join(out, tag+".srs"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
