package core

// Rule sets are all LOCAL files in the generated config.
// sing-box remote sets fetch synchronously during Router.Start
// (concurrency 5, no HTTP client timeout, and cache_file is off
// here so every start refetches) through download_detour; with
// 27 sets through a chain node the tunnel hung in "connecting"
// (真机 2026-12-28: WARN router initialize rule-set take too
// much time). Instead the extension prefetches the manifest
// BuildProfile returns, direct with hard timeouts, before the
// engine starts: fresh cache is reused as-is, stale cache is
// kept when a refresh fails, and a set that cannot be fetched
// at all becomes a valid empty set so startup never blocks -
// its rules simply do not match until a later start fetches it.

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var bundledRuleSetB64 = map[string]string{
	"geosite-cn": geositeCNB64,
	"geoip-cn":   geoipCNB64,
}

func isBundledRuleSet(tag string) bool {
	_, ok := bundledRuleSetB64[tag]
	return ok
}

// emptyRuleSet is a valid binary .srs with zero rules: magic,
// version, zlib-compressed uvarint rule count 0.
func emptyRuleSet() []byte {
	var buf bytes.Buffer
	buf.WriteString("SRS")
	buf.WriteByte(1)
	zw := zlib.NewWriter(&buf)
	zw.Write([]byte{0})
	zw.Close()
	return buf.Bytes()
}

func isEmptyRuleSet(data []byte) bool {
	return bytes.Equal(data, emptyRuleSet())
}

// mirrorURL rewrites a raw.githubusercontent.com URL to the
// jsDelivr CDN mirror, which is reachable direct in networks
// where raw is blocked. Empty when no mirror form exists.
func mirrorURL(raw string) string {
	const prefix = "https://raw.githubusercontent.com/"
	if !strings.HasPrefix(raw, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(raw, prefix)
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) < 4 {
		return ""
	}
	// user/repo/branch/path -> gh/user/repo@branch/path
	return "https://cdn.jsdelivr.net/gh/" + parts[0] + "/" +
		parts[1] + "@" + parts[2] + "/" + parts[3]
}

func fetchRuleSet(url string) ([]byte, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	var lastErr error
	for _, candidate := range []string{url, mirrorURL(url)} {
		if candidate == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodGet, candidate, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "mao/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if len(data) < 4 || string(data[:3]) != "SRS" {
			lastErr = fmt.Errorf("not an srs file (%d bytes)", len(data))
			continue
		}
		return data, nil
	}
	return nil, lastErr
}

// WriteRuleSets materializes every rule set the config points
// at under <dir>/rulesets/: bundled CN sets from the embedded
// copy, manifest sets (tag to URL JSON) prefetched direct.
// Downloads run 5-wide with an 8s per-request timeout, so the
// worst case is bounded (~16s for 27 sets with mirror retry,
// typically far less) instead of an unbounded hang inside
// engine start. It returns a one-line summary for the tunnel
// log; per-set failures degrade to cache/empty, never abort.
func WriteRuleSets(dir string, config string, manifest string) (string, error) {
	out := filepath.Join(dir, "rulesets")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return "", err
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
			return "", err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return "", err
		}
	}
	urls := map[string]string{}
	if strings.TrimSpace(manifest) != "" {
		if err := json.Unmarshal([]byte(manifest), &urls); err != nil {
			return "", fmt.Errorf("bad rule-set manifest: %w", err)
		}
	}
	if len(urls) == 0 {
		return "rulesets: bundled only", nil
	}
	type result struct {
		tag  string
		kind string // downloaded, cached, empty
	}
	results := make(chan result, len(urls))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for tag, url := range urls {
		wg.Add(1)
		go func(tag, url string) {
			defer wg.Done()
			path := filepath.Join(out, tag+".srs")
			if info, err := os.Stat(path); err == nil && info.Size() > 0 {
				if data, err := os.ReadFile(path); err == nil &&
					!isEmptyRuleSet(data) &&
					time.Since(info.ModTime()) < 7*24*time.Hour {
					results <- result{tag, "cached"}
					return
				}
			}
			sem <- struct{}{}
			data, err := fetchRuleSet(url)
			<-sem
			if err == nil {
				if werr := os.WriteFile(path, data, 0o644); werr == nil {
					results <- result{tag, "downloaded"}
					return
				}
			}
			// Refresh failed: keep a stale real cache if any,
			// else an empty set so start proceeds.
			if existing, rerr := os.ReadFile(path); rerr == nil &&
				len(existing) > 0 && !isEmptyRuleSet(existing) {
				results <- result{tag, "cached"}
				return
			}
			_ = os.WriteFile(path, emptyRuleSet(), 0o644)
			results <- result{tag, "empty"}
		}(tag, url)
	}
	wg.Wait()
	close(results)
	counts := map[string]int{}
	var emptyTags []string
	for r := range results {
		counts[r.kind]++
		if r.kind == "empty" {
			emptyTags = append(emptyTags, r.tag)
		}
	}
	sort.Strings(emptyTags)
	summary := fmt.Sprintf("rulesets: %d downloaded, %d cached, %d empty",
		counts["downloaded"], counts["cached"], counts["empty"])
	if len(emptyTags) > 0 {
		summary += " (fetch failed, rules inert until next start: " +
			strings.Join(emptyTags, ",") + ")"
	}
	return summary, nil
}
