package core

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ApplyOverrides merges enabled override modules (profile fragments)
// into a profile: nodes append (deduped), groups replace by tag,
// rules prepend (module rules win), dns/mode/final/name override when
// present. overridesJSON is a JSON array of fragment objects.
func ApplyOverrides(profileJSON, overridesJSON string) (string, error) {
	var prof Profile
	if err := json.Unmarshal([]byte(profileJSON), &prof); err != nil {
		return "", fmt.Errorf("profile: %w", err)
	}
	var frags []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(overridesJSON), &frags); err != nil {
		return "", fmt.Errorf("overrides: %w", err)
	}
	for _, frag := range frags {
		var f Profile
		raw, _ := json.Marshal(frag)
		if err := json.Unmarshal(raw, &f); err != nil {
			return "", fmt.Errorf("override fragment: %w", err)
		}
		seen := map[string]bool{}
		for _, n := range prof.Nodes {
			seen[n] = true
		}
		for _, n := range f.Nodes {
			if !seen[n] {
				prof.Nodes = append(prof.Nodes, n)
				seen[n] = true
			}
		}
		for _, g := range f.Groups {
			replaced := false
			for i := range prof.Groups {
				if prof.Groups[i].Tag == g.Tag {
					prof.Groups[i] = g
					replaced = true
				}
			}
			if !replaced {
				prof.Groups = append(prof.Groups, g)
			}
		}
		if len(f.Rules) > 0 {
			prof.Rules = append(append([]ProfileRule{}, f.Rules...), prof.Rules...)
		}
		if _, ok := frag["dns"]; ok {
			prof.DNS = f.DNS
		}
		if f.Mode != "" {
			prof.Mode = f.Mode
		}
		if f.Final != "" {
			prof.Final = f.Final
		}
		if f.Name != "" {
			prof.Name = f.Name
		}
		for tag, u := range f.RuleSetURLs {
			if prof.RuleSetURLs == nil {
				prof.RuleSetURLs = map[string]string{}
			}
			prof.RuleSetURLs[tag] = u
		}
	}
	b, err := json.MarshalIndent(prof, "", "  ")
	return string(b), err
}

// RewriteRule is one HTTP rewrite entry (Stash 改写): url/header/body
// regex replacement, or mock response.
type RewriteRule struct {
	Type        string `json:"type"` // url | header | body | mock
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement,omitempty"`
	Header      string `json:"header,omitempty"`
	Value       string `json:"value,omitempty"`
	Status      int    `json:"status,omitempty"`
	Body        string `json:"body,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// ApplyRewrite runs enabled rewrite rules over one HTTP exchange and
// returns {"url","headers","body","status","mocked","matched"}.
// The app uses it in the rewrite tester; rules are stored with the
// MitM host list for the tunnel-side engine.
func ApplyRewrite(rulesJSON, rawURL, headersJSON, body string) (string, error) {
	var rules []RewriteRule
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return "", fmt.Errorf("rewrite rules: %w", err)
	}
	headers := map[string]string{}
	if headersJSON != "" {
		_ = json.Unmarshal([]byte(headersJSON), &headers)
	}
	outURL, outBody, status, mocked := rawURL, body, 0, false
	matched := 0
	for _, r := range rules {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return "", fmt.Errorf("rewrite pattern %q: %w", r.Pattern, err)
		}
		switch r.Type {
		case "url":
			if re.MatchString(outURL) {
				outURL = re.ReplaceAllString(outURL, r.Replacement)
				matched++
			}
		case "header":
			if re.MatchString(outURL) && r.Header != "" {
				canon := http.CanonicalHeaderKey(strings.TrimSpace(r.Header))
				for k := range headers {
					if strings.EqualFold(k, canon) {
						delete(headers, k)
					}
				}
				if r.Value != "" {
					headers[canon] = r.Value
				}
				matched++
			}
		case "body":
			if re.MatchString(outURL) && r.Replacement != "" {
				if bodyRe, err := regexp.Compile(r.Replacement); err == nil {
					outBody = bodyRe.ReplaceAllString(outBody, r.Value)
				} else {
					outBody = strings.ReplaceAll(outBody, r.Replacement, r.Value)
				}
				matched++
			}
		case "mock":
			if re.MatchString(outURL) {
				status = r.Status
				if status == 0 {
					status = 200
				}
				outBody = r.Body
				mocked = true
				matched++
			}
		}
	}
	b, err := json.Marshal(map[string]any{
		"url": outURL, "headers": headers, "body": outBody,
		"status": status, "mocked": mocked, "matched": matched,
	})
	return string(b), err
}

// GenerateCA creates a self-signed MitM CA (RSA 2048, 10 years) and
// returns {"cert_pem","key_pem","serial","name"}. The app stores it,
// exports the cert for installation/trust in iOS Settings, and keeps
// the host list the CA applies to.
func GenerateCA(name string) (string, error) {
	if name == "" {
		name = "mao MitM CA"
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"mao"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	b, err := json.Marshal(map[string]string{
		"cert_pem": string(certPEM), "key_pem": string(keyPEM),
		"serial": fmt.Sprintf("%X", serial), "name": name,
	})
	return string(b), err
}
