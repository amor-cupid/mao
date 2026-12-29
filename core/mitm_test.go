package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMitMHostMatches(t *testing.T) {
	patterns := parseMitMHosts([]string{"*.example.com", "exact.test", "-secure.example.com", "-*.bank.example.com"})
	for host, want := range map[string]bool{
		"www.example.com":      true,
		"example.com":          true,
		"exact.test":           true,
		"sub.exact.test":       false,
		"secure.example.com":   false,
		"www.bank.example.com": false,
		"other.com":            false,
	} {
		if got := mitmHostMatches(patterns, host); got != want {
			t.Errorf("%s: got %v want %v", host, got, want)
		}
	}
}

// fakeMixedInbound stands in for the sing-box mixed inbound:
// CONNECT host:port, then raw pipe to the test origin.
func fakeMixedInbound(t *testing.T, originAddr string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != "CONNECT" {
					return
				}
				up, err := net.Dial("tcp", originAddr)
				if err != nil {
					return
				}
				defer up.Close()
				fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(conn, up)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMitMInterceptHTTPS(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "yes")
		io.WriteString(w, "hello ads world")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")
	upstreamPort := fakeMixedInbound(t, originAddr)

	caJSON, err := GenerateCA("mao test CA")
	if err != nil {
		t.Fatal(err)
	}
	var ca map[string]string
	if err := json.Unmarshal([]byte(caJSON), &ca); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(mitmRuntime{
		Hosts:        []string{"*.example.com"},
		CACertPEM:    ca["cert_pem"],
		CAKeyPEM:     ca["key_pem"],
		SkipVerify:   true, // test origin is self-signed
		HTTP2:        true,
		ListenPort:   0,
		UpstreamPort: upstreamPort,
		Rewrites: []RewriteRule{
			{Type: "body", Pattern: "example", Replacement: "ads", Value: "clean", Enabled: true},
			{Type: "mock", Pattern: "mock\\.example\\.com", Status: 200, Body: "mocked", Enabled: true},
		},
	})
	// ListenPort 0 means default in startMitM; pick a free port.
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	var cfgMap map[string]any
	_ = json.Unmarshal(cfg, &cfgMap)
	cfgMap["listen_port"] = freePort
	cfg, _ = json.Marshal(cfgMap)

	addr, err := startMitM(string(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer StopMitM()
	if !MitMRunning() {
		t.Fatal("mitm should be running")
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca["cert_pem"])) {
		t.Fatal("CA PEM not appended")
	}
	// Direct TLS dial to the MitM port with SNI www.example.com.
	dialer := &net.Dialer{}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "www.example.com"},
	}
	client := &http.Client{Transport: tr}
	resp, err := client.Get("https://www.example.com/")
	if err != nil {
		t.Fatalf("intercepted GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello clean world" {
		t.Fatalf("body rewrite: got %q", body)
	}
	if resp.Header.Get("X-Origin") != "yes" {
		t.Fatalf("origin header lost: %v", resp.Header)
	}
	if resp.ProtoMajor != 2 {
		t.Logf("negotiated proto %s (h2 expected when client offers)", resp.Proto)
	}

	// Mock short-circuits without upstream.
	tr2 := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "mock.example.com"},
	}
	resp, err = (&http.Client{Transport: tr2}).Get("https://mock.example.com/x")
	if err != nil {
		t.Fatalf("mock GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "mocked" {
		t.Fatalf("mock body: %q", body)
	}

	// Host outside the list: handshake must fail.
	tr3 := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "other.com"},
	}
	if _, err := (&http.Client{Transport: tr3}).Get("https://other.com/"); err == nil {
		t.Fatal("non-listed host must not be intercepted")
	}
	stats := MitMStats()
	if !strings.Contains(stats, `"running":true`) {
		t.Fatalf("stats: %s", stats)
	}
}

func TestMitMProfileCompile(t *testing.T) {
	prof := `{"name":"t","mode":"rule","nodes":["hysteria2://pw@192.0.2.1:443?sni=example.com#hy2-a"],
"groups":[{"tag":"Proxy","type":"selector","outbounds":["hy2-a","direct"],"default":"hy2-a"}],
"dns":{"fake_ip":true,"remote":"1.1.1.1","local":"223.5.5.5","cn_direct":true},"final":"Proxy",
"mitm":{"enabled":true,"hosts":["*.example.com","-secure.example.com"],"skip_verify":false,"http2":true,"block_quic":true}}`
	out, err := BuildProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]string
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["mitmUpstream"] != "18082" {
		t.Fatalf("mitmUpstream: %q", doc["mitmUpstream"])
	}
	cfg := doc["config"]
	for _, want := range []string{
		`"override_address":"127.0.0.1"`, `"override_port":18083`,
		`"mitm-upstream"`, `"domain_suffix":["example.com"]`,
		`"network":"udp"`, `"action":"reject"`, `"invert":true`,
		`"inbound":["tun-in"]`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config missing %s", want)
		}
	}
	// MitM rules must precede user/CN rules: intercept wins.
	var cfgDoc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(cfg), &cfgDoc); err != nil {
		t.Fatal(err)
	}
	mitmAt, cnAt := -1, -1
	for i, r := range cfgDoc.Route.Rules {
		if r["override_address"] != nil && mitmAt < 0 {
			mitmAt = i
		}
		if r["rule_set"] == "geosite-cn" && cnAt < 0 {
			cnAt = i
		}
	}
	if mitmAt < 0 || (cnAt >= 0 && mitmAt > cnAt) {
		t.Errorf("mitm rule at %d, CN rule at %d", mitmAt, cnAt)
	}
}

func TestMobileConfigAndP12(t *testing.T) {
	caJSON, err := GenerateCA("mao test CA")
	if err != nil {
		t.Fatal(err)
	}
	var ca map[string]string
	_ = json.Unmarshal([]byte(caJSON), &ca)
	profile, err := MobileConfig(ca["cert_pem"], "mao MitM CA")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"com.apple.security.root", "com.amorcupid.mao.mitm-ca",
		"PayloadRemovalDisallowed", "<data>",
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("mobileconfig missing %s", want)
		}
	}
	block, _ := pem.Decode([]byte(ca["cert_pem"]))
	if !strings.Contains(profile, base64.StdEncoding.EncodeToString(block.Bytes)[:52]) {
		t.Error("mobileconfig does not carry the CA DER")
	}
	p12b64, err := ExportP12(ca["cert_pem"], ca["key_pem"], "mao MitM CA")
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(p12b64)
	if err != nil || len(der) < 500 {
		t.Fatalf("p12 der: %v len %d", err, len(der))
	}
	if der[0] != 0x30 {
		t.Fatal("p12 must be a SEQUENCE")
	}
}

func TestMitMApplyRewriteHeaderAndBody(t *testing.T) {
	rules := `[
		{"type":"header","pattern":"example\\.com","header":"x-custom","value":"override","enabled":true},
		{"type":"header","pattern":"example\\.com","header":"x-drop","value":"","enabled":true},
		{"type":"body","pattern":"example\\.com","replacement":"ad-[0-9]+","value":"","enabled":true}
	]`
	out, err := ApplyRewrite(rules, "https://example.com/a", `{"X-Custom":"old","X-Drop":"bye"}`, "ok ad-123 done")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Matched int               `json:"matched"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Headers["X-Custom"] != "override" {
		t.Fatalf("expected canonical X-Custom=override, got %v", res.Headers)
	}
	if _, ok := res.Headers["X-Drop"]; ok {
		t.Fatalf("expected X-Drop deleted, got %v", res.Headers)
	}
	if res.Body != "ok  done" {
		t.Fatalf("expected regex body deletion, got %q", res.Body)
	}
	if res.Matched != 3 {
		t.Fatalf("expected 3 matches, got %d", res.Matched)
	}
}

func TestMitMGzipBodyRewrite(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = io.WriteString(gw, "hello ads world")
		_ = gw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")
	upstreamPort := fakeMixedInbound(t, originAddr)

	caJSON, err := GenerateCA("mao gzip CA")
	if err != nil {
		t.Fatal(err)
	}
	var ca map[string]string
	_ = json.Unmarshal([]byte(caJSON), &ca)
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	cfg, _ := json.Marshal(mitmRuntime{
		Hosts:        []string{"gzip.example.com"},
		CACertPEM:    ca["cert_pem"],
		CAKeyPEM:     ca["key_pem"],
		SkipVerify:   true,
		ListenPort:   freePort,
		UpstreamPort: upstreamPort,
		Rewrites: []RewriteRule{
			{Type: "body", Pattern: "gzip\\.example\\.com", Replacement: "ads", Value: "clean", Enabled: true},
		},
	})
	addr, err := startMitM(string(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer StopMitM()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca["cert_pem"]))
	tr := &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "gzip.example.com"},
	}
	resp, err := (&http.Client{Transport: tr}).Get("https://gzip.example.com/")
	if err != nil {
		t.Fatalf("gzip intercepted GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello clean world" {
		t.Fatalf("gzip body rewrite: got %q", body)
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected Content-Encoding cleared, got %q", resp.Header.Get("Content-Encoding"))
	}
}

func TestMitMAllRewriteTypesEndToEnd(t *testing.T) {
	var gotPath, gotHeader, gotDeleted string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		gotHeader = r.Header.Get("X-Injected")
		gotDeleted = r.Header.Get("X-Remove")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"msg":"buy ads now"}`)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "https://")
	upstreamPort := fakeMixedInbound(t, originAddr)

	caJSON, err := GenerateCA("mao rewrite CA")
	if err != nil {
		t.Fatal(err)
	}
	var ca map[string]string
	_ = json.Unmarshal([]byte(caJSON), &ca)
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	freePort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	cfg, _ := json.Marshal(mitmRuntime{
		Hosts:        []string{"api.example.com", "mock.example.com"},
		CACertPEM:    ca["cert_pem"],
		CAKeyPEM:     ca["key_pem"],
		SkipVerify:   true,
		ListenPort:   freePort,
		UpstreamPort: upstreamPort,
		Rewrites: []RewriteRule{
			{Type: "url", Pattern: `/v1/old`, Replacement: `/v2/new`, Enabled: true},
			{Type: "header", Pattern: `api\.example\.com`, Header: "x-injected", Value: "mao-ok", Enabled: true},
			{Type: "header", Pattern: `api\.example\.com`, Header: "x-remove", Value: "", Enabled: true},
			{Type: "body", Pattern: `api\.example\.com`, Replacement: `ads`, Value: `clean`, Enabled: true},
			{Type: "mock", Pattern: `mock\.example\.com/status`, Status: 201, Body: `{"ok":true}`, Enabled: true},
		},
	})
	addr, err := startMitM(string(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer StopMitM()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca["cert_pem"]))

	// 1. URL + Header + Body rewrite
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "api.example.com"},
	}
	req, _ := http.NewRequest("GET", "https://api.example.com/v1/old?q=1", nil)
	req.Header.Set("X-Remove", "should-disappear")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("api GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if gotPath != "/v2/new?q=1" {
		t.Fatalf("url rewrite failed: gotPath=%q", gotPath)
	}
	if gotHeader != "mao-ok" || gotDeleted != "" {
		t.Fatalf("header rewrite failed: injected=%q removed=%q", gotHeader, gotDeleted)
	}
	if string(body) != `{"msg":"buy clean now"}` {
		t.Fatalf("body rewrite failed: got %q", body)
	}

	// 2. Mock response (201 + JSON Content-Type)
	tr2 := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "mock.example.com"},
	}
	resp, err = (&http.Client{Transport: tr2}).Get("https://mock.example.com/status")
	if err != nil {
		t.Fatalf("mock GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("mock status: got %d want 201", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("mock Content-Type: got %q", resp.Header.Get("Content-Type"))
	}
	if string(body) != `{"ok":true}` {
		t.Fatalf("mock body: got %q", body)
	}
}

func TestMitMCaptureRecordingAndClear(t *testing.T) {
	ClearMitMCaptures()
	if got := MitMCaptures(); got != "[]" {
		t.Fatalf("empty captures = %s, want []", got)
	}
	// Test truncation and binary preview
	longBody := bytes.Repeat([]byte("a"), mitmMaxBodyPreview+512)
	trunc := formatCaptureBody(longBody, "text/plain")
	if !strings.Contains(trunc, "已截断") {
		t.Errorf("expected truncation marker, got len=%d", len(trunc))
	}
	bin := formatCaptureBody([]byte{0xff, 0x00, 0xfe}, "image/png")
	if !strings.Contains(bin, "二进制") {
		t.Errorf("expected binary marker, got %q", bin)
	}
	// Test ring buffer bound and newest-first order
	for i := 0; i < mitmMaxCaptures+15; i++ {
		recordMitMCapture(MitMCapture{
			Method:    "GET",
			URL:       fmt.Sprintf("https://example.com/%d", i),
			Host:      "example.com",
			Status:    200,
			Rewritten: i%2 == 0,
			Mocked:    i == mitmMaxCaptures+14,
		})
	}
	var list []MitMCapture
	if err := json.Unmarshal([]byte(MitMCaptures()), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != mitmMaxCaptures {
		t.Fatalf("expected %d captures, got %d", mitmMaxCaptures, len(list))
	}
	if !list[0].Mocked || !strings.HasSuffix(list[0].URL, fmt.Sprintf("/%d", mitmMaxCaptures+14)) {
		t.Errorf("expected newest entry first with mocked=true, got %+v", list[0])
	}
	ClearMitMCaptures()
	if got := MitMCaptures(); got != "[]" {
		t.Fatalf("after clear captures = %s, want []", got)
	}
}
