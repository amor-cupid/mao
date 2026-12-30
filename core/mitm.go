package core

// Real MitM interception engine (Surge HTTPS 解密 equivalent).
//
// sing-box route rules (compiled in profile.go when the profile
// carries a mitm section) redirect TCP 80/443 flows whose sniffed
// SNI / Host matches the MitM hostname list to this loopback
// server via a route action with override_address 127.0.0.1.
// The server terminates TLS with a leaf certificate forged from
// the user's CA, applies the rewrite rules, then dials the real
// origin back through a loopback sing-box mixed inbound
// (CONNECT), so upstream traffic still follows the user's
// groups, rules and final outbound. The inbound tag differs
// from tun-in, so the re-entered flow cannot loop into MitM.
//
// QUIC: with block_quic on, profile.go also compiles a UDP 443
// reject rule for the same hostnames, so browsers fall back to
// TCP HTTP/2 or HTTP/1.1 which this server can decrypt.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http2"
)

// Loopback ports inside the extension. 18081 is the tsubasa
// SOCKS proxy; MitM takes the next two.
const (
	MitMListenPort   = 18083
	MitMUpstreamPort = 18082
)

// ProfileMitM is the profile mitm section the app injects at
// start from the MitM page (master switch, hostname list and
// the three Surge options). BuildProfile compiles it to route
// rules plus the loopback upstream inbound.
type ProfileMitM struct {
	Enabled    bool     `json:"enabled"`
	Hosts      []string `json:"hosts,omitempty"`
	SkipVerify bool     `json:"skip_verify,omitempty"`
	HTTP2      bool     `json:"http2,omitempty"`
	BlockQUIC  bool     `json:"block_quic,omitempty"`
}

// mitmRuntime is the full config the app hands the extension in
// providerConfiguration: profile options plus CA material and
// rewrite rules. The CA key never leaves the device.
type mitmRuntime struct {
	Hosts        []string      `json:"hosts"`
	CACertPEM    string        `json:"ca_cert_pem"`
	CAKeyPEM     string        `json:"ca_key_pem"`
	SkipVerify   bool          `json:"skip_verify"`
	HTTP2        bool          `json:"http2"`
	Rewrites     []RewriteRule    `json:"rewrites,omitempty"`
	Scripts      []MitMScriptRule `json:"scripts,omitempty"`
	ListenPort   int              `json:"listen_port,omitempty"`
	UpstreamPort int           `json:"upstream_port,omitempty"`
}

// mitmHostPattern is one hostname list entry. Surge syntax:
// example.com exact, *.example.com subdomains (apex included),
// -*.example.com exclusion.
type mitmHostPattern struct {
	suffix  string // lower-case domain or suffix
	wild    bool
	exclude bool
}

func parseMitMHosts(hosts []string) []mitmHostPattern {
	var out []mitmHostPattern
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		p := mitmHostPattern{}
		if strings.HasPrefix(h, "-") {
			p.exclude = true
			h = strings.TrimSpace(h[1:])
		}
		if strings.HasPrefix(h, "*.") {
			p.wild = true
			h = h[2:]
		} else if strings.HasPrefix(h, ".") {
			p.wild = true
			h = h[1:]
		}
		h = strings.Trim(h, ".")
		if h == "" || strings.ContainsAny(h, " /:*") {
			continue
		}
		p.suffix = h
		out = append(out, p)
	}
	return out
}

func (p mitmHostPattern) matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if p.wild {
		return host == p.suffix || strings.HasSuffix(host, "."+p.suffix)
	}
	return host == p.suffix
}

// mitmHostMatches reports whether host is intercepted: some
// include pattern matches and no exclusion does.
func mitmHostMatches(patterns []mitmHostPattern, host string) bool {
	included := false
	for _, p := range patterns {
		if !p.matches(host) {
			continue
		}
		if p.exclude {
			return false
		}
		included = true
	}
	return included
}

// mitmRuleMatchers splits patterns into sing-box domain and
// domain_suffix lists for includes and exclusions. A wildcard
// becomes domain_suffix (sing-box domain_suffix matches the
// apex too when the value has no leading dot), an exact entry
// becomes domain.
func mitmRuleMatchers(patterns []mitmHostPattern) (inc, exc map[string]any) {
	inc = map[string]any{}
	exc = map[string]any{}
	var incDomain, incSuffix, excDomain, excSuffix []string
	for _, p := range patterns {
		switch {
		case p.exclude && p.wild:
			excSuffix = append(excSuffix, p.suffix)
		case p.exclude:
			excDomain = append(excDomain, p.suffix)
		case p.wild:
			incSuffix = append(incSuffix, p.suffix)
		default:
			incDomain = append(incDomain, p.suffix)
		}
	}
	if len(incDomain) > 0 {
		inc["domain"] = incDomain
	}
	if len(incSuffix) > 0 {
		inc["domain_suffix"] = incSuffix
	}
	if len(excDomain) > 0 {
		exc["domain"] = excDomain
	}
	if len(excSuffix) > 0 {
		exc["domain_suffix"] = excSuffix
	}
	return inc, exc
}

// mitmRouteRules compiles the intercept rules: QUIC reject
// first (when enabled), then TCP 80/443 to the loopback MitM
// server. Both match only tun-in flows so upstream re-entry
// through the mixed inbound is never re-intercepted.
func mitmRouteRules(m *ProfileMitM) []any {
	patterns := parseMitMHosts(m.Hosts)
	inc, exc := mitmRuleMatchers(patterns)
	if len(inc) == 0 {
		return nil
	}
	hostRule := func() map[string]any {
		r := map[string]any{}
		for k, v := range inc {
			r[k] = v
		}
		return r
	}
	wrap := func(base map[string]any) map[string]any {
		if len(exc) == 0 {
			for k, v := range hostRule() {
				base[k] = v
			}
			return base
		}
		excl := map[string]any{"invert": true}
		for k, v := range exc {
			excl[k] = v
		}
		// Logical rules carry matchers only in sub-rules; the
		// inbound/network/port conditions move inside too.
		flow := map[string]any{}
		for _, k := range []string{"inbound", "network", "port"} {
			if v, ok := base[k]; ok {
				flow[k] = v
				delete(base, k)
			}
		}
		base["type"] = "logical"
		base["mode"] = "and"
		base["rules"] = []any{hostRule(), excl, flow}
		return base
	}
	var rules []any
	if m.BlockQUIC {
		rules = append(rules, wrap(map[string]any{
			"inbound": []string{"tun-in"}, "network": "udp",
			"port": []int{443}, "action": "reject",
		}))
	}
	rules = append(rules, wrap(map[string]any{
		"inbound": []string{"tun-in"}, "network": "tcp",
		"port": []int{80, 443}, "action": "route",
		"outbound": "direct", "override_address": "127.0.0.1",
		"override_port": MitMListenPort,
	}))
	return rules
}

const (
	mitmMaxCaptures     = 80
	mitmMaxBodyPreview  = 16 << 10 // 16 KB per side for extension memory safety
	mitmMaxLeafCache    = 128      // bounded leaf cert cache for ~50 MB jetsam budget
	mitmMaxBufferedBody = 1 << 20  // 1 MB cap; larger/non-matching/binary responses stream directly
)

// MitMCapture stores one locally decrypted HTTP or HTTPS exchange
// inside an in-memory ring buffer. Nothing is uploaded off-device.
type MitMCapture struct {
	ID          int64             `json:"id"`
	Time        string            `json:"time"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"`
	Status      int               `json:"status"`
	DurationMS  int64             `json:"duration_ms"`
	ReqHeaders  map[string]string `json:"req_headers,omitempty"`
	RespHeaders map[string]string `json:"resp_headers,omitempty"`
	ReqBody     string            `json:"req_body,omitempty"`
	RespBody    string            `json:"resp_body,omitempty"`
	Rewritten   bool              `json:"rewritten"`
	Mocked      bool              `json:"mocked"`
}

var (
	mitmCapMu  sync.Mutex
	mitmCapSeq int64
	mitmCaps   []MitMCapture
)

func recordMitMCapture(entry MitMCapture) {
	mitmCapMu.Lock()
	defer mitmCapMu.Unlock()
	mitmCapSeq++
	entry.ID = mitmCapSeq
	if entry.Time == "" {
		entry.Time = time.Now().Format(time.RFC3339)
	}
	mitmCaps = append(mitmCaps, entry)
	if len(mitmCaps) > mitmMaxCaptures {
		mitmCaps = mitmCaps[len(mitmCaps)-mitmMaxCaptures:]
	}
}

// MitMCaptures returns captured decrypted exchanges as a JSON array,
// newest first. Strictly local in-memory data inside the extension.
func MitMCaptures() string {
	mitmCapMu.Lock()
	defer mitmCapMu.Unlock()
	if len(mitmCaps) == 0 {
		return "[]"
	}
	rev := make([]MitMCapture, len(mitmCaps))
	for i := range mitmCaps {
		rev[i] = mitmCaps[len(mitmCaps)-1-i]
	}
	data, err := json.Marshal(rev)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// ClearMitMCaptures empties the in-memory decrypted capture buffer.
func ClearMitMCaptures() {
	mitmCapMu.Lock()
	defer mitmCapMu.Unlock()
	mitmCaps = nil
}

func canonicalHeaderMap(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[http.CanonicalHeaderKey(k)] = strings.Join(vs, ", ")
	}
	return out
}

func isBinaryContentType(ct string) bool {
	ct = strings.ToLower(ct)
	for _, p := range []string{
		"image/", "audio/", "video/", "font/",
		"application/octet-stream", "application/pdf", "application/zip",
	} {
		if strings.Contains(ct, p) {
			return true
		}
	}
	return false
}

func formatCaptureBody(raw []byte, contentType string) string {
	if len(raw) == 0 {
		return ""
	}
	if isBinaryContentType(contentType) {
		return fmt.Sprintf("[二进制内容，共 %d 字节]", len(raw))
	}
	sample := raw
	truncated := false
	if len(sample) > mitmMaxBodyPreview {
		sample = sample[:mitmMaxBodyPreview]
		for len(sample) > 0 && !utf8.Valid(sample) {
			sample = sample[:len(sample)-1]
		}
		truncated = true
	}
	if !utf8.Valid(sample) {
		return fmt.Sprintf("[二进制内容，共 %d 字节]", len(raw))
	}
	if truncated {
		return string(sample) + fmt.Sprintf("\n...[已截断，原始 %d 字节]", len(raw))
	}
	return string(sample)
}

// MitMScriptRunner is implemented on iOS with JavaScriptCore (lazy, low-memory,
// zero CGo deps). Passing nil disables script execution cleanly (e.g. Go tests).
type MitMScriptRunner interface {
	RunScript(payloadJSON string) string
}

var (
	mitmScriptMu     sync.RWMutex
	mitmScriptRunner MitMScriptRunner
)

// SetMitMScriptRunner registers or clears the lazy JS evaluator used by MitM.
func SetMitMScriptRunner(runner MitMScriptRunner) {
	mitmScriptMu.Lock()
	mitmScriptRunner = runner
	mitmScriptMu.Unlock()
}

func getMitMScriptRunner() MitMScriptRunner {
	mitmScriptMu.RLock()
	defer mitmScriptMu.RUnlock()
	return mitmScriptRunner
}

type compiledMitMScript struct {
	rule MitMScriptRule
	re   *regexp.Regexp
}

const (
	mitmDefaultScriptMaxSize = 512 << 10 // 512 KB default cap per script
	mitmDefaultScriptTimeout = 5         // 5 seconds default timeout
)

var (
	mitmLogMu    sync.Mutex
	mitmLogLines []string
	mitmLogHook  func(string)
)

func appendMitMLog(msg string) {
	line := time.Now().Format(time.RFC3339) + " " + msg
	mitmLogMu.Lock()
	mitmLogLines = append(mitmLogLines, line)
	if len(mitmLogLines) > 120 {
		mitmLogLines = mitmLogLines[len(mitmLogLines)-120:]
	}
	hook := mitmLogHook
	mitmLogMu.Unlock()
	if hook != nil {
		hook(line)
	}
	mitmMu.Lock()
	if mitmActive != nil {
		mitmActive.mu.Lock()
		mitmActive.lastErr = msg
		mitmActive.mu.Unlock()
	}
	mitmMu.Unlock()
}

// MitMLogs returns recent MitM and script skip diagnostic lines (no build tag required).
func MitMLogs() string {
	mitmLogMu.Lock()
	defer mitmLogMu.Unlock()
	if len(mitmLogLines) == 0 {
		return ""
	}
	return strings.Join(mitmLogLines, "\n")
}

func compileMitMScripts(rules []MitMScriptRule) []compiledMitMScript {
	var out []compiledMitMScript
	for _, r := range rules {
		label := r.Name
		if label == "" {
			label = r.Pattern
		}
		if !r.Enabled {
			continue
		}
		if strings.TrimSpace(r.Code) == "" {
			appendMitMLog("[script: " + label + "] skipped: empty code (not cached)")
			continue
		}
		if r.Pattern == "" {
			appendMitMLog("[script: " + label + "] skipped: empty pattern")
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(r.Type))
		if kind != "http-request" && kind != "http-response" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			appendMitMLog("[script: " + label + "] skipped: invalid regex: " + err.Error())
			continue
		}
		r.Type = kind
		if r.MaxSize <= 0 || r.MaxSize > mitmMaxBufferedBody {
			r.MaxSize = mitmDefaultScriptMaxSize
		}
		if r.Timeout <= 0 {
			r.Timeout = mitmDefaultScriptTimeout
		} else if r.Timeout > 10 {
			r.Timeout = 10
		}
		out = append(out, compiledMitMScript{rule: r, re: re})
	}
	return out
}

type mitmScriptPayload struct {
	Phase    string             `json:"phase"`
	Name     string             `json:"name,omitempty"`
	Code     string             `json:"code"`
	Argument string             `json:"argument,omitempty"`
	Timeout  int                `json:"timeout"`
	Request  mitmScriptRequest  `json:"request"`
	Response *mitmScriptRespObj `json:"response,omitempty"`
}

type mitmScriptRequest struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
}

type mitmScriptRespObj struct {
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type mitmScriptResult struct {
	Abort    bool               `json:"abort,omitempty"`
	Request  *mitmScriptRequest `json:"request,omitempty"`
	Response *mitmScriptRespObj `json:"response,omitempty"`
	Error    string             `json:"error,omitempty"`
}

type mitmServer struct {
	cfg             mitmRuntime
	patterns        []mitmHostPattern
	compiledScripts []compiledMitMScript
	caCert   *x509.Certificate
	caKey    any // *rsa.PrivateKey or *ecdsa.PrivateKey
	listener net.Listener

	mu       sync.Mutex
	leafs    map[string]*tls.Certificate
	accepted int
	served   int
	errors   int
	lastHost string
	lastErr  string
}

var (
	mitmMu     sync.Mutex
	mitmActive *mitmServer
)

// StartMitM starts the loopback interception server from the
// JSON runtime config. Extension side, before sing-box starts:
// the compiled route rules point at this port, so a bind
// failure must fail the tunnel start instead of black-holing
// the intercepted hostnames.
func StartMitM(configJSON string) error {
	_, err := startMitM(configJSON)
	return err
}

func startMitM(configJSON string) (net.Addr, error) {
	var cfg mitmRuntime
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("mitm config: %w", err)
	}
	patterns := parseMitMHosts(cfg.Hosts)
	if len(patterns) == 0 {
		return nil, fmt.Errorf("mitm: no hostnames")
	}
	caCert, caKey, err := parseCAPair(cfg.CACertPEM, cfg.CAKeyPEM)
	if err != nil {
		return nil, err
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = MitMListenPort
	}
	if cfg.UpstreamPort == 0 {
		cfg.UpstreamPort = MitMUpstreamPort
	}
	mitmMu.Lock()
	defer mitmMu.Unlock()
	if mitmActive != nil {
		mitmActive.listener.Close()
		mitmActive = nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.ListenPort))
	if err != nil {
		return nil, fmt.Errorf("mitm listen: %w", err)
	}
	s := &mitmServer{
		cfg: cfg, patterns: patterns,
		compiledScripts: compileMitMScripts(cfg.Scripts),
		caCert: caCert, caKey: caKey,
		listener: ln, leafs: map[string]*tls.Certificate{},
	}
	mitmActive = s
	go s.acceptLoop()
	return ln.Addr(), nil
}

// StopMitM stops the interception server. Safe when not running.
func StopMitM() {
	mitmMu.Lock()
	if mitmActive != nil {
		mitmActive.listener.Close()
		mitmActive.mu.Lock()
		mitmActive.leafs = nil
		mitmActive.mu.Unlock()
		mitmActive = nil
	}
	mitmMu.Unlock()
	ClearMitMCaptures()
}

// MitMRunning reports whether the interception server is up.
func MitMRunning() bool {
	mitmMu.Lock()
	defer mitmMu.Unlock()
	return mitmActive != nil
}

// MitMStats returns JSON counters for the log and MitM page:
// accepted connections, served requests, errors, last host
// and last error.
func MitMStats() string {
	mitmMu.Lock()
	s := mitmActive
	mitmMu.Unlock()
	if s == nil {
		return `{"running":false}`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(map[string]any{
		"running": true, "accepted": s.accepted, "served": s.served,
		"errors": s.errors, "last_host": s.lastHost, "last_error": s.lastErr,
	})
	return string(b)
}

func parseCAPair(certPEM, keyPEM string) (*x509.Certificate, any, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil {
		return nil, nil, fmt.Errorf("mitm: CA certificate PEM unreadable")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("mitm: CA certificate: %w", err)
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return nil, nil, fmt.Errorf("mitm: CA key PEM unreadable")
	}
	if key, err := x509.ParsePKCS1PrivateKey(kb.Bytes); err == nil {
		return cert, key, nil
	}
	if key, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		return cert, key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("mitm: CA key: %w", err)
	}
	return cert, key, nil
}

func (s *mitmServer) noteError(host string, err error) {
	s.mu.Lock()
	s.errors++
	if host != "" {
		s.lastHost = host
	}
	s.lastErr = err.Error()
	s.mu.Unlock()
}

func (s *mitmServer) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.accepted++
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

// handleConn peeks the first byte: 0x16 is a TLS ClientHello
// (port 443 flow), anything else is plain HTTP (port 80 flow).
func (s *mitmServer) handleConn(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(raw)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	conn := &bufferedConn{Conn: raw, r: br}
	if first[0] == 0x16 {
		s.handleTLS(conn)
	} else {
		s.serveHTTP1(conn, "", false)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (s *mitmServer) tlsConfigFor(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	host := hello.ServerName
	if host == "" {
		return nil, fmt.Errorf("mitm: no SNI")
	}
	if !mitmHostMatches(s.patterns, host) {
		return nil, fmt.Errorf("mitm: sni=%s not in hostname list (patterns=%d)", host, len(s.patterns))
	}
	leaf, err := s.leafFor(host)
	if err != nil {
		return nil, err
	}
	protos := []string{"http/1.1"}
	if s.cfg.HTTP2 {
		protos = []string{"h2", "http/1.1"}
	}
	// Only offer ALPN values the client asked for.
	var offered []string
	for _, p := range protos {
		for _, want := range hello.SupportedProtos {
			if want == p {
				offered = append(offered, p)
			}
		}
	}
	if len(offered) == 0 {
		offered = []string{"http/1.1"}
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   offered,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// leafFor forges (and caches) a per-host leaf signed by the CA.
// ECDSA P-256 keeps generation fast and the extension light;
// validity stays inside the 398-day limit iOS enforces.
func (s *mitmServer) leafFor(host string) (*tls.Certificate, error) {
	s.mu.Lock()
	if leaf, ok := s.leafs[host]; ok {
		s.mu.Unlock()
		return leaf, nil
	}
	s.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 397),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, &key.PublicKey, s.caKey)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, s.caCert.Raw},
		PrivateKey:  key,
	}
	s.mu.Lock()
	if len(s.leafs) >= mitmMaxLeafCache {
		s.leafs = map[string]*tls.Certificate{}
	}
	s.leafs[host] = leaf
	s.mu.Unlock()
	return leaf, nil
}

func (s *mitmServer) handleTLS(raw net.Conn) {
	tlsConn := tls.Server(raw, &tls.Config{
		GetConfigForClient: s.tlsConfigFor,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		s.noteError("", fmt.Errorf("tls handshake: %w", err))
		return
	}
	host := tlsConn.ConnectionState().ServerName
	s.mu.Lock()
	s.lastHost = host
	s.mu.Unlock()
	_ = tlsConn.SetDeadline(time.Time{})
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		srv := &http2.Server{}
		srv.ServeConn(tlsConn, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.serveRequest(w, r, host, true)
			}),
		})
		return
	}
	s.serveHTTP1(tlsConn, host, true)
}

// serveHTTP1 loops HTTP/1.1 requests on one connection until
// close. host is the SNI name for TLS flows; plain flows take
// it from each request Host header.
func (s *mitmServer) serveHTTP1(conn net.Conn, host string, secure bool) {
	br := bufio.NewReader(conn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqHost := host
		if reqHost == "" {
			reqHost = req.Host
		}
		rec := &responseRecorder{header: http.Header{}}
		s.serveRequest(rec, req, reqHost, secure)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		resp := &http.Response{
			StatusCode:    rec.status,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        rec.header,
			Body:          io.NopCloser(bytes.NewReader(rec.body.Bytes())),
			ContentLength: int64(rec.body.Len()),
			Request:       req,
		}
		resp.Header.Del("Content-Length")
		resp.Header.Del("Transfer-Encoding")
		if err := resp.Write(conn); err != nil {
			return
		}
		if req.Close {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
}

type responseRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *responseRecorder) Header() http.Header         { return r.header }
func (r *responseRecorder) WriteHeader(status int)      { r.status = status }
func (r *responseRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }

// serveRequest is the shared HTTP/1.1 and HTTP/2 handler:
// rewrite rules first (mock short-circuits), then forward to
// the origin through sing-box, then body rewrites on the way
// back.
func (s *mitmServer) serveRequest(w http.ResponseWriter, r *http.Request, host string, secure bool) {
	scheme := "http"
	port := 80
	if secure {
		scheme = "https"
		port = 443
	}
	hostname := host
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname = h
		if n, err := net.LookupPort("tcp", p); err == nil {
			port = n
		}
	}
	if hostname == "" {
		hostname = r.Host
		if h, _, err := net.SplitHostPort(hostname); err == nil {
			hostname = h
		}
	}
	if !mitmHostMatches(s.patterns, hostname) {
		http.Error(w, "mao mitm: host not in list", http.StatusForbidden)
		return
	}
	urlHost := hostname
	if (secure && port != 443) || (!secure && port != 80) {
		urlHost = net.JoinHostPort(hostname, strconv.Itoa(port))
	}
	rawURL := scheme + "://" + urlHost + r.URL.RequestURI()
	if r.URL.IsAbs() {
		rawURL = r.URL.String()
	}
	startTime := time.Now()
	origURL := rawURL
	body, _ := io.ReadAll(io.LimitReader(r.Body, mitmMaxBufferedBody))
	r.Body.Close()
	reqContentType := r.Header.Get("Content-Type")
	reqHeadersSnap := canonicalHeaderMap(r.Header)
	reqRewritten := false
	isInternalReq := r.Header.Get("X-Mao-Internal") == "1" 

	// Request-phase rewrites: url, header, mock.
	headers := map[string]string{}
	for k := range r.Header {
		headers[k] = r.Header.Get(k)
	}
	headersJSON, _ := json.Marshal(headers)
	rulesJSON, _ := json.Marshal(s.cfg.Rewrites)
	out, err := ApplyRewrite(string(rulesJSON), rawURL, string(headersJSON), "")
	if err == nil {
		var res struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
			Status  int               `json:"status"`
			Mocked  bool              `json:"mocked"`
			Matched int               `json:"matched"`
		}
		if json.Unmarshal([]byte(out), &res) == nil {
			if res.Matched > 0 {
				reqRewritten = true
			}
			if res.Mocked {
				s.mu.Lock()
				s.served++
				s.lastHost = hostname
				s.mu.Unlock()
				ct := "text/plain; charset=utf-8"
				trimmed := strings.TrimSpace(res.Body)
				if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
					ct = "application/json; charset=utf-8"
				}
				mockHeaders := http.Header{}
				mockHeaders.Set("Content-Type", ct)
				mockHeaders.Set("Content-Length", strconv.Itoa(len(res.Body)))
				recordMitMCapture(MitMCapture{
					Method:      r.Method,
					URL:         origURL,
					Host:        hostname,
					Status:      res.Status,
					DurationMS:  time.Since(startTime).Milliseconds(),
					ReqHeaders:  reqHeadersSnap,
					RespHeaders: canonicalHeaderMap(mockHeaders),
					ReqBody:     formatCaptureBody(body, reqContentType),
					RespBody:    formatCaptureBody([]byte(res.Body), ct),
					Rewritten:   true,
					Mocked:      true,
				})
				w.Header().Set("Content-Type", ct)
				w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
				w.WriteHeader(res.Status)
				_, _ = io.WriteString(w, res.Body)
				return
			}
			rawURL = res.URL
			for k := range r.Header {
				keep := false
				for rk := range res.Headers {
					if strings.EqualFold(k, rk) {
						keep = true
						break
					}
				}
				if !keep {
					r.Header.Del(k)
				}
			}
			for k, v := range res.Headers {
				r.Header.Set(http.CanonicalHeaderKey(k), v)
			}
		}
	}

	// Phase 1 http-request JS scripts (lazy: only invoked on regex match, before dialing upstream).
	if !isInternalReq {
		if runner := getMitMScriptRunner(); runner != nil && len(s.compiledScripts) > 0 {
		reqHdrMap := map[string]string{}
		for k := range r.Header {
			reqHdrMap[k] = r.Header.Get(k)
		}
		for _, cs := range s.compiledScripts {
			if cs.rule.Type != "http-request" || (!cs.re.MatchString(rawURL) && !cs.re.MatchString(origURL)) {
				continue
			}
			reqBodyStr := ""
			if cs.rule.RequiresBody && len(body) > 0 {
				if len(body) > cs.rule.MaxSize {
					appendMitMLog(fmt.Sprintf("[script: %s] skipped: request body %d > max-size %d", cs.rule.Name, len(body), cs.rule.MaxSize))
					continue
				}
				reqBodyStr = string(body)
			}
			payload := mitmScriptPayload{
				Phase:    "http-request",
				Name:     cs.rule.Name,
				Code:     cs.rule.Code,
				Argument: cs.rule.Argument,
				Timeout:  cs.rule.Timeout,
				Request: mitmScriptRequest{
					URL:     rawURL,
					Method:  r.Method,
					Headers: reqHdrMap,
					Body:    reqBodyStr,
				},
			}
			pb, err := json.Marshal(payload)
			if err != nil {
				continue
			}
			outStr := runner.RunScript(string(pb))
			if outStr == "" {
				continue
			}
			var sres mitmScriptResult
			if json.Unmarshal([]byte(outStr), &sres) != nil {
				continue
			}
			if sres.Abort {
				recordMitMCapture(MitMCapture{
					Method:     r.Method,
					URL:        origURL,
					Host:       hostname,
					Status:     403,
					DurationMS: time.Since(startTime).Milliseconds(),
					ReqHeaders: reqHeadersSnap,
					ReqBody:    formatCaptureBody(body, reqContentType),
					RespBody:   "[script aborted]",
					Rewritten:  true,
					Mocked:     true,
				})
				w.WriteHeader(403)
				return
			}
			if sres.Response != nil {
				status := sres.Response.Status
				if status < 100 || status > 599 {
					status = 200
				}
				mockHeaders := http.Header{}
				for k, v := range sres.Response.Headers {
					mockHeaders.Set(http.CanonicalHeaderKey(k), v)
				}
				if mockHeaders.Get("Content-Type") == "" {
					trimmed := strings.TrimSpace(sres.Response.Body)
					if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
						mockHeaders.Set("Content-Type", "application/json; charset=utf-8")
					} else {
						mockHeaders.Set("Content-Type", "text/plain; charset=utf-8")
					}
				}
				mockHeaders.Del("Content-Encoding")
				mockHeaders.Del("Transfer-Encoding")
				mockHeaders.Set("Content-Length", strconv.Itoa(len(sres.Response.Body)))
				for k, vs := range mockHeaders {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
				recordMitMCapture(MitMCapture{
					Method:      r.Method,
					URL:         origURL,
					Host:        hostname,
					Status:      status,
					DurationMS:  time.Since(startTime).Milliseconds(),
					ReqHeaders:  reqHeadersSnap,
					RespHeaders: canonicalHeaderMap(mockHeaders),
					ReqBody:     formatCaptureBody(body, reqContentType),
					RespBody:    formatCaptureBody([]byte(sres.Response.Body), mockHeaders.Get("Content-Type")),
					Rewritten:   true,
					Mocked:      true,
				})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, sres.Response.Body)
				return
			}
			if sres.Request != nil {
				reqRewritten = true
				if sres.Request.URL != "" {
					rawURL = sres.Request.URL
				}
				if sres.Request.Headers != nil {
					reqHdrMap = sres.Request.Headers
					for k := range r.Header {
						r.Header.Del(k)
					}
					for k, v := range sres.Request.Headers {
						r.Header.Set(http.CanonicalHeaderKey(k), v)
					}
				}
				if cs.rule.RequiresBody && sres.Request.Body != "" {
					body = []byte(sres.Request.Body)
				}
			}
		}
		}
	}

	target, err := url.Parse(rawURL)
	if err != nil || target.Host == "" {
		target = &url.URL{Scheme: scheme, Host: hostname, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	}
	upReq := &http.Request{
		Method:        r.Method,
		URL:           target,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        r.Header.Clone(),
		Host:          target.Host,
		ContentLength: int64(len(body)),
	}
	if len(body) > 0 {
		upReq.Body = io.NopCloser(bytes.NewReader(body))
	}
	// Hop-by-hop headers must not cross the proxy.
	for _, h := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		upReq.Header.Del(h)
	}
	// Ask for identity encoding when body rewrites exist, so
	// replacements see plain text.
	hasBodyRewrite := false
	if !isInternalReq {
		for _, rule := range s.cfg.Rewrites {
			if !rule.Enabled || rule.Pattern == "" || (rule.Type != "body" && rule.Type != "body-jq") {
				continue
			}
			if re, err := regexp.Compile(rule.Pattern); err == nil && (re.MatchString(rawURL) || re.MatchString(origURL)) {
				hasBodyRewrite = true
				break
			}
		}
	}
	hasRespScript := false
	if !isInternalReq && getMitMScriptRunner() != nil && len(s.compiledScripts) > 0 {
		for _, cs := range s.compiledScripts {
			if cs.rule.Type == "http-response" && (cs.re.MatchString(rawURL) || cs.re.MatchString(origURL)) {
				hasRespScript = true
				break
			}
		}
	}
	if hasBodyRewrite || hasRespScript {
		upReq.Header.Set("Accept-Encoding", "identity")
	}

	upHost, upPort, upSecure := hostname, port, secure
	if target.Scheme == "https" {
		upSecure = true
		upPort = 443
	} else if target.Scheme == "http" {
		upSecure = false
		upPort = 80
	}
	if target.Host != "" {
		if h, ps, err := net.SplitHostPort(target.Host); err == nil {
			upHost = h
			if n, err := net.LookupPort("tcp", ps); err == nil {
				upPort = n
			}
		} else {
			upHost = target.Host
		}
	}
	transport := s.upstreamTransport(upHost, upPort, upSecure, r.ProtoMajor == 2)
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(upReq)
	if err != nil {
		s.noteError(hostname, fmt.Errorf("upstream %s: %w", hostname, err))
		recordMitMCapture(MitMCapture{
			Method:     r.Method,
			URL:        rawURL,
			Host:       hostname,
			Status:     http.StatusBadGateway,
			DurationMS: time.Since(startTime).Milliseconds(),
			ReqHeaders: reqHeadersSnap,
			ReqBody:    formatCaptureBody(body, reqContentType),
			RespBody:   "mao mitm upstream: " + err.Error(),
			Rewritten:  reqRewritten,
			Mocked:     false,
		})
		http.Error(w, "mao mitm upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	s.mu.Lock()
	s.served++
	s.lastHost = hostname
	s.mu.Unlock()

	respCT := resp.Header.Get("Content-Type")
	// Stream binary or large responses straight through without buffering in RAM.
	if (!hasBodyRewrite && !hasRespScript) || isBinaryContentType(respCT) || resp.ContentLength > mitmMaxBufferedBody {
		for k, vs := range resp.Header {
			if strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
				continue
			}
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		n, _ := io.Copy(w, resp.Body)
		recordMitMCapture(MitMCapture{
			Method:      r.Method,
			URL:         rawURL,
			Host:        hostname,
			Status:      resp.StatusCode,
			DurationMS:  time.Since(startTime).Milliseconds(),
			ReqHeaders:  reqHeadersSnap,
			RespHeaders: canonicalHeaderMap(resp.Header),
			ReqBody:     formatCaptureBody(body, reqContentType),
			RespBody:    fmt.Sprintf("[流式直通未缓存在内存，共 %d 字节]", n),
			Rewritten:   reqRewritten,
			Mocked:      false,
		})
		return
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, mitmMaxBufferedBody))
	bodyRewritten := false
	if hasBodyRewrite && len(respBody) > 0 {
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			if gr, err := gzip.NewReader(bytes.NewReader(respBody)); err == nil {
				if decoded, err := io.ReadAll(io.LimitReader(gr, mitmMaxBufferedBody+1)); err == nil && len(decoded) <= mitmMaxBufferedBody {
					respBody = decoded
					resp.Header.Del("Content-Encoding")
				} else if err == nil {
					appendMitMLog("[mitm] skipped gzip decode: expanded body > 1 MB cap")
				}
				gr.Close()
			}
		}
		for _, rule := range s.cfg.Rewrites {
			if !rule.Enabled || rule.Pattern == "" || rule.Replacement == "" {
				continue
			}
			if rule.Type != "body" && rule.Type != "body-jq" {
				continue
			}
			re, err := regexp.Compile(rule.Pattern)
			if err != nil || (!re.MatchString(rawURL) && !re.MatchString(origURL)) {
				continue
			}
			if rule.Type == "body-jq" {
				if updated, changed, jqErr := applyJQLite(respBody, rule.Replacement); jqErr == nil && changed {
					respBody = updated
					bodyRewritten = true
				}
				continue
			}
			bodyRewritten = true
			if bodyRe, err := regexp.Compile(rule.Replacement); err == nil {
				respBody = bodyRe.ReplaceAll(respBody, []byte(rule.Value))
			} else {
				respBody = bytes.ReplaceAll(respBody, []byte(rule.Replacement), []byte(rule.Value))
			}
		}
	}
	// Phase 1 http-response JS scripts (lazy, bounded by max-size).
	if hasRespScript && len(respBody) > 0 {
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			if gr, err := gzip.NewReader(bytes.NewReader(respBody)); err == nil {
				if decoded, err := io.ReadAll(io.LimitReader(gr, mitmMaxBufferedBody+1)); err == nil && len(decoded) <= mitmMaxBufferedBody {
					respBody = decoded
					resp.Header.Del("Content-Encoding")
				} else if err == nil {
					appendMitMLog("[mitm] skipped gzip decode: expanded body > 1 MB cap")
				}
				gr.Close()
			}
		}
	}
	if runner := getMitMScriptRunner(); runner != nil && hasRespScript {
		reqHdrMap := map[string]string{}
		for k := range r.Header {
			reqHdrMap[k] = r.Header.Get(k)
		}
		respHdrMap := map[string]string{}
		for k := range resp.Header {
			respHdrMap[k] = resp.Header.Get(k)
		}
		for _, cs := range s.compiledScripts {
			if cs.rule.Type != "http-response" || (!cs.re.MatchString(rawURL) && !cs.re.MatchString(origURL)) {
				continue
			}
			respBodyStr := ""
			if cs.rule.RequiresBody && len(respBody) > 0 {
				if len(respBody) > cs.rule.MaxSize {
					appendMitMLog(fmt.Sprintf("[script: %s] skipped: response body %d > max-size %d", cs.rule.Name, len(respBody), cs.rule.MaxSize))
					continue // enforce max-size cap for NE memory safety
				}
				respBodyStr = string(respBody)
			}
			payload := mitmScriptPayload{
				Phase:    "http-response",
				Name:     cs.rule.Name,
				Code:     cs.rule.Code,
				Argument: cs.rule.Argument,
				Timeout:  cs.rule.Timeout,
				Request: mitmScriptRequest{
					URL:     rawURL,
					Method:  r.Method,
					Headers: reqHdrMap,
				},
				Response: &mitmScriptRespObj{
					Status:  resp.StatusCode,
					Headers: respHdrMap,
					Body:    respBodyStr,
				},
			}
			pb, err := json.Marshal(payload)
			if err != nil {
				continue
			}
			outStr := runner.RunScript(string(pb))
			if outStr == "" {
				continue
			}
			var sres mitmScriptResult
			if json.Unmarshal([]byte(outStr), &sres) != nil {
				continue
			}
			if sres.Response != nil {
				bodyRewritten = true
				if sres.Response.Status >= 100 && sres.Response.Status <= 599 {
					resp.StatusCode = sres.Response.Status
				}
				if sres.Response.Headers != nil {
					respHdrMap = sres.Response.Headers
					for k := range resp.Header {
						resp.Header.Del(k)
					}
					for k, v := range sres.Response.Headers {
						resp.Header.Set(http.CanonicalHeaderKey(k), v)
					}
				}
				if cs.rule.RequiresBody && sres.Response.Body != "" {
					respBody = []byte(sres.Response.Body)
				}
			}
		}
	}
	for k, vs := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	recordMitMCapture(MitMCapture{
		Method:      r.Method,
		URL:         rawURL,
		Host:        hostname,
		Status:      resp.StatusCode,
		DurationMS:  time.Since(startTime).Milliseconds(),
		ReqHeaders:  reqHeadersSnap,
		RespHeaders: canonicalHeaderMap(resp.Header),
		ReqBody:     formatCaptureBody(body, reqContentType),
		RespBody:    formatCaptureBody(respBody, resp.Header.Get("Content-Type")),
		Rewritten:   reqRewritten || bodyRewritten,
		Mocked:      false,
	})
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(respBody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// upstreamTransport dials the origin through the sing-box
// mixed inbound with HTTP CONNECT, then TLS with the real
// hostname. SkipVerify is the Surge 跳过服务端证书验证 option.
func (s *mitmServer) upstreamTransport(hostname string, port int, secure, wantH2 bool) *http.Transport {
	dial := func() (net.Conn, error) {
		proxy, err := net.DialTimeout("tcp",
			fmt.Sprintf("127.0.0.1:%d", s.cfg.UpstreamPort), 10*time.Second)
		if err != nil {
			return nil, fmt.Errorf("sing-box upstream inbound: %w", err)
		}
		target := net.JoinHostPort(hostname, fmt.Sprintf("%d", port))
		_, err = fmt.Fprintf(proxy, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if err != nil {
			proxy.Close()
			return nil, err
		}
		br := bufio.NewReader(proxy)
		resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil {
			proxy.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			proxy.Close()
			return nil, fmt.Errorf("CONNECT %s: %s", target, resp.Status)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: proxy, r: br}, nil
		}
		return proxy, nil
	}
	tr := &http.Transport{
		DisableKeepAlives:   true,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial()
		},
	}
	if secure {
		protos := []string{"http/1.1"}
		if s.cfg.HTTP2 && wantH2 {
			protos = []string{"h2", "http/1.1"}
			tr.ForceAttemptHTTP2 = true
		}
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dial()
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(raw, &tls.Config{
				ServerName:         hostname,
				InsecureSkipVerify: s.cfg.SkipVerify,
				NextProtos:         protos,
				MinVersion:         tls.VersionTLS12,
			})
			if err := tlsConn.Handshake(); err != nil {
				raw.Close()
				return nil, err
			}
			return tlsConn, nil
		}
	}
	return tr
}

// MobileConfig builds an iOS configuration profile carrying
// the CA as a root certificate payload. The app serves it
// from a loopback HTTP server and opens it in the browser,
// which is how Surge 安装证书 triggers the system profile
// install flow.
func MobileConfig(certPEM, name string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", fmt.Errorf("CA certificate PEM unreadable")
	}
	if name == "" {
		name = "mao MitM CA"
	}
	esc := xmlEscape(name)
	uuid := func() string {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		h := hex.EncodeToString(b)
		return strings.ToUpper(h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:])
	}
	b64 := base64.StdEncoding.EncodeToString(block.Bytes)
	var wrapped strings.Builder
	for len(b64) > 52 {
		wrapped.WriteString(b64[:52] + "\n")
		b64 = b64[52:]
	}
	wrapped.WriteString(b64)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>%s.crt</string>
			<key>PayloadContent</key>
			<data>
%s
			</data>
			<key>PayloadDescription</key>
			<string>mao MitM CA root certificate</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>com.amorcupid.mao.mitm-ca.cert</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Installs the mao MitM CA. After installing, enable full trust in Settings, General, About, Certificate Trust Settings.</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>com.amorcupid.mao.mitm-ca</string>
	<key>PayloadOrganization</key>
	<string>mao</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, esc, wrapped.String(), esc, uuid(), esc, uuid()), nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// ExportP12 encodes the CA certificate and key as a PKCS#12
// bundle (base64), Surge 导出 .p12 equivalent. The bundle is
// unencrypted with no MAC, the form other proxy clients
// accept for CA import; treat the file as a private key.
func ExportP12(certPEM, keyPEM, name string) (string, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil {
		return "", fmt.Errorf("CA certificate PEM unreadable")
	}
	_, key, err := parseCAPair(certPEM, keyPEM)
	if err != nil {
		return "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = "mao MitM CA"
	}
	der, err := encodeP12(cb.Bytes, pkcs8, name)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

var (
	oidData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidCertBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidKeyBag   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidX509Cert = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendly = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKey = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
)

// encodeP12 hand-encodes PFX with one cert bag and one
// unshrouded key bag. Go stdlib has no PKCS#12 encoder.
func encodeP12(certDER, pkcs8DER []byte, name string) ([]byte, error) {
	localID := make([]byte, 20)
	if _, err := rand.Read(localID); err != nil {
		return nil, err
	}
	attrs, err := p12Attributes(name, localID)
	if err != nil {
		return nil, err
	}
	certBagValue, err := asn1.Marshal(struct {
		CertID    asn1.ObjectIdentifier
		CertValue []byte `asn1:"explicit,tag:0"`
	}{oidX509Cert, certDER})
	if err != nil {
		return nil, err
	}
	certBag, err := p12SafeBag(oidCertBag, certBagValue, attrs)
	if err != nil {
		return nil, err
	}
	keyBag, err := p12SafeBag(oidKeyBag, pkcs8DER, attrs)
	if err != nil {
		return nil, err
	}
	safeContents, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(certBag, keyBag...),
	})
	if err != nil {
		return nil, err
	}
	contentInfo, err := p12ContentInfo(safeContents)
	if err != nil {
		return nil, err
	}
	authSafe, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: contentInfo,
	})
	if err != nil {
		return nil, err
	}
	outer, err := p12ContentInfo(authSafe)
	if err != nil {
		return nil, err
	}
	version, err := asn1.Marshal(3)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(version, outer...),
	})
}

func p12ContentInfo(payload []byte) ([]byte, error) {
	oid, err := asn1.Marshal(oidData)
	if err != nil {
		return nil, err
	}
	octets, err := asn1.Marshal(payload)
	if err != nil {
		return nil, err
	}
	explicit, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: octets,
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(oid, explicit...),
	})
}

func p12SafeBag(bagID asn1.ObjectIdentifier, value, attrs []byte) ([]byte, error) {
	oid, err := asn1.Marshal(bagID)
	if err != nil {
		return nil, err
	}
	explicit, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value,
	})
	if err != nil {
		return nil, err
	}
	body := append(oid, explicit...)
	body = append(body, attrs...)
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: body,
	})
}

func p12Attributes(name string, localID []byte) ([]byte, error) {
	// friendlyName is a BMPString (UTF-16BE) inside a SET.
	var bmp []byte
	for _, r := range name {
		bmp = append(bmp, byte(r>>8), byte(r))
	}
	friendly, err := p12Attribute(oidFriendly, asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: 30, Bytes: bmp,
	})
	if err != nil {
		return nil, err
	}
	local, err := p12Attribute(oidLocalKey, asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: localID,
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
		Bytes: append(friendly, local...),
	})
}

func p12Attribute(oid asn1.ObjectIdentifier, value asn1.RawValue) ([]byte, error) {
	oidDER, err := asn1.Marshal(oid)
	if err != nil {
		return nil, err
	}
	valueDER, err := asn1.Marshal(value)
	if err != nil {
		return nil, err
	}
	set, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
		Bytes: valueDER,
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(oidDER, set...),
	})
}
