//go:build withmihomo

package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	mdns "github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/tunnel/statistic"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	mlog "github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
)

// Mihomo engine with tsubasa as a native outbound type.
//
// YAML nodes look like any other protocol:
//
//   - {name: tsu-1, type: tsubasa, server: 192.0.2.1, port: 15300,
//      password: xxx, obfs: tls}
//   - {name: tsu-2, type: tsubasa, url: "tsubasa://..."}
//
// Upstream mihomo has no outbound registry, so CI applies
// patches/mihomo/0001-external-outbound.patch to the pinned
// mihomo clone: adapter.ParseProxy consults
// adapter.ExternalOutboundFactories for unknown types, and
// constant gains a Tsubasa AdapterType. The factory below is
// registered from init, so groups, url-test, providers and
// rules treat tsubasa nodes exactly like vless nodes.
//
// Honest boundary: yamabiko's public API is proxy mode only
// (mobile.Start, a loopback SOCKS5 server, one instance at a
// time; the client session code is internal to yamabiko). So
// DialContext ensures the singleton instance serves this node
// (switching nodes restarts it, serialized by tsubasaMu) and
// then dials through it. From mihomo's side it is a real
// outbound; the loopback hop is an implementation detail, not
// a YAML-visible socks node the user must wire into groups.

var tsubasaMu sync.Mutex
var tsubasaCurrent string
var tsubasaKeysByName = map[string]string{}

// SetTsubasaKeys installs app-derived keys per tsubasa node
// name (JSON object). Extension side, before StartMihomo.
func SetTsubasaKeys(keysJSON string) error {
	var m map[string]string
	if err := json.Unmarshal([]byte(keysJSON), &m); err != nil {
		return err
	}
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	tsubasaKeysByName = m
	return nil
}

func ensureTsubasaInstance(name, toml string) error {
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	if tsubasaCurrent == name && TsubasaProxyRunning() {
		return nil
	}
	if TsubasaProxyRunning() {
		StopTsubasaProxy()
		// Allow loopback port 18081 to release before re-binding.
		time.Sleep(150 * time.Millisecond)
	}
	if keys := tsubasaKeysByName[name]; keys != "" {
		if err := PrimeKeys(keys); err != nil {
			mlog.Warnln("[tsubasa] %s prime keys failed: %v", name, err)
			return fmt.Errorf("tsubasa %s prime keys: %w", name, err)
		}
	} else {
		mlog.Warnln("[tsubasa] %s has no primed keys", name)
	}
	if err := StartTsubasaProxy(toml); err != nil {
		tsubasaCurrent = ""
		last := TsubasaLastError()
		if last != "" {
			mlog.Warnln("[tsubasa] %s start failed: %v (last=%s)", name, err, last)
			return fmt.Errorf("tsubasa %s start: %w (last=%s)", name, err, last)
		}
		mlog.Warnln("[tsubasa] %s start failed: %v", name, err)
		return fmt.Errorf("tsubasa %s start: %w", name, err)
	}
	tsubasaCurrent = name
	return nil
}

type tsubasaOutbound struct {
	*outbound.Base
	name string
	toml string
}

func newTsubasaOutbound(mapping map[string]any) (outbound.ProxyAdapter, error) {
	link, name, err := clashProxyLink(mapping)
	if err != nil {
		return nil, err
	}
	node, err := ParseLink(link)
	if err != nil {
		return nil, err
	}
	toml, err := node.YamabikoProxyConfig()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(scalarString(mapping["server"]),
		strconv.Itoa(intFromAny(mapping["port"], 443)))
	return &tsubasaOutbound{
		Base: outbound.NewBase(outbound.BaseOption{
			Name: name, Addr: addr, Type: C.Tsubasa, UDP: true,
		}),
		name: name, toml: toml,
	}, nil
}


func (t *tsubasaOutbound) socksAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(TsubasaSocksPort))
}

func (t *tsubasaOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if err := ensureTsubasaInstance(t.name, t.toml); err != nil {
		mlog.Warnln("[tsubasa] %s ensure failed: %v", t.name, err)
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", t.socksAddr())
	if err != nil {
		mlog.Warnln("[tsubasa] %s socks dial %s failed: %v (last=%s)", t.name, t.socksAddr(), err, TsubasaLastError())
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	addr := socks5.ParseAddr(metadata.RemoteAddress())
	if _, err := socks5.ClientHandshake(c, addr, socks5.CmdConnect, nil); err != nil {
		mlog.Warnln("[tsubasa] %s socks5 handshake %s failed: %v (last=%s)", t.name, metadata.RemoteAddress(), err, TsubasaLastError())
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return outbound.NewConn(c, t), nil
}

func (t *tsubasaOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := ensureTsubasaInstance(t.name, t.toml); err != nil {
		mlog.Warnln("[tsubasa] %s udp ensure failed: %v", t.name, err)
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", t.socksAddr())
	if err != nil {
		mlog.Warnln("[tsubasa] %s udp socks dial %s failed: %v (last=%s)", t.name, t.socksAddr(), err, TsubasaLastError())
		return nil, err
	}
	bind, err := socks5.ClientHandshake(c,
		socks5.AddrFromStdAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), 0)),
		socks5.CmdUDPAssociate, nil)
	if err != nil {
		mlog.Warnln("[tsubasa] %s udp associate handshake failed: %v (last=%s)", t.name, err, TsubasaLastError())
		c.Close()
		return nil, err
	}
	bindAddr := bind.UDPAddr()
	if bindAddr == nil {
		c.Close()
		return nil, fmt.Errorf("tsubasa %s: invalid UDP bind address", t.name)
	}
	if bindAddr.IP.IsUnspecified() {
		bindAddr.IP = net.IPv4(127, 0, 0, 1)
	}
	pc, err := net.ListenPacket("udp", "")
	if err != nil {
		c.Close()
		return nil, err
	}
	go func() {
		io.Copy(io.Discard, c)
		c.Close()
		pc.Close()
	}()
	return &tsubasaPacketConn{
		PacketConn: pc, relay: bindAddr, tcp: c,
		chain: C.Chain{t.Name()}, pdChain: C.Chain{t.ProxyInfo().ProviderName},
	}, nil
}

type tsubasaPacketConn struct {
	net.PacketConn
	relay   *net.UDPAddr
	tcp     net.Conn
	chain   C.Chain
	pdChain C.Chain
}

func (p *tsubasaPacketConn) Chains() C.Chain         { return p.chain }
func (p *tsubasaPacketConn) ProviderChains() C.Chain { return p.pdChain }
func (p *tsubasaPacketConn) AppendToChains(c C.ProxyAdapter) {
	p.chain = append(p.chain, c.Name())
	p.pdChain = append(p.pdChain, c.ProxyInfo().ProviderName)
}
func (p *tsubasaPacketConn) RemoteDestination() string { return p.relay.String() }
func (p *tsubasaPacketConn) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	return nil
}
func (p *tsubasaPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("tsubasa udp: bad addr %T", addr)
	}
	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddr(udpAddr.String()), b)
	if err != nil {
		return 0, err
	}
	if _, err := p.PacketConn.WriteTo(packet, p.relay); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (p *tsubasaPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	buf := make([]byte, len(b)+512)
	n, _, err := p.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}
	addr, payload, err := socks5.DecodeUDPPacket(buf[:n])
	if err != nil {
		return 0, nil, err
	}
	return copy(b, payload), addr.UDPAddr(), nil
}
var tsubasaUDPPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65536)
		return &b
	},
}

func (p *tsubasaPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	bp := tsubasaUDPPool.Get().(*[]byte)
	buf := *bp
	n, addr, err := p.ReadFrom(buf)
	return buf[:n], func() { tsubasaUDPPool.Put(bp) }, addr, err
}
func (p *tsubasaPacketConn) Close() error {
	p.tcp.Close()
	return p.PacketConn.Close()
}

// StartMihomo starts the mihomo kernel with runtime YAML from
// PrepareMihomo. homeDir holds providers, rule sets and geo
// data; it must be writable (app group container).
var mihomoLogMu sync.Mutex
var mihomoLogOnce sync.Once
var mihomoLogLines []string

func init() {
	mitmLogMu.Lock()
	mitmLogHook = func(line string) {
		mihomoLogMu.Lock()
		mihomoLogLines = append(mihomoLogLines, line)
		if len(mihomoLogLines) > 200 {
			mihomoLogLines = mihomoLogLines[len(mihomoLogLines)-200:]
		}
		mihomoLogMu.Unlock()
	}
	mitmLogMu.Unlock()
}

// MihomoLogs returns the kernel log tail. hub.Parse does not
// fail when the TUN listener cannot start (it only logs), so
// these lines are how "connected but no traffic" is diagnosed
// from the tool page.
func MihomoLogs() string {
	mihomoLogMu.Lock()
	defer mihomoLogMu.Unlock()
	out := ""
	for _, line := range mihomoLogLines {
		out += line + "\n"
	}
	return out
}

func StartMihomo(yamlText, homeDir string) error {
	C.SetHomeDir(homeDir)
	mihomoLogOnce.Do(func() {
		sub := mlog.Subscribe()
		go func() {
			for event := range sub {
				mihomoLogMu.Lock()
				mihomoLogLines = append(mihomoLogLines,
					event.LogLevel.String()+" "+event.Payload)
				if len(mihomoLogLines) > 200 {
					mihomoLogLines = mihomoLogLines[len(mihomoLogLines)-200:]
				}
				mihomoLogMu.Unlock()
			}
		}()
	})
	if err := hub.Parse([]byte(yamlText)); err != nil {
		return err
	}
	// hub.Parse does not fail when the TUN listener cannot
	// start (it only logs), so a "started" kernel can still
	// black-hole everything. Verify the clash API answers;
	// if not, fail the tunnel start with the kernel log tail
	// instead of reporting connected with no traffic.
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(4 * time.Second)
	for {
		resp, err := client.Get("http://127.0.0.1:9090/version")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			tail := MihomoLogs()
			if len(tail) > 600 {
				tail = tail[len(tail)-600:]
			}
			return fmt.Errorf("mihomo clash API not answering after start; kernel log tail: %s", tail)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// MihomoDNSRecords returns recorded DNS results as JSON,
// newest first: domain, qtype, responding server, path
// (policy/main/fallback/cache), answers, IPs, elapsed ms,
// query time, expiry time, rcode, cached flag. Recorded by
// the 0002-dns-records patch in batchExchange and on cache
// hits; empty array when nothing resolved yet.
func MihomoDNSRecords() string {
	data, err := json.Marshal(mdns.Records())
	if err != nil {
		return "[]"
	}
	return string(data)
}

// MihomoClearDNSRecords drops recorded DNS results.
func MihomoClearDNSRecords() {
	mdns.ClearRecords()
}

// MihomoRequestHistory returns recent connection history as
// JSON, newest first: seq, host, port, network, chains, rule,
// country, totals, speeds, status active/completed/blocked,
// start/end. Recorded by the 0003-request-history patch in
// statistic.Join/Leave; empty array when nothing yet.
func MihomoRequestHistory() string {
	data, err := json.Marshal(statistic.History())
	if err != nil {
		return "[]"
	}
	return string(data)
}

// MihomoClearRequestHistory drops recorded recent requests.
func MihomoClearRequestHistory() {
	statistic.ClearHistory()
}

// StopMihomo stops listeners and the tsubasa instance.
func StopMihomo() {
	executor.Shutdown()
	tsubasaMu.Lock()
	tsubasaCurrent = ""
	tsubasaMu.Unlock()
	StopTsubasaProxy()
}

// ValidateMihomo parses YAML through the real mihomo config
// parser (providers not fetched) and reports the first error.
func ValidateMihomo(yamlText, homeDir string) error {
	C.SetHomeDir(homeDir)
	_, err := executor.ParseWithBytes([]byte(yamlText))
	return err
}

type mitmOutbound struct {
	*outbound.Base
	server string
	port   int
}

func newMitMOutbound(mapping map[string]any) (outbound.ProxyAdapter, error) {
	name := scalarString(mapping["name"])
	if name == "" {
		name = "mao-mitm"
	}
	server := scalarString(mapping["server"])
	if server == "" {
		server = "127.0.0.1"
	}
	port := intFromAny(mapping["port"], MitMListenPort)
	if port <= 0 {
		port = MitMListenPort
	}
	addr := net.JoinHostPort(server, strconv.Itoa(port))
	return &mitmOutbound{
		Base: outbound.NewBase(outbound.BaseOption{
			Name: name, Addr: addr, Type: C.Direct, UDP: false,
		}),
		server: server, port: port,
	}, nil
}

func (m *mitmOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	var d net.Dialer
	d.Timeout = 10 * time.Second
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(m.server, strconv.Itoa(m.port)))
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, m), nil
}

func (m *mitmOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("mitm outbound %s only supports TCP", m.Name())
}

func init() {
	adapter.RegisterExternalOutbound("tsubasa", newTsubasaOutbound)
	adapter.RegisterExternalOutbound("mitm", newMitMOutbound)
}
