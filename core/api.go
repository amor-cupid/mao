package core

import (
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/AFK-in-RL/yamabiko/mobile"
)

// PacketFlow is the system adapter as the packet tunnel extension holds
// it. It mirrors yamabiko's mobile.PacketFlow so the Swift side implements
// one protocol; the sing-box engine does not use it (libbox drives the
// adapter through its own PlatformInterface, see singbox.go).
type PacketFlow interface {
	WritePacket(packet []byte)
	ChangeSettings(settings string)
}

type flowAdapter struct{ flow PacketFlow }

func (a flowAdapter) WritePacket(packet []byte)      { a.flow.WritePacket(packet) }
func (a flowAdapter) ChangeSettings(settings string) { a.flow.ChangeSettings(settings) }
func (a flowAdapter) MemoryLeft() int64              { return 0 }

// ConfigForLink parses one share link and returns JSON
// {"engine": "tsubasa"|"singbox", "name": ..., "config": ...} where config
// is the native configuration for that engine (yamabiko TOML or sing-box
// JSON). The app stores the link; the extension receives engine+config in
// its provider configuration and starts exactly one engine.
func ConfigForLink(link string) (string, error) {
	n, err := ParseLink(link)
	if err != nil {
		return "", err
	}
	var cfg string
	if n.Engine() == "tsubasa" {
		cfg, err = n.YamabikoConfig()
	} else {
		cfg, err = n.SingBoxConfig()
	}
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string]string{
		"engine":   n.Engine(),
		"name":     n.Name,
		"protocol": n.Protocol,
		"config":   cfg,
	})
	return string(b), err
}

// --- tsubasa engine (yamabiko core) ---

// StartTsubasa starts the yamabiko tunnel for a TOML config and returns
// the adapter settings JSON the extension must apply.
func StartTsubasa(config, stateDir string, flow PacketFlow) (string, error) {
	if flow == nil {
		return "", fmt.Errorf("no adapter was given")
	}
	return mobile.StartTunnel(config, stateDir, flowAdapter{flow})
}

// InputPacket hands one packet read from the adapter to the tsubasa core.
func InputPacket(packet []byte) { mobile.InputPacket(packet) }

// StartTsubasaProxy runs yamabiko proxy mode (loopback SOCKS5)
// beside sing-box; one instance at a time, stop before switching
// tsubasa nodes. Keys must be primed first (PrimeKeys).
func StartTsubasaProxy(config string) error { return mobile.Start(config) }

// StopTsubasaProxy stops the proxy-mode instance.
func StopTsubasaProxy() { mobile.Stop() }

// TsubasaProxyRunning reports whether proxy mode is up.
func TsubasaProxyRunning() bool { return mobile.Running() }

// StopTsubasa stops the tsubasa tunnel.
func StopTsubasa() { mobile.StopTunnel() }

// TsubasaRunning reports whether the tsubasa tunnel is up.
func TsubasaRunning() bool { return mobile.TunnelRunning() }

// TsubasaLastError returns why the tsubasa tunnel ended, if it did.
func TsubasaLastError() string { return mobile.TunnelLastError() }

// DeriveKeys derives tsubasa password keys in the app process (deriving
// takes ~64 MiB, more than the extension may use; the app hands the result
// to the extension, which calls PrimeKeys).
func DeriveKeys(config string) (string, error) { return mobile.DeriveKeys(config) }

// PrimeKeys installs keys derived by the app. Extension side.
func PrimeKeys(keys string) error { return mobile.PrimeKeys(keys) }

// SetMemoryLimit tells the Go runtime to keep within the given megabytes.
// Called by the extension for whichever engine it starts; both engines
// share this runtime.
func SetMemoryLimit(megabytes int) {
	if megabytes < 16 {
		megabytes = 16
	}
	if megabytes > 30 {
		megabytes = 30
	}
	debug.SetMemoryLimit(int64(megabytes) << 20)
	// Collect at half the usual heap growth: the extension jetsam
	// budget (~50 MB) counts native + Go together, and a lazy GC
	// lets the heap peak well past the soft limit between cycles.
	debug.SetGCPercent(20)
}

// TrimMemory runs a GC cycle and returns freed heap pages to iOS immediately.
// Called by the extension memory watchdog when headroom drops below ~14 MB.
func TrimMemory() {
	runtime.GC()
	debug.FreeOSMemory()
}

// Logs returns the tsubasa core log tail.
func Logs() string { return mobile.Logs() }

// Version returns the yamabiko core version string.
func Version() string { return mobile.Version() }
