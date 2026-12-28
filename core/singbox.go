//go:build withsingbox

package core

// The sing-box engine: hysteria2 / anytls / vless+reality outbounds over a
// gVisor tun inbound, driven through sing-box's experimental/libbox, the
// same embedding sing-box-for-apple uses.
//
// This file is behind the withsingbox build tag on purpose:
//   - locally (Linux, no Xcode) the package builds and tests without the
//     sing-box dependency graph;
//   - CI binds the framework with -tags "withsingbox with_quic with_utls
//     with_gvisor" (see codemagic.yaml). with_quic is required for
//     hysteria2, with_utls for Reality, with_gvisor for the tun stack
//     libbox can drive from a packet tunnel extension. AnyTLS needs no
//     tag (sing-box >= 1.12). Everything else from the default tag list
//     (wireguard, dhcp, acme, clash api, naive, tailscale...) is left
//     out to fit the extension memory allowance.
//
// The platform/handler types below are MIRRORS of libbox v1.12.7's
// interfaces, defined in this package, not type aliases. gobind only
// generates bindings for types declared in the bound package: with
// aliases to libbox types it silently skipped StartSingBox and every
// Core*Protocol/CoreNotification/CoreSystemProxyStatus the Swift side
// references (Codemagic build, 2026-12-28: "cannot find type
// 'CoreNotification' in scope"). The adapters at the bottom convert
// between the mirror types (what Swift implements/sees) and the real
// libbox types. Keep the mirrors in sync with the pinned sing-box
// version; verify with gobind -lang=objc against Core.objc.h.

import (
	"errors"

	"github.com/sagernet/sing-box/experimental/libbox"
)

// PlatformInterface mirrors libbox.PlatformInterface (v1.12.7).
// Implemented in Swift by SingBoxPlatform.
type PlatformInterface interface {
	LocalDNSTransport() LocalDNSTransport
	UsePlatformAutoDetectInterfaceControl() bool
	AutoDetectInterfaceControl(fd int32) error
	OpenTun(options TunOptions) (int32, error)
	WriteLog(message string)
	UseProcFS() bool
	FindConnectionOwner(ipProtocol int32, sourceAddress string, sourcePort int32, destinationAddress string, destinationPort int32) (int32, error)
	PackageNameByUid(uid int32) (string, error)
	UIDByPackageName(packageName string) (int32, error)
	StartDefaultInterfaceMonitor(listener InterfaceUpdateListener) error
	CloseDefaultInterfaceMonitor(listener InterfaceUpdateListener) error
	GetInterfaces() (NetworkInterfaceIterator, error)
	UnderNetworkExtension() bool
	IncludeAllNetworks() bool
	ReadWIFIState() *WIFIState
	SystemCertificates() StringIterator
	ClearDNSCache()
	SendNotification(notification *Notification) error
}

// CommandServerHandler mirrors libbox.CommandServerHandler (v1.12.7).
type CommandServerHandler interface {
	ServiceReload() error
	PostServiceClose()
	GetSystemProxyStatus() *SystemProxyStatus
	SetSystemProxyEnabled(isEnabled bool) error
}

// TunOptions mirrors libbox.TunOptions (v1.12.7), except
// GetDNSServerAddress returns the address string directly instead of
// libbox's *StringBox wrapper.
type TunOptions interface {
	GetInet4Address() RoutePrefixIterator
	GetInet6Address() RoutePrefixIterator
	GetDNSServerAddress() (string, error)
	GetMTU() int32
	GetAutoRoute() bool
	GetStrictRoute() bool
	GetInet4RouteAddress() RoutePrefixIterator
	GetInet6RouteAddress() RoutePrefixIterator
	GetInet4RouteExcludeAddress() RoutePrefixIterator
	GetInet6RouteExcludeAddress() RoutePrefixIterator
	GetInet4RouteRange() RoutePrefixIterator
	GetInet6RouteRange() RoutePrefixIterator
	GetIncludePackage() StringIterator
	GetExcludePackage() StringIterator
	IsHTTPProxyEnabled() bool
	GetHTTPProxyServer() string
	GetHTTPProxyServerPort() int32
	GetHTTPProxyBypassDomain() StringIterator
	GetHTTPProxyMatchDomain() StringIterator
}

// InterfaceUpdateListener mirrors libbox.InterfaceUpdateListener.
type InterfaceUpdateListener interface {
	UpdateDefaultInterface(interfaceName string, interfaceIndex int32, isExpensive bool, isConstrained bool)
}

// LocalDNSTransport is a reduced mirror of libbox.LocalDNSTransport:
// only Raw crosses to Swift. The MVP returns nil (libbox then uses its
// own DNS over the tunnel); a non-nil transport is adapted to one whose
// lookups fail, rather than pretending to resolve.
type LocalDNSTransport interface {
	Raw() bool
}

// StringIterator mirrors libbox.StringIterator.
type StringIterator interface {
	Len() int32
	HasNext() bool
	Next() string
}

// RoutePrefix mirrors libbox.RoutePrefix (methods there, fields here).
type RoutePrefix struct {
	Address string
	Prefix  int32
	Mask    string
}

// RoutePrefixIterator mirrors libbox.RoutePrefixIterator.
type RoutePrefixIterator interface {
	Next() *RoutePrefix
	HasNext() bool
}

// NetworkInterface mirrors libbox.NetworkInterface.
type NetworkInterface struct {
	Index     int32
	MTU       int32
	Name      string
	Addresses StringIterator
	Flags     int32
	Type      int32
	DNSServer StringIterator
	Metered   bool
}

// NetworkInterfaceIterator mirrors libbox.NetworkInterfaceIterator.
type NetworkInterfaceIterator interface {
	Next() *NetworkInterface
	HasNext() bool
}

// WIFIState mirrors libbox.WIFIState.
type WIFIState struct {
	SSID  string
	BSSID string
}

// Notification mirrors libbox.Notification.
type Notification struct {
	Identifier string
	TypeName   string
	TypeID     int32
	Title      string
	Subtitle   string
	Body       string
	OpenURL    string
}

// SystemProxyStatus mirrors libbox.SystemProxyStatus.
type SystemProxyStatus struct {
	Available bool
	Enabled   bool
}

var commandServer *libbox.CommandServer
var boxService *libbox.BoxService

// SetupSingBox prepares libbox paths. Call once per extension process,
// before StartSingBox.
func SetupSingBox(basePath, workingPath, tempPath string) error {
	return libbox.Setup(&libbox.SetupOptions{
		BasePath:    basePath,
		WorkingPath: workingPath,
		TempPath:    tempPath,
	})
}

// StartSingBox starts the sing-box service with a JSON config generated by
// ConfigForLink. platform is implemented in Swift by the extension
// (openTun applies NEPacketTunnelNetworkSettings and pumps packetFlow).
func StartSingBox(config string, platform PlatformInterface, handler CommandServerHandler) error {
	// sing-box v1.12.7 libbox API: NewCommandServer(handler, maxLines),
	// service created separately and handed to the command server.
	// 100 log lines, not 3000: the command server keeps them all in
	// extension memory (50 MB jetsam budget).
	server := libbox.NewCommandServer(handlerAdapter{handler}, 100)
	if err := server.Start(); err != nil {
		return err
	}
	service, err := libbox.NewService(config, platformAdapter{platform})
	if err != nil {
		server.Close()
		return err
	}
	if err := service.Start(); err != nil {
		service.Close()
		server.Close()
		return err
	}
	server.SetService(service)
	commandServer = server
	boxService = service
	return nil
}

// StopSingBox stops the sing-box service.
func StopSingBox() {
	if boxService != nil {
		boxService.Close()
		boxService = nil
	}
	if commandServer != nil {
		commandServer.Close()
		commandServer = nil
	}
}

// SingBoxRunning reports whether the sing-box service was started.
func SingBoxRunning() bool { return commandServer != nil }

// --- adapters: mirror types (Swift) <-> libbox types ---

type platformAdapter struct{ p PlatformInterface }

func (a platformAdapter) LocalDNSTransport() libbox.LocalDNSTransport {
	if a.p.LocalDNSTransport() == nil {
		return nil
	}
	return dnsTransportAdapter{a.p.LocalDNSTransport()}
}
func (a platformAdapter) UsePlatformAutoDetectInterfaceControl() bool {
	return a.p.UsePlatformAutoDetectInterfaceControl()
}
func (a platformAdapter) AutoDetectInterfaceControl(fd int32) error {
	return a.p.AutoDetectInterfaceControl(fd)
}
func (a platformAdapter) OpenTun(options libbox.TunOptions) (int32, error) {
	return a.p.OpenTun(tunOptionsAdapter{options})
}
func (a platformAdapter) WriteLog(message string) { a.p.WriteLog(message) }
func (a platformAdapter) UseProcFS() bool         { return a.p.UseProcFS() }
func (a platformAdapter) FindConnectionOwner(ipProtocol int32, sourceAddress string, sourcePort int32, destinationAddress string, destinationPort int32) (int32, error) {
	return a.p.FindConnectionOwner(ipProtocol, sourceAddress, sourcePort, destinationAddress, destinationPort)
}
func (a platformAdapter) PackageNameByUid(uid int32) (string, error) {
	return a.p.PackageNameByUid(uid)
}
func (a platformAdapter) UIDByPackageName(packageName string) (int32, error) {
	return a.p.UIDByPackageName(packageName)
}
func (a platformAdapter) StartDefaultInterfaceMonitor(listener libbox.InterfaceUpdateListener) error {
	return a.p.StartDefaultInterfaceMonitor(listenerAdapter{listener})
}
func (a platformAdapter) CloseDefaultInterfaceMonitor(listener libbox.InterfaceUpdateListener) error {
	return a.p.CloseDefaultInterfaceMonitor(listenerAdapter{listener})
}
func (a platformAdapter) GetInterfaces() (libbox.NetworkInterfaceIterator, error) {
	it, err := a.p.GetInterfaces()
	if err != nil || it == nil {
		return nil, err
	}
	return networkInterfaceIteratorAdapter{it}, nil
}
func (a platformAdapter) UnderNetworkExtension() bool { return a.p.UnderNetworkExtension() }
func (a platformAdapter) IncludeAllNetworks() bool    { return a.p.IncludeAllNetworks() }
func (a platformAdapter) ReadWIFIState() *libbox.WIFIState {
	state := a.p.ReadWIFIState()
	if state == nil {
		return nil
	}
	return libbox.NewWIFIState(state.SSID, state.BSSID)
}
func (a platformAdapter) SystemCertificates() libbox.StringIterator {
	it := a.p.SystemCertificates()
	if it == nil {
		return nil
	}
	return stringIteratorAdapter{it}
}
func (a platformAdapter) ClearDNSCache() { a.p.ClearDNSCache() }
func (a platformAdapter) SendNotification(notification *libbox.Notification) error {
	if notification == nil {
		return a.p.SendNotification(nil)
	}
	return a.p.SendNotification(&Notification{
		Identifier: notification.Identifier,
		TypeName:   notification.TypeName,
		TypeID:     notification.TypeID,
		Title:      notification.Title,
		Subtitle:   notification.Subtitle,
		Body:       notification.Body,
		OpenURL:    notification.OpenURL,
	})
}

type handlerAdapter struct{ h CommandServerHandler }

func (a handlerAdapter) ServiceReload() error { return a.h.ServiceReload() }
func (a handlerAdapter) PostServiceClose()    { a.h.PostServiceClose() }
func (a handlerAdapter) GetSystemProxyStatus() *libbox.SystemProxyStatus {
	status := a.h.GetSystemProxyStatus()
	if status == nil {
		// libbox dereferences the result; never hand it nil.
		return &libbox.SystemProxyStatus{}
	}
	return &libbox.SystemProxyStatus{Available: status.Available, Enabled: status.Enabled}
}
func (a handlerAdapter) SetSystemProxyEnabled(isEnabled bool) error {
	return a.h.SetSystemProxyEnabled(isEnabled)
}

type dnsTransportAdapter struct{ t LocalDNSTransport }

func (a dnsTransportAdapter) Raw() bool { return a.t.Raw() }
func (a dnsTransportAdapter) Lookup(ctx *libbox.ExchangeContext, network string, domain string) error {
	return errors.New("local DNS transport not implemented (MVP)")
}
func (a dnsTransportAdapter) Exchange(ctx *libbox.ExchangeContext, message []byte) error {
	return errors.New("local DNS transport not implemented (MVP)")
}

type listenerAdapter struct {
	l libbox.InterfaceUpdateListener
}

func (a listenerAdapter) UpdateDefaultInterface(interfaceName string, interfaceIndex int32, isExpensive bool, isConstrained bool) {
	if a.l != nil {
		a.l.UpdateDefaultInterface(interfaceName, interfaceIndex, isExpensive, isConstrained)
	}
}

type tunOptionsAdapter struct{ o libbox.TunOptions }

func (a tunOptionsAdapter) GetInet4Address() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet4Address()}
}
func (a tunOptionsAdapter) GetInet6Address() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet6Address()}
}
func (a tunOptionsAdapter) GetDNSServerAddress() (string, error) {
	box, err := a.o.GetDNSServerAddress()
	if err != nil || box == nil {
		return "", err
	}
	return box.Value, nil
}
func (a tunOptionsAdapter) GetMTU() int32        { return a.o.GetMTU() }
func (a tunOptionsAdapter) GetAutoRoute() bool   { return a.o.GetAutoRoute() }
func (a tunOptionsAdapter) GetStrictRoute() bool { return a.o.GetStrictRoute() }
func (a tunOptionsAdapter) GetInet4RouteAddress() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet4RouteAddress()}
}
func (a tunOptionsAdapter) GetInet6RouteAddress() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet6RouteAddress()}
}
func (a tunOptionsAdapter) GetInet4RouteExcludeAddress() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet4RouteExcludeAddress()}
}
func (a tunOptionsAdapter) GetInet6RouteExcludeAddress() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet6RouteExcludeAddress()}
}
func (a tunOptionsAdapter) GetInet4RouteRange() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet4RouteRange()}
}
func (a tunOptionsAdapter) GetInet6RouteRange() RoutePrefixIterator {
	return routePrefixIteratorAdapter{a.o.GetInet6RouteRange()}
}
func (a tunOptionsAdapter) GetIncludePackage() StringIterator {
	return libboxStringIteratorAdapter{a.o.GetIncludePackage()}
}
func (a tunOptionsAdapter) GetExcludePackage() StringIterator {
	return libboxStringIteratorAdapter{a.o.GetExcludePackage()}
}
func (a tunOptionsAdapter) IsHTTPProxyEnabled() bool      { return a.o.IsHTTPProxyEnabled() }
func (a tunOptionsAdapter) GetHTTPProxyServer() string    { return a.o.GetHTTPProxyServer() }
func (a tunOptionsAdapter) GetHTTPProxyServerPort() int32 { return a.o.GetHTTPProxyServerPort() }
func (a tunOptionsAdapter) GetHTTPProxyBypassDomain() StringIterator {
	return libboxStringIteratorAdapter{a.o.GetHTTPProxyBypassDomain()}
}
func (a tunOptionsAdapter) GetHTTPProxyMatchDomain() StringIterator {
	return libboxStringIteratorAdapter{a.o.GetHTTPProxyMatchDomain()}
}

// routePrefixIteratorAdapter: libbox iterator -> mirror iterator (Swift).
type routePrefixIteratorAdapter struct{ it libbox.RoutePrefixIterator }

func (a routePrefixIteratorAdapter) HasNext() bool { return a.it != nil && a.it.HasNext() }
func (a routePrefixIteratorAdapter) Next() *RoutePrefix {
	if a.it == nil {
		return nil
	}
	p := a.it.Next()
	if p == nil {
		return nil
	}
	return &RoutePrefix{Address: p.Address(), Prefix: p.Prefix(), Mask: p.Mask()}
}

// libboxStringIteratorAdapter: libbox iterator -> mirror iterator (Swift).
type libboxStringIteratorAdapter struct{ it libbox.StringIterator }

func (a libboxStringIteratorAdapter) Len() int32 {
	if a.it == nil {
		return 0
	}
	return a.it.Len()
}
func (a libboxStringIteratorAdapter) HasNext() bool { return a.it != nil && a.it.HasNext() }
func (a libboxStringIteratorAdapter) Next() string {
	if a.it == nil {
		return ""
	}
	return a.it.Next()
}

// stringIteratorAdapter: mirror iterator (Swift) -> libbox iterator.
type stringIteratorAdapter struct{ it StringIterator }

func (a stringIteratorAdapter) Len() int32    { return a.it.Len() }
func (a stringIteratorAdapter) HasNext() bool { return a.it.HasNext() }
func (a stringIteratorAdapter) Next() string  { return a.it.Next() }

// networkInterfaceIteratorAdapter: mirror iterator -> libbox iterator.
type networkInterfaceIteratorAdapter struct{ it NetworkInterfaceIterator }

func (a networkInterfaceIteratorAdapter) HasNext() bool { return a.it.HasNext() }
func (a networkInterfaceIteratorAdapter) Next() *libbox.NetworkInterface {
	n := a.it.Next()
	if n == nil {
		return nil
	}
	out := &libbox.NetworkInterface{
		Index:   n.Index,
		MTU:     n.MTU,
		Name:    n.Name,
		Flags:   n.Flags,
		Type:    n.Type,
		Metered: n.Metered,
	}
	if n.Addresses != nil {
		out.Addresses = stringIteratorAdapter{n.Addresses}
	}
	if n.DNSServer != nil {
		out.DNSServer = stringIteratorAdapter{n.DNSServer}
	}
	return out
}
