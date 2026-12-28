import Core
import Foundation
import Network
import NetworkExtension
import os

// Darwin sys/kern_control.h structs, defined locally: Swift does not
// import ctl_info/sockaddr_ctl (Codemagic 2026-12-28: cannot find in
// scope). sing-box-for-apple gets getTunnelFileDescriptor from its
// Libbox, so it never spells these out. Layouts must match the kernel:
// ctl_info = u_int32 ctl_id + char ctl_name[96] (100 bytes);
// sockaddr_ctl = u_char sc_len, u_char sc_family, u_int16_t ss_sysaddr,
// u_int32_t sc_id, u_int32_t sc_unit, u_int32_t sc_reserved[5] (32).
private struct CtlInfo {
  var ctl_id: UInt32 = 0
  var ctl_name: (CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar) =
    (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

private struct SockaddrCtl {
  var sc_len: UInt8 = 0
  var sc_family: UInt8 = 0
  var ss_sysaddr: UInt16 = 0
  var sc_id: UInt32 = 0
  var sc_unit: UInt32 = 0
  var sc_reserved: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
}

/// Minimal libbox PlatformInterface + CommandServerHandler for the
/// sing-box engine, modelled on sing-box-for-apple's
/// ExtensionPlatformInterface (837 lines there; most of it is features
/// this MVP does not use: notifications, Wi-Fi state, connection owner,
/// shell, bridge, auto-redirect, neighbor monitor).
///
/// The Core* protocols/structs are the mirror types in core/singbox.go
/// (libbox v1.12.7 surface), verified against gobind -lang=objc output
/// (Core.objc.h) on 2026-12-28. If the pinned sing-box version moves,
/// re-verify against the generated header, not from memory.
final class SingBoxPlatform: NSObject, CorePlatformInterfaceProtocol,
  CoreCommandServerHandlerProtocol
{
  private let log = Logger(subsystem: "maovpn", category: "singbox")
  weak var provider: PacketTunnelProvider?
  var onLog: ((String) -> Void)?
  private var monitor: Network.NWPathMonitor?
  private var listener: CoreInterfaceUpdateListenerProtocol?

  init(provider: PacketTunnelProvider) {
    self.provider = provider
  }

  // MARK: PlatformInterface

  /// libbox asks for a tun device. iOS has no tun fd to create: the
  /// system adapter already owns one, reachable through the packet
  /// flow's socket (the same KVC path sing-box-for-apple's
  /// ExtensionPlatformInterface.openTun0 uses). Apply every setting
  /// libbox computed (addresses, routes, excluded routes, DNS, MTU),
  /// then hand that fd back; libbox's gVisor stack reads/writes IP
  /// packets on it directly, no packetFlow pump needed.
  // gomobile (value, error) returns cross as ret0_ out-pointer + throws;
  // signatures below are verbatim from the generated Core.objc.h Swift
  // import (Codemagic log 2026-12-28), not the Go shapes.
  func openTun(_ options: CoreTunOptionsProtocol?,
               ret0_: UnsafeMutablePointer<Int32>?) throws {
    guard let provider, let options else {
      throw NSError(domain: "maovpn", code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "openTun without provider/options"])
    }
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    settings.mtu = NSNumber(value: options.getMTU())

    let inet4 = drain(options.getInet4Address())
    if !inet4.isEmpty {
      let v4 = NEIPv4Settings(addresses: inet4.map(\.address),
                              subnetMasks: inet4.map(\.mask))
      if options.getAutoRoute() {
        let routes = drain(options.getInet4RouteAddress())
        v4.includedRoutes = routes.isEmpty
          ? [NEIPv4Route.default()]
          : routes.map { NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.mask) }
        v4.excludedRoutes = drain(options.getInet4RouteExcludeAddress())
          .map { NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.mask) }
      } else {
        v4.includedRoutes = [NEIPv4Route.default()]
      }
      settings.ipv4Settings = v4
    }

    let inet6 = drain(options.getInet6Address())
    if !inet6.isEmpty {
      let v6 = NEIPv6Settings(addresses: inet6.map(\.address),
                              networkPrefixLengths: inet6.map { NSNumber(value: $0.prefix) })
      if options.getAutoRoute() {
        let routes = drain(options.getInet6RouteAddress())
        v6.includedRoutes = routes.isEmpty
          ? [NEIPv6Route.default()]
          : routes.map { NEIPv6Route(destinationAddress: $0.address,
                                     networkPrefixLength: NSNumber(value: $0.prefix)) }
        v6.excludedRoutes = drain(options.getInet6RouteExcludeAddress())
          .map { NEIPv6Route(destinationAddress: $0.address,
                             networkPrefixLength: NSNumber(value: $0.prefix)) }
      } else {
        v6.includedRoutes = [NEIPv6Route.default()]
      }
      settings.ipv6Settings = v6
    }

    // DNS server libbox wants the system to use (its hijack address);
    // matchDomains [""] makes it the resolver for every domain, which
    // is what keeps DNS inside the tunnel (no leak to the carrier).
    // (string, error) in Go -> _Nonnull NSString* + NSError** in ObjC,
    // which Swift imports with an explicit error argument, NOT throws
    // (throws bridging needs a BOOL or _Nullable return to signal the
    // error). Same shape as packageName(byUid:error:) and the Core*
    // free functions. Codemagic 2026-12-28: missing argument #1.
    var dnsError: NSError?
    let dnsAddress = options.getDNSServerAddress(&dnsError)
    if dnsError == nil, !dnsAddress.isEmpty {
      let dns = NEDNSSettings(servers: [dnsAddress])
      dns.matchDomains = [""]
      dns.matchDomainsNoSearch = true
      settings.dnsSettings = dns
    }

    // Self-check line: what routes/DNS actually got applied.
    // "Connected but no traffic" is undiagnosable without it.
    onLog?("openTun mtu=\(options.getMTU()) autoRoute=\(options.getAutoRoute()) "
      + "inet4=\(inet4.map { "\($0.address)/\($0.prefix)" }) "
      + "inet6=\(inet6.map { "\($0.address)/\($0.prefix)" }) "
      + "dns=\(dnsError == nil ? dnsAddress : "error")")
    var applyError: Error?
    let sem = DispatchSemaphore(value: 0)
    provider.setTunnelNetworkSettings(settings) { error in
      applyError = error
      sem.signal()
    }
    sem.wait()
    if let applyError { throw applyError }

    let fd = tunnelFileDescriptor(provider)
    guard fd >= 0 else {
      throw NSError(domain: "maovpn", code: 3,
                    userInfo: [NSLocalizedDescriptionKey: "packet flow has no socket fd"])
    }
    onLog?("tun fd \(fd)")
    ret0_?.pointee = fd
  }

  /// The utun fd behind packetFlow. KVC first (sing-box-for-apple's
  /// openTun0), read as NSNumber: the value crosses KVC boxed, and a
  /// direct `as? Int32` cast missed it on device (2026-12-28:
  /// "packet flow has no socket fd" with settings applied fine).
  /// Fallback is the same utun scan sing-box-for-apple falls back to
  /// (getTunnelFileDescriptor): walk open fds, find the one whose
  /// peer is the com.apple.net.utun_control kernel control.
  private func tunnelFileDescriptor(_ provider: PacketTunnelProvider) -> Int32 {
    if let num = provider.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? NSNumber,
       num.int32Value >= 0 {
      return num.int32Value
    }
    onLog?("tun fd: KVC empty, scanning fds")
    var info = CtlInfo()
    "com.apple.net.utun_control".withCString { src in
      withUnsafeMutablePointer(to: &info.ctl_name) { dst in
        dst.withMemoryRebound(to: CChar.self, capacity: 96) {
          _ = strncpy($0, src, 96)
        }
      }
    }
    for fd in Int32(0)...Int32(1024) {
      var addr = SockaddrCtl()
      var len = socklen_t(MemoryLayout<SockaddrCtl>.size)
      let rc = withUnsafeMutablePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          getpeername(fd, $0, &len)
        }
      }
      // AF_SYSTEM=32, AF_SYS_CONTROL=2 (numeric: the constants are
      // not reliably imported into Swift).
      guard rc == 0, addr.sc_family == 32, addr.ss_sysaddr == 2 else { continue }
      if info.ctl_id == 0 {
        // CTLIOCGINFO = _IOWR('N', 3, ctl_info)
        _ = ioctl(fd, UInt(0xc0644e03), &info)
      }
      if info.ctl_id != 0, addr.sc_id == info.ctl_id { return fd }
    }
    return -1
  }

  private func drain(_ it: CoreRoutePrefixIteratorProtocol?) -> [CoreRoutePrefix] {
    guard let it else { return [] }
    var out: [CoreRoutePrefix] = []
    while it.hasNext() {
      guard let prefix = it.next() else { break }
      out.append(prefix)
    }
    return out
  }

  // Swift importer renames (no NS_SWIFT_NAME in gomobile headers),
  // each verified against a real gomobile-libbox Swift implementation
  // (Hiddify ExtensionPlatformInterface) and Codemagic logs 2026-12-28:
  // usePlatformAutoDetectInterfaceControl -> usePlatformAutoDetectControl,
  // autoDetectInterfaceControl(_:) -> autoDetectControl(_:),
  // sendNotification(_:) -> send(_:),
  // packageNameByUid -> packageName(byUid:error:),
  // uidByPackageName -> uid(byPackageName:ret0_:).
  // All other protocol method names below match that implementation
  // verbatim (openTun, writeLog, clearDNSCache, start/closeDefault-
  // InterfaceMonitor, getInterfaces, localDNSTransport, useProcFS,
  // findConnectionOwner, readWIFIState, systemCertificates,
  // underNetworkExtension, includeAllNetworks, serviceReload,
  // postServiceClose, getSystemProxyStatus, setSystemProxyEnabled).
  func usePlatformAutoDetectControl() -> Bool { false }
  func autoDetectControl(_ fd: Int32) throws {}
  func underNetworkExtension() -> Bool { true }
  func includeAllNetworks() -> Bool { false }
  func clearDNSCache() {}

  /// auto_detect_interface is on in the generated config, so libbox
  /// binds outbound sockets to the interface reported here; the old
  /// no-op monitor left it with no default interface and outbound
  /// dials (including the rule-set download that gates start) had
  /// nowhere to go. Same shape as sing-box-for-apple's
  /// ExtensionPlatformInterface: block until the first path arrives,
  /// then report every change.
  func startDefaultInterfaceMonitor(_ listener: CoreInterfaceUpdateListenerProtocol?) throws {
    self.listener = listener
    let monitor = Network.NWPathMonitor()
    self.monitor = monitor
    let sem = DispatchSemaphore(value: 0)
    var first = true
    monitor.pathUpdateHandler = { [weak self] path in
      self?.reportDefaultInterface(path)
      if first {
        first = false
        sem.signal()
      }
    }
    monitor.start(queue: DispatchQueue(label: "maovpn.path"))
    // Never hang engine start on a path that does not come; libbox
    // still gets later updates through the handler.
    _ = sem.wait(timeout: .now() + 3)
  }

  private var lastReportedInterface = ""
  private func reportDefaultInterface(_ path: Network.NWPath) {
    guard let listener else { return }
    // NWPathMonitor fires for many changes that do not move the
    // default interface (DNS, expensive flag, gateway). Reporting
    // every one makes libbox rebind outbounds each time; only
    // report actual interface changes.
    // Never report our own utun as the default interface: outbound
    // sockets bound to it loop back into the tunnel and nothing
    // leaves the phone (connected, zero traffic). NWPathMonitor
    // inside the extension can list the tunnel interface once
    // settings are applied.
    let physical = path.availableInterfaces.filter {
      !$0.name.hasPrefix("utun")
    }
    guard path.status != .unsatisfied,
      let iface = physical.first
    else {
      if lastReportedInterface != "none" {
        lastReportedInterface = "none"
        listener.updateDefaultInterface("", interfaceIndex: -1,
                                        isExpensive: false, isConstrained: false)
        onLog?("default interface: none")
      }
      return
    }
    let key = "\(iface.name)#\(iface.index)"
    guard key != lastReportedInterface else { return }
    lastReportedInterface = key
    listener.updateDefaultInterface(iface.name, interfaceIndex: Int32(iface.index),
                                    isExpensive: path.isExpensive,
                                    isConstrained: path.isConstrained)
    onLog?("default interface: \(key)")
  }

  func closeDefaultInterfaceMonitor(_ listener: CoreInterfaceUpdateListenerProtocol?) throws {
    monitor?.cancel()
    monitor = nil
    self.listener = nil
  }

  // _Nullable return + NSError** imports into Swift as throws ->
  // non-optional (nil is the error case), unlike the no-error
  // _Nullable returns below (localDNSTransport/readWIFIState/
  // systemCertificates/getSystemProxyStatus), which stay optional.
  func getInterfaces() throws -> CoreNetworkInterfaceIteratorProtocol {
    // Real list from the path monitor (auto_detect_interface is on;
    // an empty list was part of why outbound dials went nowhere).
    guard let monitor else { return EmptyNetworkInterfaceIterator() }
    let path = monitor.currentPath
    if path.status == .unsatisfied { return EmptyNetworkInterfaceIterator() }
    let items = path.availableInterfaces
      .filter { !$0.name.hasPrefix("utun") }
      .map { iface -> CoreNetworkInterface in
        let out = CoreNetworkInterface()
        out.index = Int32(iface.index)
        out.name = iface.name
        out.mtu = 0
        out.flags = 0
        // libbox InterfaceType: wifi=0 cellular=1 ethernet=2
        // other=3 (constant/network.go). Everything was wifi
        // before, which mislabels cellular in interface choice.
        switch iface.type {
        case .wifi: out.type = 0
        case .cellular: out.type = 1
        case .wiredEthernet: out.type = 2
        default: out.type = 3
        }
        out.metered = path.isExpensive
        return out
      }
    return NetworkInterfaceListIterator(items: items)
  }

  func writeLog(_ message: String?) {
    if let message {
      log.info("\(message, privacy: .public)")
      onLog?(message)
    }
  }

  // Remaining PlatformInterface requirements (sing-box v1.12.7 libbox):
  // features this MVP does not use, answered with empty/no-op values.
  func localDNSTransport() -> CoreLocalDNSTransportProtocol? { nil }
  func useProcFS() -> Bool { false }
  func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?,
                           sourcePort: Int32, destinationAddress: String?,
                           destinationPort: Int32,
                           ret0_: UnsafeMutablePointer<Int32>?) throws {
    ret0_?.pointee = -1
  }
  func packageName(byUid uid: Int32, error: NSErrorPointer) -> String { "" }
  func uid(byPackageName packageName: String?,
           ret0_: UnsafeMutablePointer<Int32>?) throws {
    ret0_?.pointee = -1
  }
  func readWIFIState() -> CoreWIFIState? { nil }
  func systemCertificates() -> CoreStringIteratorProtocol? { nil }
  func send(_ notification: CoreNotification?) throws {}

  // MARK: CommandServerHandler

  func serviceReload() throws {}
  func postServiceClose() {}
  func getSystemProxyStatus() -> CoreSystemProxyStatus? {
    let status = CoreSystemProxyStatus()
    status.available = false
    status.enabled = false
    return status
  }
  func setSystemProxyEnabled(_ isEnabled: Bool) throws {}
}

/// Empty NetworkInterfaceIterator (see getInterfaces).
final class EmptyNetworkInterfaceIterator: NSObject,
  CoreNetworkInterfaceIteratorProtocol
{
  func hasNext() -> Bool { false }
  func next() -> CoreNetworkInterface? { nil }
}

final class NetworkInterfaceListIterator: NSObject,
  CoreNetworkInterfaceIteratorProtocol
{
  private var items: [CoreNetworkInterface]
  init(items: [CoreNetworkInterface]) { self.items = items }
  func hasNext() -> Bool { !items.isEmpty }
  func next() -> CoreNetworkInterface? {
    items.isEmpty ? nil : items.removeFirst()
  }
}
