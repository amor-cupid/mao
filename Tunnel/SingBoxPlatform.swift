import Core
import Foundation
import Network
import NetworkExtension
import os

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
  private var monitor: NWPathMonitor?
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

    var applyError: Error?
    let sem = DispatchSemaphore(value: 0)
    provider.setTunnelNetworkSettings(settings) { error in
      applyError = error
      sem.signal()
    }
    sem.wait()
    if let applyError { throw applyError }

    guard let fd = provider.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32,
          fd >= 0 else {
      throw NSError(domain: "maovpn", code: 3,
                    userInfo: [NSLocalizedDescriptionKey: "packet flow has no socket fd"])
    }
    ret0_?.pointee = fd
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

  func startDefaultInterfaceMonitor(_ listener: CoreInterfaceUpdateListenerProtocol?) throws {
    self.listener = listener
    let monitor = NWPathMonitor()
    self.monitor = monitor
    monitor.pathUpdateHandler = { [weak self] path in
      guard let listener = self?.listener else { return }
      // TODO(ci-spike): report interface name/index/flags via
      // listener.updateDefaultInterface(_:interfaceIndex:isExpensive:isConstrained:).
      _ = path
      _ = listener
    }
    monitor.start(queue: DispatchQueue(label: "maovpn.path"))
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
    // Empty list: libbox only needs this for interface-aware routing;
    // auto_detect_interface is off in our generated config and the
    // default-interface monitor reports changes separately.
    EmptyNetworkInterfaceIterator()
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
