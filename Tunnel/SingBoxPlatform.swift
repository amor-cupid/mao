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
  private var monitor: NWPathMonitor?
  private var listener: CoreInterfaceUpdateListenerProtocol?

  init(provider: PacketTunnelProvider) {
    self.provider = provider
  }

  // MARK: PlatformInterface

  /// libbox asks for a tun device; on iOS there is no fd for the system
  /// adapter, so apply the network settings libbox computed and return
  /// the packet-flow fd trick sing-box-for-apple uses: libbox's gVisor
  /// stack reads/writes through the fd returned here, which the platform
  /// bridges to packetFlow.
  ///
  /// TODO(ci-spike): bridge implementation. sing-box-for-apple creates a
  /// socketpair, pumps packetFlow <-> one end, returns the other end.
  /// Port that pump (ExtensionPlatformInterface.openTun0) once the
  /// TunOptions accessors are confirmed against generated headers.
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
    // TODO(ci-spike): fill addresses/routes/DNS/MTU from options
    // (getInet4Address, getInet4RouteAddress, getDNSServerAddress, getMTU).
    settings.mtu = NSNumber(value: options.getMTU())
    var applyError: Error?
    let sem = DispatchSemaphore(value: 0)
    provider.setTunnelNetworkSettings(settings) { error in
      applyError = error
      sem.signal()
    }
    sem.wait()
    if let applyError { throw applyError }
    throw NSError(domain: "maovpn", code: 3,
                  userInfo: [NSLocalizedDescriptionKey: "openTun fd bridge not implemented yet (ci-spike)"])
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
    throw NSError(domain: "maovpn", code: 4,
                  userInfo: [NSLocalizedDescriptionKey: "getInterfaces not implemented (MVP)"])
  }

  func writeLog(_ message: String?) {
    if let message { log.info("\(message, privacy: .public)") }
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
