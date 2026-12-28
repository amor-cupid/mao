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
/// TODO(ci-spike): the exact protocol surface depends on the pinned
/// sing-box version (go.mod: v1.12.7). First macOS CI run will surface
/// missing/extra requirements as compile errors; fix against the
/// generated Core.xcframework headers, not from memory. openTun below
/// follows the 1.12 TunOptions accessor names as documented upstream.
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
  func openTun(_ options: CoreTunOptionsProtocol?) throws -> Int32 {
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

  func usePlatformAutoDetectInterfaceControl() -> Bool { false }
  func autoDetectInterfaceControl(_ fd: Int32) throws {}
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
      // listener.updateDefaultInterface(_:_:_:_:) per generated header.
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
  func findConnectionOwner(_ ipProtocol: Int32, _ sourceAddress: String?,
                           _ sourcePort: Int32, _ destinationAddress: String?,
                           _ destinationPort: Int32) throws -> Int32 { -1 }
  func packageNameByUid(_ uid: Int32) throws -> String { "" }
  func uidByPackageName(_ packageName: String?) throws -> Int32 { -1 }
  func readWIFIState() -> CoreWIFIState? { nil }
  func systemCertificates() -> CoreStringIteratorProtocol? { nil }
  func sendNotification(_ notification: CoreNotification?) throws {}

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
