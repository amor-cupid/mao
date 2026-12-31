import Core
import Foundation
import JavaScriptCore
import Network
import NetworkExtension
import os

/// One packet tunnel extension, two engines, never both at once:
///
/// - engine == "tsubasa": the yamabiko core. This class applies the
///   adapter settings the core asks for and pumps packets between
///   packetFlow and CoreInputPacket / PacketFlow.writePacket.
///   (Adapted from yamabiko mobile/vpn, PolyForm Noncommercial.)
/// - engine == "singbox": sing-box libbox. It drives the adapter through
///   SingBoxPlatform (openTun), which applies the settings libbox asks
///   for and pumps packetFlow into the fd libbox returns.
///
/// Switching engines = stop tunnel, rewrite providerConfiguration, start
/// again. The app does that when the selected node's protocol changes.
/// One-shot claim for start completion / watchdog races.
private final class DoneFlag: @unchecked Sendable {
  private let lock = NSLock()
  private var state = false
  var claimed: Bool {
    lock.lock(); defer { lock.unlock() }
    return state
  }
  func claim() -> Bool {
    lock.lock(); defer { lock.unlock() }
    if state { return false }
    state = true
    return true
  }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: "maovpn", category: "tunnel")
  private var engine = ""
  private var reading = false
  private let adapter = Adapter()
  private var platform: SingBoxPlatform?
  /// tsubasa-as-outbound state: tag->proxy TOML / derived keys,
  /// and which tag the loopback SOCKS proxy currently serves.
  private var tsubasaConfigs: [String: String] = [:]
  private var tsubasaKeys: [String: String] = [:]
  private var currentTsubasaTag = ""
  private(set) var logLines: [String] = []
  private let logLock = NSLock()
  private var lastLogFlush = Date.distantPast
  private var memoryTimer: DispatchSourceTimer?
  private var providerRetryWork: DispatchWorkItem?
  private var providerRetryActive = false
  private var providerRetryInFlight = false
  private let providerRetryDelays: [TimeInterval] = [5, 20, 60]
  private let providerCacheLock = NSLock()
  private var providerByNode: [String: String] = [:]
  private var providerCacheTime = Date.distantPast
  private lazy var scriptRunner = TunnelScriptRunner { [weak self] msg in
    self?.appendLog(msg)
  }
  private var minAvailableMB = Int.max
  private var startAvailableMB = 0
  private static let stampFormatter = ISO8601DateFormatter()
  func appendLog(_ line: String) {
    // Cheap and throttled: the old version rewrote the whole
    // 500-line log file atomically on EVERY line, and sing-box at
    // info level logs every connection/DNS query through here.
    // Under traffic that is constant allocation + disk churn in a
    // ~50 MB jetsam budget; prime suspect for the extension dying
    // under a minute after connecting (2026-12-28). Now: cap 200
    // lines, flush to the app group at most once a second.
    logLock.lock()
    logLines.append("[\(Self.stampFormatter.string(from: Date()))] \(String(line.prefix(512)))")
    if logLines.count > 80 { logLines.removeFirst(logLines.count - 80) }
    let due = Date().timeIntervalSince(lastLogFlush) >= 10
    if due { lastLogFlush = Date() }
    let snapshot = due ? logLines.joined(separator: "\n") : nil
    logLock.unlock()
    if let snapshot, let file = Shared.logFile {
      try? snapshot.write(to: file, atomically: true, encoding: .utf8)
    }
  }
  /// Immediate flush for start/stop/error moments the app must see
  /// even if this process is killed right after.
  func flushLog() {
    logLock.lock()
    lastLogFlush = Date()
    let snapshot = logLines.joined(separator: "\n")
    logLock.unlock()
    if let file = Shared.logFile {
      try? snapshot.write(to: file, atomically: true, encoding: .utf8)
    }
  }
  /// Periodic memory line so a jetsam death leaves a trail: the
  /// last "memory available" before the log stops is the evidence.
  private func startMemoryWatch() {
    memoryTimer?.cancel()
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + 15, repeating: 15)
    timer.setEventHandler { [weak self] in
      guard let self else { return }
      let left = Int(os_proc_available_memory()) >> 20
      if self.startAvailableMB == 0 { self.startAvailableMB = left }
      self.minAvailableMB = min(self.minAvailableMB, left)
      if left > 0 && left < 14 {
        CoreTrimMemory()
      }
      // Only log on real movement or low headroom; a line every
      // 15 s forever is itself allocation churn.
      if left < 12 || self.startAvailableMB - left >= 4 {
        self.appendLog("memory available \(left) MB peak-used~\(self.startAvailableMB - self.minAvailableMB) MB")
      }
    }
    timer.resume()
    memoryTimer = timer
  }

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    guard
      let proto = protocolConfiguration as? NETunnelProviderProtocol,
      let conf = proto.providerConfiguration,
      let engine = conf[Shared.engineKey] as? String
    else {
      completionHandler(problem("VPN configuration carries no engine/config"))
      return
    }
    let config = Shared.readPayload(conf[Shared.configKey] as? String)
    guard !config.isEmpty else {
      completionHandler(problem("VPN configuration carries empty config"))
      return
    }
    self.engine = engine
    let sharedUD = UserDefaults(suiteName: Shared.appGroupID) ?? .standard
    if sharedUD.bool(forKey: "mao.tunnel.running") {
      let lastTS = sharedUD.double(forKey: "mao.tunnel.lastStartTime")
      let when = lastTS > 0 ? ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: lastTS)) : "unknown"
      appendLog("warning: previous tunnel session exited uncleanly (likely iOS Jetsam / OOM kill), started at \(when)")
    }
    sharedUD.set(true, forKey: "mao.tunnel.running")
    sharedUD.set(Date().timeIntervalSince1970, forKey: "mao.tunnel.lastStartTime")
    appendLog("start engine=\(engine)")
    flushLog()
    CoreSetMemoryLimit(memoryLimit())
    // Every engine completes exactly once and never hangs in
    // connecting: a start that has not finished in 25 s fails
    // with an error the app shows immediately. Mihomo has its
    // own identical watchdog inside startMihomo.
    let completionHandler: (Error?) -> Void = {
      if engine == "mihomo" { return completionHandler }
      let done = DoneFlag()
      DispatchQueue.global(qos: .utility)
        .asyncAfter(deadline: .now() + 25) { [weak self] in
          guard let self, done.claim() else { return }
          completionHandler(self.problem(
            "\(engine) 启动超时（25秒未完成，工具页日志看卡在哪一步）"))
        }
      return { error in
        guard done.claim() else {
          if let error { self.cancelTunnelWithError(error) }
          return
        }
        completionHandler(error)
      }
    }()

    switch engine {
    case "tsubasa":
      let keysText = Shared.readPayload(conf[Shared.keysKey] as? String)
      startTsubasa(config: config, keys: keysText.isEmpty ? nil : keysText,
                   completionHandler: completionHandler)
    case "mihomo":
      tsubasaKeys = Self.decodeMap(Shared.readPayload(conf[Shared.tsubasaKeysKey] as? String))
      let rawMitMVal = conf[Shared.mitmKey] as? String ?? ""
      let resolvedMitM = Shared.readPayload(rawMitMVal)
      if resolvedMitM.isEmpty {
        appendLog("mitm payload empty (raw=\(rawMitMVal.isEmpty ? "empty" : String(rawMitMVal.prefix(32))))")
      }
      startMihomo(yaml: config,
                  mitm: resolvedMitM,
                  completionHandler: completionHandler)
    case "singbox":
      tsubasaConfigs = Self.decodeMap(Shared.readPayload(conf[Shared.tsubasaKey] as? String))
      tsubasaKeys = Self.decodeMap(Shared.readPayload(conf[Shared.tsubasaKeysKey] as? String))
      let manifest = Shared.readPayload(conf[Shared.ruleSetsKey] as? String)
      startSingBox(config: config,
                   manifest: manifest.isEmpty ? "{}" : manifest,
                   tsubasaInitial: conf[Shared.tsubasaInitialKey] as? String ?? "",
                   mitm: Shared.readPayload(conf[Shared.mitmKey] as? String),
                   completionHandler: completionHandler)
    default:
      completionHandler(problem("unknown engine \(engine)"))
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    reading = false
    memoryTimer?.cancel()
    memoryTimer = nil
    providerRetryActive = false
    providerRetryWork?.cancel()
    providerRetryWork = nil
    providerCacheLock.lock()
    providerByNode.removeAll()
    providerCacheTime = .distantPast
    providerCacheLock.unlock()
    // Record why we stopped: user stop vs system kill look identical
    // from the app otherwise. reason 2 = userInitiated, 7 =
    // connectionFailed, 8 = configurationDisabled, etc.
    let sharedUD = UserDefaults(suiteName: Shared.appGroupID) ?? .standard
    sharedUD.set(false, forKey: "mao.tunnel.running")
    appendLog("stop reason=\(reason.rawValue) engine=\(engine) memory available \(os_proc_available_memory() >> 20) MB min-available \(minAvailableMB == Int.max ? -1 : minAvailableMB) MB")
    flushLog()
    DispatchQueue.global(qos: .userInitiated).async {
      switch self.engine {
      case "tsubasa": CoreStopTsubasa()
      case "mihomo": CoreStopMitM(); CoreSetMitMScriptRunner(nil); CoreStopMihomo()
      case "singbox": CoreStopMitM(); CoreSetMitMScriptRunner(nil); CoreStopTsubasaProxy(); CoreStopSingBox()
      default: break
      }
      completionHandler()
    }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let request = try? JSONDecoder().decode(TunnelRequest.self, from: messageData) else {
      completionHandler?(nil)
      return
    }
    DispatchQueue.global(qos: .userInitiated).async {
      switch request.op {
      case "logs": completionHandler?((self.logLines.joined(separator: "\n") + "\n" + CoreLogs() + CoreMihomoLogs()).data(using: .utf8))
      case "engine": completionHandler?(self.engine.data(using: .utf8))
      case "delay": self.delayTest(tag: request.tag ?? "", testURL: request.url, completionHandler: completionHandler)
      case "closeConnections": self.closeConnections(completionHandler: completionHandler)
      case "connections": self.listConnections(completionHandler: completionHandler)
      case "proxies": self.listProxies(completionHandler: completionHandler)
      case "providers": self.listProviders(completionHandler: completionHandler)
      case "select": self.selectOutbound(group: request.tag ?? "", member: request.url ?? "", completionHandler: completionHandler)
      case "selfcheck": self.selfCheck(completionHandler: completionHandler)
      case "mitmStats": completionHandler?(CoreMitMStats().data(using: .utf8))
      case "mitmCaptures": completionHandler?(CoreMitMCaptures().data(using: .utf8))
      case "clearMitmCaptures":
        CoreClearMitMCaptures()
        completionHandler?("ok".data(using: .utf8))
      case "dnsRecords":
        completionHandler?((self.engine == "mihomo"
          ? CoreMihomoDNSRecords() : "[]").data(using: .utf8))
      case "requestHistory":
        completionHandler?((self.engine == "mihomo"
          ? CoreMihomoRequestHistory() : "[]").data(using: .utf8))
      case "requestClear":
        if self.engine == "mihomo" { CoreMihomoClearRequestHistory() }
        completionHandler?("ok".data(using: .utf8))
      case "dnsClear":
        if self.engine == "mihomo" { CoreMihomoClearDNSRecords() }
        completionHandler?("ok".data(using: .utf8))
      case "tsubasa":
        self.switchTsubasaProxy(tag: request.tag ?? "")
        completionHandler?("ok".data(using: .utf8))
      default: completionHandler?(nil)
      }
    }
  }

  /// Delay-test one outbound via the clash API from inside the
  /// extension, where 127.0.0.1:9090 actually listens. The app
  /// process asking the same address directly got connection
  /// failures (all nodes showed timeout) whenever the sing-box
  /// engine was not the one running, and loopback reachability
  /// app->extension is not guaranteed either.
  private func closeConnections(completionHandler: ((Data?) -> Void)?) {
    guard let url = URL(string: "http://127.0.0.1:9090/connections") else {
      completionHandler?(nil)
      return
    }
    var request = URLRequest(url: url)
    request.httpMethod = "DELETE"
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { _, _, _ in
      completionHandler?("ok".data(using: .utf8))
    }.resume()
  }

  /// Live connection list for 捕获流量 / 连接列表: GET the clash
  /// API from inside the extension and hand the raw JSON back.
  /// The app asking 127.0.0.1:9090 itself is unreliable (its
  /// traffic enters the tunnel), same lesson as delay/select.
  private func listConnections(completionHandler: ((Data?) -> Void)?) {
    guard engine == "singbox" || engine == "mihomo",
      let url = URL(string: "http://127.0.0.1:9090/connections")
    else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { data, _, _ in
      completionHandler?(data)
    }.resume()
  }

  /// Live proxy/group list for the strategy-group grid: GET
  /// /proxies inside the extension. This is the only place
  /// airport (proxy-provider) members exist under Mihomo, since
  /// the kernel fetches providers itself and the app profile
  /// only knows the group `use` list.
  private func listProxies(completionHandler: ((Data?) -> Void)?) {
    guard engine == "singbox" || engine == "mihomo",
      let url = URL(string: "http://127.0.0.1:9090/proxies")
    else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { data, _, _ in
      completionHandler?(data)
    }.resume()
  }

  /// Live proxy-providers list for the app: GET /providers/proxies
  /// so airport nodes (absent from top-level /proxies in Mihomo
  /// v1.19.x) can display their real protocol type and history delay.
  private func listProviders(completionHandler: ((Data?) -> Void)?) {
    guard engine == "singbox" || engine == "mihomo",
      let url = URL(string: "http://127.0.0.1:9090/providers/proxies")
    else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { [weak self] data, _, _ in
      if let data { self?.updateProviderCache(from: data) }
      completionHandler?(data)
    }.resume()
  }

  /// Live-switch a selector from inside the extension. The app
  /// PUTting 127.0.0.1:9090 directly is unreliable (its traffic
  /// enters the tunnel), so the switch silently never landed and
  /// final kept dialing the old node.
  private func selectOutbound(group: String, member: String,
                              completionHandler: ((Data?) -> Void)?) {
    if tsubasaConfigs[member] != nil {
      switchTsubasaProxy(tag: member)
    }
    let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))
    let encoded = group.addingPercentEncoding(withAllowedCharacters: allowed) ?? group
    guard engine == "singbox" || engine == "mihomo",
      let url = URL(string: "http://127.0.0.1:9090/proxies/\(encoded)")
    else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.httpMethod = "PUT"
    request.httpBody = try? JSONSerialization.data(withJSONObject: ["name": member])
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { [weak self] _, response, _ in
      let code = (response as? HTTPURLResponse)?.statusCode ?? -1
      self?.appendLog("select \(group) -> \(member) clash=\(code)")
      completionHandler?("ok".data(using: .utf8))
    }.resume()
  }

  /// Airport/provider member counts from the clash API,
  /// logged for diagnosis: provider name -> node count, plus
  /// each selector/url-test group member count.
  private func providerCheck() {
    guard engine == "mihomo" || engine == "singbox",
      let url = URL(string: "http://127.0.0.1:9090/providers/proxies")
    else { return }
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { [weak self] data, _, _ in
      guard let self else { return }
      var lines: [String] = []
      if let data,
        let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
        let providers = doc["providers"] as? [String: Any]
      {
        for (name, value) in providers.sorted(by: { $0.key < $1.key }) {
          let entry = value as? [String: Any]
          let count = (entry?["proxies"] as? [Any])?.count ?? 0
          let updated = entry?["updatedAt"] as? String ?? ""
          lines.append("provider \(name): \(count) nodes updatedAt=\(updated)")
        }
      }
      if lines.isEmpty { lines.append("provider check: no providers in clash API") }
      for line in lines { self.appendLog(line) }
      self.flushLog()
    }.resume()
  }

  private static let providerNameAllowed: CharacterSet = {
    var cs = CharacterSet.urlPathAllowed
    cs.remove(charactersIn: "/?#")
    return cs
  }()

  private func scheduleProviderRetries() {
    providerRetryWork?.cancel()
    providerRetryWork = nil
    providerRetryActive = true
    providerRetryInFlight = false
    scheduleProviderRetryStep(attempt: 0)
  }

  private func scheduleProviderRetryStep(attempt: Int) {
    guard providerRetryActive, attempt < providerRetryDelays.count else { return }
    let delay = providerRetryDelays[attempt]
    let work = DispatchWorkItem { [weak self] in
      self?.runProviderRetry(attempt: attempt)
    }
    providerRetryWork = work
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay, execute: work)
  }

  private func runProviderRetry(attempt: Int) {
    guard providerRetryActive, engine == "mihomo", !providerRetryInFlight,
      let url = URL(string: "http://127.0.0.1:9090/providers/proxies")
    else { return }
    providerRetryInFlight = true
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { [weak self] data, _, err in
      guard let self, self.providerRetryActive else {
        self?.providerRetryInFlight = false
        return
      }
      var staleHTTP: [String] = []
      if let err {
        self.appendLog("provider retry[\(attempt + 1)] check error: \(err.localizedDescription)")
      } else if let data,
        let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
        let providers = doc["providers"] as? [String: Any]
      {
        for (name, value) in providers.sorted(by: { $0.key < $1.key }) {
          guard let entry = value as? [String: Any] else { continue }
          let count = (entry["proxies"] as? [Any])?.count ?? 0
          let updated = entry["updatedAt"] as? String ?? ""
          let vehicle = (entry["vehicleType"] as? String ?? "").uppercased()
          self.appendLog("provider \(name): \(count) nodes updatedAt=\(updated)")
          if vehicle == "HTTP" && (count == 0 || updated.isEmpty || updated.hasPrefix("0001-")) {
            staleHTTP.append(name)
          }
        }
      }
      if staleHTTP.isEmpty {
        if attempt > 0 {
          self.appendLog("provider retry: all HTTP providers ready")
        }
        self.flushLog()
        self.providerRetryInFlight = false
        self.providerRetryActive = false
        return
      }
      let group = DispatchGroup()
      for name in staleHTTP {
        guard let encoded = name.addingPercentEncoding(withAllowedCharacters: Self.providerNameAllowed),
          let putURL = URL(string: "http://127.0.0.1:9090/providers/proxies/\(encoded)")
        else { continue }
        var putReq = URLRequest(url: putURL)
        putReq.httpMethod = "PUT"
        putReq.timeoutInterval = 20
        group.enter()
        URLSession.shared.dataTask(with: putReq) { [weak self] _, response, putErr in
          defer { group.leave() }
          guard let self else { return }
          if let putErr {
            self.appendLog("provider retry[\(attempt + 1)] \(name) err=\(putErr.localizedDescription)")
          } else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            self.appendLog("provider retry[\(attempt + 1)] \(name) -> HTTP \(code)")
          }
        }.resume()
      }
      group.notify(queue: .global(qos: .utility)) { [weak self] in
        guard let self else { return }
        self.flushLog()
        self.providerRetryInFlight = false
        if self.providerRetryActive && attempt + 1 < self.providerRetryDelays.count {
          self.scheduleProviderRetryStep(attempt: attempt + 1)
        } else {
          self.providerRetryActive = false
        }
      }
    }.resume()
  }

  /// Data-plane self-check, run ~2 s after sing-box start and on
  /// demand: which node each selector actually points at, and a
  /// real delay dial through the Proxy selection. Results land in
  /// the tool-page log so "connected but no traffic" shows where
  /// it breaks (wrong selection vs outbound dial failure).
  private func selfCheck(completionHandler: ((Data?) -> Void)? = nil) {
    guard engine == "singbox" || engine == "mihomo",
      let url = URL(string: "http://127.0.0.1:9090/proxies")
    else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.timeoutInterval = 5
    URLSession.shared.dataTask(with: request) { [weak self] data, _, _ in
      guard let self else { completionHandler?(nil); return }
      var lines: [String] = []
      var proxyNow = ""
      if let data,
        let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
        let proxies = doc["proxies"] as? [String: Any]
      {
        for (name, value) in proxies.sorted(by: { $0.key < $1.key }) {
          guard let entry = value as? [String: Any],
            (entry["type"] as? String) == "Selector",
            let now = entry["now"] as? String
          else { continue }
          lines.append("selfcheck selector \(name) -> \(now)")
          if name.lowercased() == "proxy" || name == "FINAL" {
            proxyNow = now
          }
        }
      }
      if lines.isEmpty { lines.append("selfcheck: clash API no selectors") }
      for line in lines { self.appendLog(line) }
      self.flushLog()
      guard !proxyNow.isEmpty else {
        completionHandler?(lines.joined(separator: "\n").data(using: .utf8))
        return
      }
      self.delayTest(tag: proxyNow, testURL: nil) { [weak self] reply in
        let text = reply.flatMap { String(data: $0, encoding: .utf8) } ?? "no reply"
        self?.appendLog("selfcheck delay \(proxyNow): \(text)")
        self?.flushLog()
        completionHandler?((lines + ["delay \(proxyNow): \(text)"])
          .joined(separator: "\n").data(using: .utf8))
      }
    }.resume()
  }

  private func delayTest(tag: String, testURL: String?, completionHandler: ((Data?) -> Void)?) {
    // TCP method: raw connect timing to the node server.
    if let testURL, testURL.hasPrefix("tcp://"),
      let url = URL(string: testURL), let host = url.host,
      let port = url.port, let nwPort = NWEndpoint.Port(rawValue: UInt16(port))
    {
      let started = Date()
      let connection = NWConnection(
        host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
      var done = false
      connection.stateUpdateHandler = { state in
        if done { return }
        switch state {
        case .ready:
          done = true
          let ms = Int(Date().timeIntervalSince(started) * 1000)
          connection.cancel()
          completionHandler?("{\"delay\":\(ms)}".data(using: .utf8))
        case .failed, .cancelled:
          done = true
          completionHandler?(nil)
        default:
          break
        }
      }
      connection.start(queue: .global())
      DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
        if !done {
          done = true
          connection.cancel()
          completionHandler?(nil)
        }
      }
      return
    }
    guard engine == "singbox" || engine == "mihomo" else {
      completionHandler?("engine:\(engine)".data(using: .utf8))
      return
    }
    // tsubasa nodes are socks outbounds to one loopback proxy
    // instance: testing a tag that is not the running one dials
    // a dead/wrong proxy and always fails. Bring it up first
    // (blocking handshake, this runs on a global queue).
    if tsubasaConfigs[tag] != nil {
      switchTsubasaProxy(tag: tag)
    }
    // tsubasa cold handshake can take ~20 s; the old fixed
    // 5 s clash timeout made all four tsubasa nodes report
    // timeout even when the tunnel itself worked. Mihomo
    // knows the node by name in tsubasaKeys; sing-box by
    // tsubasaConfigs.
    let isTsubasa = tsubasaConfigs[tag] != nil || tsubasaKeys[tag] != nil
    let timeoutMs = isTsubasa ? 20000 : 8000
    let encoded = tag.addingPercentEncoding(withAllowedCharacters: Self.providerNameAllowed) ?? tag
    let resolvedTestURL = testURL ?? "https://www.gstatic.com/generate_204"
    var components = URLComponents(string: "http://127.0.0.1:9090/proxies/\(encoded)/delay")
    components?.queryItems = [
      URLQueryItem(name: "url", value: resolvedTestURL),
      URLQueryItem(name: "timeout", value: String(timeoutMs)),
    ]
    guard let url = components?.url else { completionHandler?(nil); return }
    var request = URLRequest(url: url)
    request.timeoutInterval = Double(timeoutMs) / 1000 + 5
    URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
      guard let self else { completionHandler?(nil); return }
      let code = (response as? HTTPURLResponse)?.statusCode ?? -1
      if code == 404 && self.engine == "mihomo" {
        self.providerDelayTest(
          tag: tag,
          encodedTag: encoded,
          testURL: resolvedTestURL,
          timeoutMs: timeoutMs,
          completionHandler: completionHandler)
        return
      }
      if code != 200 {
        // Mihomo answers 503 {"message": "..."} on dial
        // failure; pass it through so the app shows the
        // reason instead of a bare timeout, and log it.
        let text = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        self.appendLog("delay \(tag) clash=\(code) \(text.prefix(160)) \(error?.localizedDescription ?? "")")
        if let data, !text.isEmpty {
          completionHandler?(data)
        } else {
          completionHandler?(
            "{\"delay\":-1,\"message\":\"clash API \(code)\"}"
              .data(using: .utf8))
        }
        return
      }
      completionHandler?(data)
    }.resume()
  }

  /// Parses /providers/proxies and refreshes the short-lived node -> provider cache.
  /// Prefers real providers (vehicleType != "Compatible") over group-backed ones.
  @discardableResult
  private func updateProviderCache(from data: Data) -> [String: String] {
    guard let doc = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      let providers = doc["providers"] as? [String: Any]
    else { return [:] }
    var map: [String: String] = [:]
    var fallback: [String: String] = [:]
    for (providerName, value) in providers.sorted(by: { $0.key < $1.key }) {
      guard let entry = value as? [String: Any],
        let proxies = entry["proxies"] as? [[String: Any]]
      else { continue }
      let vehicle = (entry["vehicleType"] as? String ?? "").uppercased()
      let isCompatible = vehicle == "COMPATIBLE"
      for proxy in proxies {
        guard let nodeName = proxy["name"] as? String, !nodeName.isEmpty else { continue }
        if isCompatible {
          if fallback[nodeName] == nil { fallback[nodeName] = providerName }
        } else if map[nodeName] == nil {
          map[nodeName] = providerName
        }
      }
    }
    for (nodeName, providerName) in fallback where map[nodeName] == nil {
      map[nodeName] = providerName
    }
    providerCacheLock.lock()
    providerByNode = map
    providerCacheTime = Date()
    providerCacheLock.unlock()
    return map
  }

  private func cachedProvider(for tag: String) -> String? {
    providerCacheLock.lock()
    defer { providerCacheLock.unlock() }
    guard Date().timeIntervalSince(providerCacheTime) < 60 else { return nil }
    return providerByNode[tag]
  }

  private func providerDelayTest(
    tag: String,
    encodedTag: String,
    testURL: String,
    timeoutMs: Int,
    allowCacheRefresh: Bool = true,
    completionHandler: ((Data?) -> Void)?
  ) {
    if let providerName = cachedProvider(for: tag) {
      runProviderHealthcheck(
        providerName: providerName,
        tag: tag,
        encodedTag: encodedTag,
        testURL: testURL,
        timeoutMs: timeoutMs,
        allowCacheRefresh: allowCacheRefresh,
        completionHandler: completionHandler)
      return
    }
    guard let url = URL(string: "http://127.0.0.1:9090/providers/proxies") else {
      completionHandler?("{\"delay\":-1,\"message\":\"provider URL error\"}".data(using: .utf8))
      return
    }
    var req = URLRequest(url: url)
    req.timeoutInterval = 5
    URLSession.shared.dataTask(with: req) { [weak self] data, _, err in
      guard let self else { completionHandler?(nil); return }
      guard let data else {
        self.appendLog("delay \(tag) providers lookup err=\(err?.localizedDescription ?? "nil")")
        completionHandler?("{\"delay\":-1,\"message\":\"providers lookup failed\"}".data(using: .utf8))
        return
      }
      let map = self.updateProviderCache(from: data)
      guard let providerName = map[tag] else {
        self.appendLog("delay \(tag) clash=404 not in any provider")
        completionHandler?("{\"message\":\"Resource not found\"}".data(using: .utf8))
        return
      }
      self.runProviderHealthcheck(
        providerName: providerName,
        tag: tag,
        encodedTag: encodedTag,
        testURL: testURL,
        timeoutMs: timeoutMs,
        allowCacheRefresh: false,
        completionHandler: completionHandler)
    }.resume()
  }

  private func runProviderHealthcheck(
    providerName: String,
    tag: String,
    encodedTag: String,
    testURL: String,
    timeoutMs: Int,
    allowCacheRefresh: Bool,
    completionHandler: ((Data?) -> Void)?
  ) {
    let encodedProvider = providerName.addingPercentEncoding(withAllowedCharacters: Self.providerNameAllowed) ?? providerName
    var components = URLComponents(string: "http://127.0.0.1:9090/providers/proxies/\(encodedProvider)/\(encodedTag)/healthcheck")
    components?.queryItems = [
      URLQueryItem(name: "url", value: testURL),
      URLQueryItem(name: "timeout", value: String(timeoutMs)),
    ]
    guard let url = components?.url else {
      completionHandler?("{\"delay\":-1,\"message\":\"healthcheck URL error\"}".data(using: .utf8))
      return
    }
    var request = URLRequest(url: url)
    request.timeoutInterval = Double(timeoutMs) / 1000 + 5
    URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
      guard let self else { completionHandler?(nil); return }
      let code = (response as? HTTPURLResponse)?.statusCode ?? -1
      if code == 404 && allowCacheRefresh {
        self.providerCacheLock.lock()
        self.providerCacheTime = .distantPast
        self.providerCacheLock.unlock()
        self.providerDelayTest(
          tag: tag,
          encodedTag: encodedTag,
          testURL: testURL,
          timeoutMs: timeoutMs,
          allowCacheRefresh: false,
          completionHandler: completionHandler)
        return
      }
      if code != 200 {
        let text = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        self.appendLog("delay \(tag) provider=\(providerName) clash=\(code) \(text.prefix(160)) \(error?.localizedDescription ?? "")")
        if let data, !text.isEmpty {
          completionHandler?(data)
        } else {
          completionHandler?(
            "{\"delay\":-1,\"message\":\"provider clash API \(code)\"}"
              .data(using: .utf8))
        }
        return
      }
      completionHandler?(data)
    }.resume()
  }

  // MARK: tsubasa engine

  private func startTsubasa(config: String, keys: String?,
                            completionHandler: @escaping (Error?) -> Void) {
    if let keys, !keys.isEmpty {
      var error: NSError?
      if !CorePrimeKeys(keys, &error) {
        log.error("primed keys rejected: \(error?.localizedDescription ?? "?", privacy: .public)")
      }
    }
    adapter.flow = packetFlow
    adapter.change = { [weak self] json in self?.applyLater(json) }
    let state = stateDirectory()
    DispatchQueue.global(qos: .userInitiated).async {
      var error: NSError?
      let settings = CoreStartTsubasa(config, state, self.adapter, &error)
      if let error {
        completionHandler(self.problem(error.localizedDescription))
        return
      }
      guard let wanted = Wanted(json: settings) else {
        CoreStopTsubasa()
        completionHandler(self.problem("core returned no adapter settings"))
        return
      }
      self.apply(wanted) { error in
        if let error {
          CoreStopTsubasa()
          completionHandler(error)
          return
        }
        self.reading = true
        self.read()
        self.appendLog("tsubasa started, memory available \(os_proc_available_memory() >> 20) MB")
        self.flushLog()
        self.startMemoryWatch()
        completionHandler(nil)
      }
    }
  }

  private func read() {
    packetFlow.readPackets { [weak self] packets, _ in
      guard let self, self.reading else { return }
      for packet in packets { CoreInputPacket(packet) }
      self.read()
    }
  }

  private func applyLater(_ json: String) {
    guard let wanted = Wanted(json: json) else { return }
    apply(wanted) { error in
      if let error {
        self.log.error("settings rejected: \(error.localizedDescription, privacy: .public)")
      }
    }
  }

  /// Applies what the tsubasa core wants the adapter to have. If the
  /// system refuses the long excluded-routes list, retry with the server
  /// addresses alone (the core then sends direct-network packets out
  /// itself). Same strategy as yamabiko's extension.
  private func apply(_ wanted: Wanted, done: @escaping (Error?) -> Void) {
    apply(wanted, outside: wanted.outside, done: done)
  }

  private func apply(_ wanted: Wanted, outside: [String], done: @escaping (Error?) -> Void) {
    let servers = wanted.outside.filter { $0.hasSuffix("/32") }
    let remote = servers.first.map { String($0.dropLast(3)) } ?? "127.0.0.1"
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remote)
    let v4 = NEIPv4Settings(addresses: [wanted.address], subnetMasks: [mask(wanted.prefix)])
    v4.includedRoutes = wanted.inside.map { $0.compactMap(route) } ?? [NEIPv4Route.default()]
    var excluded = outside.compactMap(route)
    excluded.append(NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"))
    v4.excludedRoutes = excluded
    settings.ipv4Settings = v4
    if wanted.ipv6 {
      let v6 = NEIPv6Settings(
        addresses: [wanted.address6 ?? "fd79:616d:6162::2"],
        networkPrefixLengths: [NSNumber(value: wanted.prefix6 ?? 64)])
      v6.includedRoutes = [NEIPv6Route.default()]
      settings.ipv6Settings = v6
    }
    if !wanted.dns.isEmpty {
      let dns = NEDNSSettings(servers: wanted.dns)
      dns.matchDomains = wanted.names ?? [""]
      dns.searchDomains = wanted.names
      settings.dnsSettings = dns
    }
    settings.mtu = NSNumber(value: wanted.mtu)
    setTunnelNetworkSettings(settings) { error in
      if let error, outside.count > servers.count {
        self.apply(wanted, outside: servers, done: done)
        return
      }
      done(error)
    }
  }

  private func mask(_ prefix: Int) -> String {
    let bits: UInt32 = prefix <= 0 ? 0 : (prefix >= 32 ? ~0 : ~UInt32(0) << UInt32(32 - prefix))
    return "\(bits >> 24).\((bits >> 16) & 0xff).\((bits >> 8) & 0xff).\(bits & 0xff)"
  }

  private func route(_ network: String) -> NEIPv4Route? {
    let parts = network.split(separator: "/")
    guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else {
      return nil
    }
    return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: mask(prefix))
  }

  // MARK: mihomo engine

  /// Mihomo kernel, YAML native: NE settings own routing
  /// (198.18.0.1/30, DNS 198.18.0.2 hijacked by mihomo), the
  /// packetFlow fd goes into tun.file-descriptor, and
  /// type: tsubasa nodes are native outbounds in the kernel.
  private func startMihomo(yaml: String, mitm: String,
                           completionHandler: @escaping (Error?) -> Void) {
    // Completion exactly once, with a watchdog: hub.Parse can
    // block on provider/rule-set downloads, and a tunnel that
    // never completes leaves the app in 连接中 with no error
    // and (log flush throttled) almost no log. Every step
    // logs + flushes so the tool page shows where it stopped.
    let done = DoneFlag()
    let finish: (Error?) -> Void = { [weak self] error in
      guard done.claim() else {
        // Late failure after the watchdog already completed
        // the start with an error (or success): cancel the
        // tunnel so the app drops back to 未连接 with the
        // error instead of sitting in 连接中.
        if let error { self?.cancelTunnelWithError(error) }
        return
      }
      completionHandler(error)
    }
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 25) {
      [weak self] in
      guard let self, !done.claimed else { return }
      self.appendLog("mihomo start watchdog: not finished in 25s")
      self.appendLog(CoreMihomoLogs())
      finish(self.problem(
        "mihomo 启动超时（25秒未完成，工具页日志看卡在哪一步）"))
    }
    appendLog("mihomo keys \(tsubasaKeys.count) nodes")
    flushLog()
    if !tsubasaKeys.isEmpty,
      let data = try? JSONEncoder().encode(tsubasaKeys),
      let json = String(data: data, encoding: .utf8)
    {
      var keyError: NSError?
      if !CoreSetTsubasaKeys(json, &keyError) {
        appendLog("tsubasa keys rejected: \(keyError?.localizedDescription ?? "?")")
        flushLog()
      }
    }
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")
    let v4 = NEIPv4Settings(addresses: ["198.18.0.1"],
                            subnetMasks: ["255.255.255.252"])
    v4.includedRoutes = [NEIPv4Route.default()]
    v4.excludedRoutes = [
      NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
      NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
      NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
      NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
      NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
    ]
    settings.ipv4Settings = v4
    let proxy = NEProxySettings()
    proxy.excludeSimpleHostnames = true
    proxy.exceptionList = ["localhost", "127.0.0.1", "::1", "*.local"]
    settings.proxySettings = proxy
    let dns = NEDNSSettings(servers: ["198.18.0.2"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    settings.mtu = NSNumber(value: 1500)
    appendLog("mihomo applying NE settings")
    flushLog()
    setTunnelNetworkSettings(settings) { [weak self] error in
      guard let self else { return }
      if let error {
        finish(self.problem("mihomo settings: \(error.localizedDescription)"))
        return
      }
      self.appendLog("mihomo NE settings applied")
      self.flushLog()
      let fd = self.tunnelFileDescriptor()
      guard fd >= 0 else {
        finish(self.problem("mihomo: packet flow has no socket fd"))
        return
      }
      self.appendLog("mihomo tun fd \(fd), memory available \(os_proc_available_memory() >> 20) MB")
      self.flushLog()
      DispatchQueue.global(qos: .userInitiated).async {
        var mitmStarted = false
        if !mitm.isEmpty {
          CoreSetMitMScriptRunner(self.scriptRunner)
          var mitmError: NSError?
          if CoreStartMitM(mitm, &mitmError) {
            mitmStarted = true
            self.appendLog("mitm up 127.0.0.1:18083 (mihomo) bytes=\(mitm.utf8.count)")
          } else {
            finish(self.problem(
              "mitm start failed: \(mitmError?.localizedDescription ?? "?")"))
            return
          }
        } else {
          self.appendLog("mitm skipped: empty payload")
        }
        var runtimeYAML = yaml
        if yaml.hasPrefix("# mao-prepared\n") {
          // App already prepared; only inject the fd here.
          var injectError: NSError?
          let injected = CoreInjectTunFD(
            String(yaml.dropFirst("# mao-prepared\n".count)),
            Int(fd), &injectError)
          if let injectError {
            if mitmStarted { CoreStopMitM() }
            finish(self.problem(
              "mihomo inject fd: \(injectError.localizedDescription)"))
            return
          }
          runtimeYAML = injected
          self.appendLog("mihomo fd injected into prepared yaml")
        } else {
          // Legacy providerConfiguration with raw YAML.
          var prepError: NSError?
          let prepared = CorePrepareMihomo(yaml, Int(fd), &prepError)
          if let prepError {
            if mitmStarted { CoreStopMitM() }
            finish(self.problem(
              "mihomo prepare: \(prepError.localizedDescription)"))
            return
          }
          if let data = prepared.data(using: .utf8),
            let made = try? JSONDecoder().decode(
              [String: String].self, from: data),
            let y = made["yaml"]
          {
            runtimeYAML = y
          }
          self.appendLog("mihomo prepared in extension (legacy config)")
        }
        self.flushLog()
        self.appendLog("mihomo kernel starting")
        self.flushLog()
        var startError: NSError?
        if CoreStartMihomo(runtimeYAML, self.stateDirectory(), &startError) {
          self.appendLog("mihomo started, memory available \(os_proc_available_memory() >> 20) MB")
          self.flushLog()
          self.startMemoryWatch()
          DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) {
            self.selfCheck()
          }
          // Airport providers fetch asynchronously inside the
          // kernel; check with backoff (5s/20s/60s) and PUT-retry
          // any HTTP provider that is still empty or un-updated.
          self.scheduleProviderRetries()
          if let file = Shared.lastErrorFile {
            try? FileManager.default.removeItem(at: file)
          }
          finish(nil)
        } else {
          if mitmStarted { CoreStopMitM() }
          self.appendLog(CoreMihomoLogs())
          finish(self.problem(
            "mihomo start failed: \(startError?.localizedDescription ?? "?")"))
        }
      }
    }
  }

  /// utun fd behind packetFlow: KVC NSNumber first, then the
  /// fd scan (same two layers as SingBoxPlatform.openTun).
  private func tunnelFileDescriptor() -> Int32 {
    if let num = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? NSNumber,
      num.int32Value >= 0
    {
      return num.int32Value
    }
    appendLog("mihomo tun fd: KVC empty, scanning fds")
    var info = MihomoCtlInfo()
    "com.apple.net.utun_control".withCString { src in
      withUnsafeMutablePointer(to: &info.ctl_name) { dst in
        dst.withMemoryRebound(to: CChar.self, capacity: 96) {
          _ = strncpy($0, src, 96)
        }
      }
    }
    for fd in Int32(0)...Int32(1024) {
      var addr = MihomoSockaddrCtl()
      var len = socklen_t(MemoryLayout<MihomoSockaddrCtl>.size)
      let rc = withUnsafeMutablePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          getpeername(fd, $0, &len)
        }
      }
      guard rc == 0, addr.sc_family == 32, addr.ss_sysaddr == 2 else { continue }
      if info.ctl_id == 0 {
        _ = ioctl(fd, UInt(0xc0644e03), &info)
      }
      if info.ctl_id != 0, addr.sc_id == info.ctl_id { return fd }
    }
    return -1
  }

  // MARK: sing-box engine

  private static func decodeMap(_ text: String?) -> [String: String] {
    guard let text, let data = text.data(using: .utf8),
      let map = try? JSONDecoder().decode([String: String].self, from: data)
    else { return [:] }
    return map
  }

  /// (Re)start the yamabiko proxy for one tsubasa tag. Blocking
  /// up to its 20 s handshake wait; call off the main queue.
  private func switchTsubasaProxy(tag: String) {
    guard let toml = tsubasaConfigs[tag], tag != currentTsubasaTag else { return }
    if CoreTsubasaProxyRunning() { CoreStopTsubasaProxy() }
    var error: NSError?
    if let keys = tsubasaKeys[tag], !keys.isEmpty,
      !CorePrimeKeys(keys, &error)
    {
      appendLog("tsubasa proxy prime keys failed: \(error?.localizedDescription ?? "?")")
      return
    }
    if CoreStartTsubasaProxy(toml, &error) {
      currentTsubasaTag = tag
      appendLog("tsubasa proxy up tag=\(tag) socks=127.0.0.1:18081 memory available \(os_proc_available_memory() >> 20) MB")
    } else {
      appendLog("tsubasa proxy failed tag=\(tag): \(error?.localizedDescription ?? "?")")
    }
  }

  private func startSingBox(config: String, manifest: String,
                            tsubasaInitial: String, mitm: String,
                            completionHandler: @escaping (Error?) -> Void) {
    // MitM server first: the compiled route rules redirect
    // listed hostnames to 127.0.0.1:18083, so if it cannot
    // bind, starting sing-box would black-hole those hosts.
    // Fail the tunnel start with the reason instead.
    var mitmStarted = false
    if !mitm.isEmpty {
      CoreSetMitMScriptRunner(scriptRunner)
      var mitmError: NSError?
      if CoreStartMitM(mitm, &mitmError) {
        mitmStarted = true
        appendLog("mitm up 127.0.0.1:18083")
      } else {
        completionHandler(problem(
          "mitm start failed: \(mitmError?.localizedDescription ?? "?")"))
        return
      }
    }
    let base = stateDirectory()
    var error: NSError?
    // Bundled CN rule sets the generated config points at (local
    // paths relative to the libbox working directory = base).
    // Prefetch rule sets direct with timeouts (Go side); a
    // failed set degrades to cache/empty and never blocks or
    // aborts start the way sing-box remote sets did.
    let summary = CoreWriteRuleSets(base, config, manifest, &error)
    if let error {
      if mitmStarted { CoreStopMitM() }
      completionHandler(problem("write rule sets: \(error.localizedDescription)"))
      return
    }
    appendLog(summary)
    // Stale cache.db from builds with cache_file enabled: its
    // stored selector choice overrides the config default at
    // engine start, so final can dial a node the UI no longer
    // shows selected. Config now disables cache_file; remove the
    // file so nothing can resurrect it.
    for name in ["cache.db", "cache.db-shm", "cache.db-wal"] {
      try? FileManager.default.removeItem(
        at: URL(fileURLWithPath: base).appendingPathComponent(name))
    }
    guard CoreSetupSingBox(base, base, base, &error) else {
      if mitmStarted { CoreStopMitM() }
      completionHandler(problem(error?.localizedDescription ?? "libbox setup failed"))
      return
    }
    let platform = SingBoxPlatform(provider: self)
    platform.onLog = { [weak self] line in self?.appendLog(line) }
    appendLog("sing-box starting, memory available \(os_proc_available_memory() >> 20) MB")
    self.platform = platform
    DispatchQueue.global(qos: .userInitiated).async {
      if !tsubasaInitial.isEmpty {
        self.switchTsubasaProxy(tag: tsubasaInitial)
      }
      var error: NSError?
      // libbox calls platform.openTun synchronously during start; openTun
      // applies network settings and only then returns the fd.
      if CoreStartSingBox(config, platform, platform, &error) {
        self.appendLog("sing-box started, memory available \(os_proc_available_memory() >> 20) MB")
        self.flushLog()
        self.startMemoryWatch()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) {
          self.selfCheck()
        }
        if let file = Shared.lastErrorFile {
          try? FileManager.default.removeItem(at: file)
        }
        completionHandler(nil)
      } else {
        if mitmStarted { CoreStopMitM() }
        completionHandler(self.problem(error?.localizedDescription ?? "sing-box start failed"))
      }
    }
  }

  // MARK: small things

  private func memoryLimit() -> Int {
    // Go heap soft limit. The jetsam budget (~50 MB) counts native
    // Swift/Foundation + Go heap + gVisor together; the old
    // available-4 handed Go nearly the whole budget before the
    // engine allocated anything, so total footprint sailed past
    // the limit under traffic. Leave ~14 MB native headroom and
    // cap at 32 (yamabiko's extension lives at 32-35 MB total).
    let left = Int(os_proc_available_memory()) >> 20
    return left == 0 ? 22 : max(min(left - 18, 24), 16)
  }

  private func stateDirectory() -> String {
    if let shared = Shared.sharedContainer {
      let dir = shared.appendingPathComponent("maovpn", isDirectory: true)
      try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      return dir.path
    }
    guard
      let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
    else { return NSTemporaryDirectory() }
    let dir = base.appendingPathComponent("maovpn", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir.path
  }

  func problem(_ text: String) -> NSError {
    log.error("\(text, privacy: .public)")
    appendLog("ERROR: \(text)")
    flushLog()
    if let file = Shared.lastErrorFile {
      try? text.write(to: file, atomically: true, encoding: .utf8)
    }
    return NSError(domain: "maovpn", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
  }
}

/// Adapter settings the tsubasa core asks for (yamabiko TunnelSettings).
private struct Wanted: Decodable {
  let address: String
  let prefix: Int
  let mtu: Int
  let dns: [String]
  let outside: [String]
  let ipv6: Bool
  let address6: String?
  let prefix6: Int?
  let inside: [String]?
  let names: [String]?

  init?(json: String) {
    guard let data = json.data(using: .utf8),
      let wanted = try? JSONDecoder().decode(Wanted.self, from: data)
    else { return nil }
    self = wanted
  }
}

/// The adapter as the tsubasa core writes to it.
private final class Adapter: NSObject, CorePacketFlowProtocol {
  weak var flow: NEPacketTunnelFlow?
  var change: ((String) -> Void)?

  func changeSettings(_ settings: String?) {
    if let settings { change?(settings) }
  }

  func writePacket(_ packet: Data?) {
    guard let packet, !packet.isEmpty, let flow else { return }
    let copy = packet.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
    let family = (copy[copy.startIndex] >> 4) == 6 ? AF_INET6 : AF_INET
    flow.writePackets([copy], withProtocols: [NSNumber(value: family)])
  }
}

/// ctl_info / sockaddr_ctl layouts (Darwin sys/kern_control.h,
/// not imported into Swift; same definitions as SingBoxPlatform).
private struct MihomoCtlInfo {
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
                 CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar)
    = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
       0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
}

private struct MihomoSockaddrCtl {
  var sc_len: UInt8 = 0
  var sc_family: UInt8 = 0
  var ss_sysaddr: UInt16 = 0
  var sc_id: UInt32 = 0
  var sc_unit: UInt32 = 0
  var sc_reserved: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
}


// MARK: - Phase 1 Lazy MitM JavaScriptCore Runner

/// Executes matched http-request / http-response scripts lazily using JavaScriptCore.
/// Design constraints for the ~50 MB iOS NetworkExtension Jetsam budget:
/// - No JSContext is created until a script regex actually matches.
/// - Runs serialized on a single queue inside autoreleasepool, releasing the
///   JSContext immediately after each invocation so no JS heap lingers.
/// - Enforces a per-script timeout (clamped 1...10 s) via DispatchSemaphore.
private final class TunnelScriptRunner: NSObject, CoreMitMScriptRunnerProtocol {
  private let queue = DispatchQueue(label: "com.amorcupid.mao.script", qos: .utility)
  private let logger: (String) -> Void

  init(logger: @escaping (String) -> Void) {
    self.logger = logger
    super.init()
  }

  private var sharedDefaults: UserDefaults {
    UserDefaults(suiteName: Shared.appGroupID) ?? .standard
  }

  private static let maxHTTPBodyBytes = 524_288 // 512 KB cap for NE Jetsam safety
  private static let maxHTTPConcurrent = 2
  private static let maxHTTPRedirects = 5
  private static let httpRequestTimeout: TimeInterval = 8.0
  private static let minScriptAvailableMB = 12 // circuit breaker floor for ~50 MB NE cap
  private static let webPolyfillsJS = ###"""
(function(g){
if(typeof g.console==='undefined'){g.console={log:g.print||function(){},warn:g.print||function(){},error:g.print||function(){}};}
if(typeof g.TextEncoder==='undefined'){
  g.TextEncoder=function TextEncoder(){this.encoding='utf-8';};
  g.TextEncoder.prototype.encode=function(str){
    str=str==null?'':String(str);
    var out=[],i=0,len=str.length;
    while(i<len){
      var c=str.charCodeAt(i++);
      if(c<0x80){out.push(c);}
      else if(c<0x800){out.push(0xc0|(c>>6),0x80|(c&0x3f));}
      else if(c>=0xd800&&c<=0xdbff&&i<len){
        var c2=str.charCodeAt(i);
        if(c2>=0xdc00&&c2<=0xdfff){
          i++;
          var cp=0x10000+(((c&0x3ff)<<10)|(c2&0x3ff));
          out.push(0xf0|(cp>>18),0x80|((cp>>12)&0x3f),0x80|((cp>>6)&0x3f),0x80|(cp&0x3f));
        }else{out.push(0xef,0xbf,0xbd);}
      }else if(c>=0xd800&&c<=0xdfff){out.push(0xef,0xbf,0xbd);}
      else{out.push(0xe0|(c>>12),0x80|((c>>6)&0x3f),0x80|(c&0x3f));}
    }
    return new Uint8Array(out);
  };
}
if(typeof g.TextDecoder==='undefined'){
  g.TextDecoder=function TextDecoder(label,opts){
    this.encoding=(label?String(label):'utf-8').toLowerCase();
    opts=opts||{};
    this.ignoreBOM=!!opts.ignoreBOM;
    this.fatal=!!opts.fatal;
  };
  g.TextDecoder.prototype.decode=function(input){
    if(input==null)return '';
    var bytes;
    if(input instanceof Uint8Array){bytes=input;}
    else if(input instanceof ArrayBuffer){bytes=new Uint8Array(input);}
    else if(ArrayBuffer.isView&&ArrayBuffer.isView(input)){
      bytes=new Uint8Array(input.buffer,input.byteOffset,input.byteLength);
    }else{bytes=new Uint8Array(input);}
    var i=0,len=bytes.length,out='';
    if(!this.ignoreBOM&&len>=3&&bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf){i=3;}
    while(i<len){
      var b1=bytes[i++];
      if(b1<0x80){out+=String.fromCharCode(b1);}
      else if((b1&0xe0)===0xc0&&i<len){
        var b2=bytes[i++];
        if((b2&0xc0)!==0x80){if(this.fatal)throw new TypeError('Invalid UTF-8');out+='\ufffd';i--;continue;}
        var cp=((b1&0x1f)<<6)|(b2&0x3f);
        out+=cp<0x80?'\ufffd':String.fromCharCode(cp);
      }else if((b1&0xf0)===0xe0&&i+1<len){
        var b2=bytes[i++],b3=bytes[i++];
        if((b2&0xc0)!==0x80||(b3&0xc0)!==0x80){if(this.fatal)throw new TypeError('Invalid UTF-8');out+='\ufffd';continue;}
        var cp=((b1&0x0f)<<12)|((b2&0x3f)<<6)|(b3&0x3f);
        out+=(cp<0x800||(cp>=0xd800&&cp<=0xdfff))?'\ufffd':String.fromCharCode(cp);
      }else if((b1&0xf8)===0xf0&&i+2<len){
        var b2=bytes[i++],b3=bytes[i++],b4=bytes[i++];
        if((b2&0xc0)!==0x80||(b3&0xc0)!==0x80||(b4&0xc0)!==0x80){if(this.fatal)throw new TypeError('Invalid UTF-8');out+='\ufffd';continue;}
        var cp=((b1&0x07)<<18)|((b2&0x3f)<<12)|((b3&0x3f)<<6)|(b4&0x3f);
        if(cp<0x10000||cp>0x10ffff){out+='\ufffd';}
        else{cp-=0x10000;out+=String.fromCharCode(0xd800+(cp>>10),0xdc00+(cp&0x3ff));}
      }else{if(this.fatal)throw new TypeError('Invalid UTF-8');out+='\ufffd';}
    }
    return out;
  };
}
var B64='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
if(typeof g.btoa==='undefined'){
  g.btoa=function(str){
    str=String(str);var out='',i=0,len=str.length;
    while(i<len){
      var a=str.charCodeAt(i++)&0xff;
      var hasB=i<len,b=hasB?(str.charCodeAt(i++)&0xff):0;
      var hasC=i<len,c=hasC?(str.charCodeAt(i++)&0xff):0;
      var n=(a<<16)|(b<<8)|c;
      out+=B64.charAt((n>>18)&63)+B64.charAt((n>>12)&63)+(hasB?B64.charAt((n>>6)&63):'=')+(hasC?B64.charAt(n&63):'=');
    }
    return out;
  };
}
if(typeof g.atob==='undefined'){
  g.atob=function(input){
    var str=String(input).replace(/[\t\n\f\r ]+/g,'').replace(/=+$/,'');
    if(str.length%4===1)throw new Error('Invalid base64');
    var out='',bc=0,bs=0,buffer,idx=0;
    for(;idx<str.length;idx++){
      buffer=B64.indexOf(str.charAt(idx));
      if(buffer<0)throw new Error('Invalid base64');
      bs=bc%4?bs*64+buffer:buffer;
      if(bc++%4)out+=String.fromCharCode(255&bs>>((-2*bc)&6));
    }
    return out;
  };
}
if(typeof g.URLSearchParams==='undefined'){
  function USP(init){
    this._p=[];
    if(!init)return;
    if(typeof init==='string'){
      var s=init.charAt(0)==='?'?init.slice(1):init;
      if(s){
        var parts=s.split('&');
        for(var i=0;i<parts.length;i++){
          if(!parts[i])continue;
          var eq=parts[i].indexOf('=');
          var k=eq>=0?parts[i].slice(0,eq):parts[i];
          var v=eq>=0?parts[i].slice(eq+1):'';
          this._p.push([decodeURIComponent(k.replace(/\+/g,' ')),decodeURIComponent(v.replace(/\+/g,' '))]);
        }
      }
    }else if(Array.isArray(init)){
      for(var i=0;i<init.length;i++){if(init[i].length>=2)this._p.push([String(init[i][0]),String(init[i][1])]);}
    }else if(typeof init==='object'){
      for(var key in init){if(Object.prototype.hasOwnProperty.call(init,key))this._p.push([key,String(init[key])]);}
    }
  }
  USP.prototype.get=function(k){k=String(k);for(var i=0;i<this._p.length;i++)if(this._p[i][0]===k)return this._p[i][1];return null;};
  USP.prototype.has=function(k){return this.get(k)!==null;};
  USP.prototype.append=function(k,v){this._p.push([String(k),String(v)]);};
  USP.prototype.set=function(k,v){
    k=String(k);v=String(v);var found=false,out=[];
    for(var i=0;i<this._p.length;i++){
      if(this._p[i][0]===k){if(!found){out.push([k,v]);found=true;}}
      else out.push(this._p[i]);
    }
    if(!found)out.push([k,v]);
    this._p=out;
  };
  USP.prototype.delete=function(k){k=String(k);this._p=this._p.filter(function(e){return e[0]!==k;});};
  USP.prototype.entries=function(){return this._p.slice();};
  USP.prototype.forEach=function(cb,thisArg){for(var i=0;i<this._p.length;i++)cb.call(thisArg,this._p[i][1],this._p[i][0],this);};
  USP.prototype.toString=function(){
    var out=[];
    for(var i=0;i<this._p.length;i++)out.push(encodeURIComponent(this._p[i][0])+'='+encodeURIComponent(this._p[i][1]));
    return out.join('&');
  };
  g.URLSearchParams=USP;
}
if(typeof g.URL==='undefined'){
  g.URL=function URL(url,base){
    var s=String(url);
    if(base&&!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(s)){
      var b=new g.URL(base);
      if(s.charAt(0)==='/')s=b.origin+s;
      else{var bp=b.pathname;s=b.origin+bp.slice(0,bp.lastIndexOf('/')+1)+s;}
    }
    var m=s.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^\/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/);
    if(!m)throw new TypeError('Invalid URL: '+s);
    this.protocol=m[1].toLowerCase();
    var auth=m[2],at=auth.lastIndexOf('@');
    if(at>=0)auth=auth.slice(at+1);
    var host=auth,hostname=auth,port='';
    if(auth.charAt(0)==='['){
      var rb=auth.indexOf(']');
      if(rb>=0){hostname=auth.slice(0,rb+1);if(auth.charAt(rb+1)===':')port=auth.slice(rb+2);}
    }else{
      var ci=auth.lastIndexOf(':');
      if(ci>=0){hostname=auth.slice(0,ci);port=auth.slice(ci+1);}
    }
    this.hostname=hostname;this.port=port;this.host=host;
    this.origin=this.protocol+'//'+this.host;
    this.pathname=m[3]||'/';
    this.hash=m[5]||'';
    var sp=new g.URLSearchParams(m[4]||'');
    this.searchParams=sp;
    Object.defineProperty(this,'search',{
      enumerable:true,
      get:function(){var q=sp.toString();return q?'?'+q:'';},
      set:function(v){var ns=new g.URLSearchParams(v);sp._p=ns._p;}
    });
    Object.defineProperty(this,'href',{
      enumerable:true,
      get:function(){var q=sp.toString();return this.origin+this.pathname+(q?'?'+q:'')+this.hash;}
    });
  };
  g.URL.prototype.toString=function(){return this.href;};
}
})(this);
"""###

  private final class RedirectGuardDelegate: NSObject, URLSessionTaskDelegate {
    private let maxRedirects: Int
    private var counts: [Int: Int] = [:]
    private let lock = NSLock()
    init(maxRedirects: Int) { self.maxRedirects = maxRedirects }
    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
      lock.lock()
      let n = (counts[task.taskIdentifier] ?? 0) + 1
      counts[task.taskIdentifier] = n
      lock.unlock()
      if n > maxRedirects {
        completionHandler(nil)
      } else {
        var next = request
        next.setValue("1", forHTTPHeaderField: "X-Mao-Internal")
        completionHandler(next)
      }
    }
  }

  private static func makeHTTPSession() -> URLSession {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.timeoutIntervalForRequest = httpRequestTimeout
    cfg.timeoutIntervalForResource = httpRequestTimeout
    cfg.urlCache = nil
    cfg.httpCookieStorage = nil
    cfg.urlCache = nil
    cfg.httpCookieStorage = nil
    cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
    cfg.httpMaximumConnectionsPerHost = maxHTTPConcurrent
    let delegate = RedirectGuardDelegate(maxRedirects: maxHTTPRedirects)
    return URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
  }

  func runScript(_ payloadJSON: String?) -> String {
    guard let payloadJSON,
      let data = payloadJSON.data(using: .utf8),
      let payload = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      let code = payload["code"] as? String, !code.isEmpty
    else { return "" }

    let usesHTTP = code.contains("$httpClient")
    let baseTimeout = min(max((payload["timeout"] as? NSNumber)?.doubleValue ?? 5.0, 1.0), 10.0)
    let timeoutSec = usesHTTP ? min(max(baseTimeout, 12.0), 15.0) : baseTimeout
    let name = (payload["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "script"
    let availMB = Int(os_proc_available_memory()) >> 20
    if availMB > 0 && availMB < Self.minScriptAvailableMB {
      CoreTrimMemory()
      logger("[script: \(name)] skipped: low memory (\(availMB) MB free)")
      return ""
    }
    if code.utf8.count > 1_500_000 && availMB > 0 && availMB < 18 {
      CoreTrimMemory()
      logger("[script: \(name)] skipped: script too large (\(code.utf8.count) B) for \(availMB) MB free")
      return ""
    }
    let argument = payload["argument"] as? String ?? ""
    let requestDict = payload["request"] as? [String: Any] ?? [:]
    let responseDict = payload["response"] as? [String: Any]
    let phase = (payload["phase"] as? String) ?? ""

    let sem = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var resultJSON = ""
    var finished = false
    var activeHTTP = 0
    var nextTimerID = 1
    var timers: [Int: DispatchWorkItem] = [:]
    var httpSession: URLSession? = nil
    var retainedCtx: JSContext? = nil
    var retainedLogs: [String] = []
    var retainedOutput: [String: Any] = [:]

    func finishScript(logger: @escaping (String) -> Void) {
      let jsonOut: String
      lock.lock()
      if finished {
        lock.unlock()
        return
      }
      finished = true
      let logs = retainedLogs
      let outDict = retainedOutput
      retainedCtx = nil
      let sess = httpSession
      httpSession = nil
      let pendingTimers = Array(timers.values)
      timers.removeAll()
      lock.unlock()
      for item in pendingTimers { item.cancel() }
      sess?.invalidateAndCancel()
      if Int(os_proc_available_memory()) >> 20 < 16 {
        CoreTrimMemory()
      }
      if !logs.isEmpty {
        logger("[script:\(name)] " + logs.joined(separator: " | "))
      }
      if !outDict.isEmpty,
        let d = try? JSONSerialization.data(withJSONObject: outDict),
        let t = String(data: d, encoding: .utf8)
      {
        jsonOut = t
      } else {
        jsonOut = ""
      }
      lock.lock()
      resultJSON = jsonOut
      lock.unlock()
      sem.signal()
    }

    let logSink = self.logger
    let workQueue = self.queue
    let defaults = self.sharedDefaults

    workQueue.async {
      autoreleasepool {
        guard let ctx = JSContext() else {
          finishScript(logger: logSink)
          return
        }
        lock.lock()
        retainedCtx = ctx
        lock.unlock()

        ctx.exceptionHandler = { _, exc in
          if let msg = exc?.toString() {
            lock.lock()
            if retainedLogs.count < 16 { retainedLogs.append("err: \(msg)") }
            lock.unlock()
          }
        }

        let logFn: @convention(block) (JSValue?) -> Void = { val in
          guard let val, !val.isUndefined else { return }
          lock.lock()
          if retainedLogs.count < 16 {
            retainedLogs.append(String((val.toString() ?? "").prefix(240)))
          }
          lock.unlock()
        }
        ctx.setObject(logFn, forKeyedSubscript: "print" as NSString)
        ctx.evaluateScript("var console = {log: print, warn: print, error: print};")
        ctx.evaluateScript(Self.webPolyfillsJS)

        let setTimeoutFn: @convention(block) (JSValue?, JSValue?) -> Int = { fn, msVal in
          guard let fn, !fn.isUndefined, !fn.isNull else { return 0 }
          let delayMs = max((msVal?.toDouble()).flatMap { $0.isFinite ? $0 : 0 } ?? 0, 0)
          let clampedSec = min(delayMs / 1000.0, timeoutSec)
          lock.lock()
          if finished {
            lock.unlock()
            return 0
          }
          let tid = nextTimerID
          nextTimerID += 1
          let work = DispatchWorkItem {
            autoreleasepool {
              lock.lock()
              timers.removeValue(forKey: tid)
              let alive = !finished
              lock.unlock()
              if alive {
                fn.call(withArguments: [])
              }
            }
          }
          timers[tid] = work
          lock.unlock()
          workQueue.asyncAfter(deadline: .now() + clampedSec, execute: work)
          return tid
        }
        let clearTimeoutFn: @convention(block) (Int) -> Void = { tid in
          lock.lock()
          let item = timers.removeValue(forKey: tid)
          lock.unlock()
          item?.cancel()
        }
        ctx.setObject(setTimeoutFn, forKeyedSubscript: "setTimeout" as NSString)
        ctx.setObject(clearTimeoutFn, forKeyedSubscript: "clearTimeout" as NSString)

        let readFn: @convention(block) (String) -> String? = { key in
          defaults.string(forKey: "script.store.\(key)")
        }
        let writeFn: @convention(block) (String, String) -> Bool = { value, key in
          defaults.set(value, forKey: "script.store.\(key)")
          return true
        }
        ctx.setObject(["read": readFn, "write": writeFn],
                      forKeyedSubscript: "$persistentStore" as NSString)

        // Minimal compatibility stubs so BoxJs / Sub-Store / Script Hub don't crash.
        let notifyFn: @convention(block) (String?, String?, String?) -> Void = { title, sub, body in
          let parts = [title, sub, body].compactMap { $0 }.filter { !$0.isEmpty }
          if !parts.isEmpty {
            lock.lock()
            if retainedLogs.count < 16 {
              retainedLogs.append("notify: " + String(parts.joined(separator: " / ").prefix(200)))
            }
            lock.unlock()
          }
        }
        ctx.setObject(["post": notifyFn], forKeyedSubscript: "$notification" as NSString)
        ctx.setObject([
          "system": "iOS",
          "surge-build": "mao",
          "version": "1.0",
        ] as [String: Any], forKeyedSubscript: "$environment" as NSString)
        let emptyUtil: @convention(block) (String?) -> String = { _ in "" }
        ctx.setObject([
          "geoip": emptyUtil,
          "ipasn": emptyUtil,
          "ipaso": emptyUtil,
        ] as [String: Any], forKeyedSubscript: "$utils" as NSString)

        ctx.setObject(argument, forKeyedSubscript: "$argument" as NSString)
        ctx.setObject(requestDict, forKeyedSubscript: "$request" as NSString)
        if let responseDict {
          ctx.setObject(responseDict, forKeyedSubscript: "$response" as NSString)
        } else {
          ctx.setObject([:] as [String: Any], forKeyedSubscript: "$response" as NSString)
        }

        let doneFn: @convention(block) (JSValue?) -> Void = { value in
          var outDict: [String: Any] = [:]
          if let value, !value.isUndefined, !value.isNull, let dict = value.toDictionary() {
            if let abort = dict["abort"] as? Bool, abort {
              outDict["abort"] = true
            } else if let resp = dict["response"] as? [String: Any] {
              outDict["response"] = Self.sanitizeObject(resp)
            } else if phase == "http-request" {
              var reqOut: [String: Any] = [:]
              if let u = dict["url"] as? String { reqOut["url"] = u }
              if let h = dict["headers"] as? [String: Any] { reqOut["headers"] = Self.stringMap(h) }
              if let b = dict["body"] as? String { reqOut["body"] = b }
              if !reqOut.isEmpty { outDict["request"] = reqOut }
            } else {
              var respOut: [String: Any] = [:]
              if let st = Self.parseHTTPStatus(dict["status"]) { respOut["status"] = st }
              if let h = dict["headers"] as? [String: Any] { respOut["headers"] = Self.stringMap(h) }
              if let b = dict["body"] as? String { respOut["body"] = b }
              if !respOut.isEmpty { outDict["response"] = respOut }
            }
          }
          lock.lock()
          retainedOutput = outDict
          lock.unlock()
          finishScript(logger: logSink)
        }
        ctx.setObject(doneFn, forKeyedSubscript: "$done" as NSString)

        // $httpClient.{get,post,put,delete,head}(optionsOrUrl, callback)
        func performHTTP(method: String, optionsVal: JSValue?, callbackVal: JSValue?) {
          guard let callbackVal, !callbackVal.isUndefined, !callbackVal.isNull else { return }
          var urlStr = ""
          var headers: [String: String] = [:]
          var bodyData: Data? = nil
          var reqTimeout = Self.httpRequestTimeout

          if let optionsVal, optionsVal.isString {
            urlStr = optionsVal.toString() ?? ""
          } else if let dict = optionsVal?.toDictionary() {
            urlStr = (dict["url"] as? String) ?? ""
            if let h = dict["headers"] as? [String: Any] {
              headers = Self.stringMap(h)
            }
            if let b = dict["body"] as? String {
              bodyData = b.data(using: .utf8)
            } else if let b = dict["body"], JSONSerialization.isValidJSONObject(b) {
              bodyData = try? JSONSerialization.data(withJSONObject: b)
            }
            if let t = (dict["timeout"] as? NSNumber)?.doubleValue, t > 0 {
              reqTimeout = min(max(t, 1.0), Self.httpRequestTimeout)
            }
          }
          guard let url = URL(string: urlStr),
            let scheme = url.scheme?.lowercased(),
            scheme == "http" || scheme == "https"
          else {
            workQueue.async {
              lock.lock()
              let alive = !finished
              lock.unlock()
              if alive {
                callbackVal.call(withArguments: ["invalid url", NSNull(), NSNull()])
              }
            }
            return
          }

          lock.lock()
          if finished || activeHTTP >= Self.maxHTTPConcurrent {
            let reason = finished ? "script finished" : "too many concurrent requests"
            lock.unlock()
            if !finished {
              workQueue.async {
                lock.lock()
                let alive = !finished
                lock.unlock()
                if alive {
                  callbackVal.call(withArguments: [reason, NSNull(), NSNull()])
                }
              }
            }
            return
          }
          activeHTTP += 1
          let session: URLSession
          if let existing = httpSession {
            session = existing
          } else {
            let created = Self.makeHTTPSession()
            httpSession = created
            session = created
          }
          lock.unlock()

          var req = URLRequest(url: url, timeoutInterval: reqTimeout)
          req.httpMethod = method
          req.httpBody = bodyData
          for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
          }
          req.setValue("1", forHTTPHeaderField: "X-Mao-Internal")

          let cb = callbackVal
          let task = session.dataTask(with: req) { rawData, rawResp, reqErr in
            var errArg: Any = NSNull()
            var respArg: Any = NSNull()
            var dataArg: Any = NSNull()

            if let reqErr {
              errArg = reqErr.localizedDescription
            } else if let httpResp = rawResp as? HTTPURLResponse {
              var hdrs: [String: String] = [:]
              for (k, v) in httpResp.allHeaderFields {
                hdrs["\(k)"] = "\(v)"
              }
              let capped: Data
              if let rawData {
                capped = rawData.count > Self.maxHTTPBodyBytes
                  ? rawData.prefix(Self.maxHTTPBodyBytes)
                  : rawData
              } else {
                capped = Data()
              }
              let bodyStr = String(data: capped, encoding: .utf8)
                ?? String(decoding: capped, as: UTF8.self)
              respArg = [
                "status": httpResp.statusCode,
                "statusCode": httpResp.statusCode,
                "headers": hdrs,
                "body": bodyStr,
                "data": bodyStr,
              ] as [String: Any]
              dataArg = bodyStr
            }

            workQueue.async {
              autoreleasepool {
                lock.lock()
                activeHTTP = max(activeHTTP - 1, 0)
                let alive = !finished
                let remaining = activeHTTP
                lock.unlock()
                if alive {
                  cb.call(withArguments: [errArg, respArg, dataArg])
                  lock.lock()
                  let stillAlive = !finished
                  let nowRemaining = activeHTTP
                  lock.unlock()
                  if stillAlive && nowRemaining == 0 && remaining == 0 {
                    finishScript(logger: logSink)
                  }
                }
              }
            }
          }
          task.resume()
        }

        let httpGet: @convention(block) (JSValue?, JSValue?) -> Void = { o, c in performHTTP(method: "GET", optionsVal: o, callbackVal: c) }
        let httpPost: @convention(block) (JSValue?, JSValue?) -> Void = { o, c in performHTTP(method: "POST", optionsVal: o, callbackVal: c) }
        let httpPut: @convention(block) (JSValue?, JSValue?) -> Void = { o, c in performHTTP(method: "PUT", optionsVal: o, callbackVal: c) }
        let httpDelete: @convention(block) (JSValue?, JSValue?) -> Void = { o, c in performHTTP(method: "DELETE", optionsVal: o, callbackVal: c) }
        let httpHead: @convention(block) (JSValue?, JSValue?) -> Void = { o, c in performHTTP(method: "HEAD", optionsVal: o, callbackVal: c) }
        ctx.setObject([
          "get": httpGet,
          "post": httpPost,
          "put": httpPut,
          "delete": httpDelete,
          "head": httpHead,
        ] as [String: Any], forKeyedSubscript: "$httpClient" as NSString)

        ctx.evaluateScript(code)

        lock.lock()
        let alreadyDone = finished
        let pendingHTTP = activeHTTP
        let pendingTimerCount = timers.count
        lock.unlock()
        if !alreadyDone && pendingHTTP == 0 && pendingTimerCount == 0 {
          finishScript(logger: logSink)
        }
      }
    }

    if sem.wait(timeout: .now() + timeoutSec) == .timedOut {
      finishScript(logger: logSink)
      logSink("[script:\(name)] timeout after \(Int(timeoutSec))s")
    }
    lock.lock()
    let out = resultJSON
    lock.unlock()
    return out
  }

  private static func stringMap(_ raw: [String: Any]) -> [String: String] {
    var out: [String: String] = [:]
    for (k, v) in raw { out[k] = "\(v)" }
    return out
  }

  private static func parseHTTPStatus(_ raw: Any?) -> Int? {
    if let n = raw as? NSNumber { return n.intValue }
    if let s = raw as? String {
      for part in s.split(separator: " ") {
        if let code = Int(part), (100...599).contains(code) { return code }
      }
    }
    return nil
  }

  private static func sanitizeObject(_ dict: [String: Any]) -> [String: Any] {
    var out: [String: Any] = [:]
    if let st = parseHTTPStatus(dict["status"]) { out["status"] = st }
    if let h = dict["headers"] as? [String: Any] { out["headers"] = stringMap(h) }
    if let b = dict["body"] as? String { out["body"] = b }
    return out
  }
}
