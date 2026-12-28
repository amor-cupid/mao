import SwiftUI

@main
struct MaoVPNApp: App {
  init() {
    // Bounded caches: icons/subscriptions must not grow the
    // app footprint without limit.
    URLCache.shared = URLCache(
      memoryCapacity: 4 * 1024 * 1024,
      diskCapacity: 16 * 1024 * 1024)
  }
  var body: some Scene {
    WindowGroup {
      ContentView()
        // Unified typography: system font, semantic sizes,
        // comfortable line spacing everywhere; editors opt
        // into monospaced locally.
        .font(.system(.body, design: .default))
        .lineSpacing(3)
        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
    }
  }
}
