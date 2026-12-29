import SwiftUI
import UIKit

@main
struct MaoVPNApp: App {
  init() {
    // Bounded caches: icons/subscriptions must not grow the
    // app footprint without limit.
    // Surge/Stash type hierarchy: bold large titles, semibold
    // inline titles, regular body, gray footnotes (swept below).
    let nav = UINavigationBarAppearance()
    nav.configureWithDefaultBackground()
    nav.largeTitleTextAttributes = [
      .font: UIFont.systemFont(ofSize: 34, weight: .bold)]
    nav.titleTextAttributes = [
      .font: UIFont.systemFont(ofSize: 17, weight: .semibold)]
    UINavigationBar.appearance().standardAppearance = nav
    UINavigationBar.appearance().scrollEdgeAppearance = nav
    UINavigationBar.appearance().compactAppearance = nav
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
