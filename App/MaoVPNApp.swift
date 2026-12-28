import SwiftUI

@main
struct MaoVPNApp: App {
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
