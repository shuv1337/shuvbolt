import UIKit

/// The Home Screen quick actions (long-press the icon), declared in the
/// Info.plist's `UIApplicationShortcutItems`. Each becomes a `SystemAction`.
enum QuickAction {
    static func action(for item: UIApplicationShortcutItem) -> SystemAction? {
        switch item.type {
        case "dev.shuv.shuvbolt.ios.search": .search
        case "dev.shuv.shuvbolt.ios.new-item": .newItem
        case "dev.shuv.shuvbolt.ios.generate": .generator
        case "dev.shuv.shuvbolt.ios.lock": .lock
        default: nil
        }
    }

    @MainActor
    static func handle(_ item: UIApplicationShortcutItem) -> Bool {
        guard let action = action(for: item) else { return false }
        SystemActionInbox.deliver(action)
        return true
    }
}

/// Receives quick actions: from a cold launch (`connectionOptions`) or a
/// running app. SwiftUI still owns the window.
final class QuickActionSceneDelegate: NSObject, UIWindowSceneDelegate {
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        if let item = connectionOptions.shortcutItem { _ = QuickAction.handle(item) }
    }

    func windowScene(
        _ windowScene: UIWindowScene, performActionFor shortcutItem: UIApplicationShortcutItem,
        completionHandler: @escaping (Bool) -> Void
    ) {
        completionHandler(QuickAction.handle(shortcutItem))
    }
}
