//
//  DemoShopApp.swift
//  Demo Shop — a neutral store/account app showing the Touchque Mobile SDK:
//  the shop's own app approves the customer's sensitive actions (a new
//  delivery address, a payment started on the website) with Face ID, in the
//  shop's brand. The customer never installs another app.
//
//  It needs the shop's backend (Example/backend/server.mjs) running with an
//  API key of a separate test workspace, and its URL in the build setting
//  DEMO_BACKEND_URL. See Example/README.md.
//

import SwiftUI
import Touchque
import TouchqueUI
import UserNotifications

@main
struct DemoShopApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var shop = ShopModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(shop)
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let reason: @MainActor @Sendable (TouchqueRequest) -> String = { "Approve in Demo Shop: \($0.title)" }
        do {
            try Touchque.shared.configure(TouchqueConfiguration(baseURL: Settings.touchqueURL, authenticationReason: reason))
        } catch {
            // Only a baseURL that is not https is refused (plain http works only for
            // localhost, 127.0.0.1, ::1 and 10.0.2.2 in a debug build): -touchqueURL.
            print("Demo Shop: \(error.localizedDescription) Using the SDK's default instead.")
            try? Touchque.shared.configure(TouchqueConfiguration(authenticationReason: reason))
        }
        UNUserNotificationCenter.current().delegate = self
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            if granted { DispatchQueue.main.async { application.registerForRemoteNotifications() } }
        }
        return true
    }

    // The shop's own APNs token: Touchque pushes to it with the shop's APNs key,
    // or passes it back in the MOBILE_PUSH webhook.
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in Touchque.shared.setPushToken(deviceToken) }
    }

    // A push in the foreground: Touchque's opens the approval at once (no banner).
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        let info = notification.request.content.userInfo
        if Touchque.isTouchquePush(info) {
            await MainActor.run { _ = Touchque.shared.handlePush(info) }
            return []
        }
        return [.banner, .sound]
    }

    // The user tapped a push.
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        await MainActor.run { _ = Touchque.shared.handlePush(info) }
    }
}

/// Where the example's servers are.
/// - The shop's backend: the build setting DEMO_BACKEND_URL (Info.plist's `DemoBackendURL`).
/// - Touchque: the SDK's default, https://api.touchque.com.
/// A debug build also takes the launch arguments `-demoBackend <url>` and
/// `-touchqueURL <url>` (Product → Scheme → Edit Scheme → Arguments).
enum Settings {
    /// The value the project ships with: replace it with your backend's URL.
    static let placeholderBackend = "https://demo-backend.example.com"

    static var backendURL: URL? {
        #if DEBUG
        if let url = argument("-demoBackend").flatMap(URL.init(string:)) { return url }
        #endif
        guard let text = Bundle.main.object(forInfoDictionaryKey: "DemoBackendURL") as? String,
              !text.isEmpty, text != placeholderBackend else { return nil }
        return URL(string: text)
    }

    static var touchqueURL: URL {
        #if DEBUG
        if let url = argument("-touchqueURL").flatMap(URL.init(string:)) { return url }
        #endif
        return TouchqueConfiguration().baseURL
    }

    #if DEBUG
    private static func argument(_ name: String) -> String? {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
        return args[i + 1]
    }
    #endif
}
