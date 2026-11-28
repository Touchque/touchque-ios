// swift-tools-version:5.9
//
// Touchque Mobile SDK for iOS: your own app becomes the approver of your
// users (white-label), with the same end-to-end encrypted, Secure Enclave
// signed approvals as the Touchque app.
//
//   Touchque    headless core: enrollment, push hand-off, requests, approve/reject,
//               Second Thought, offline codes
//   TouchqueUI  drop-in SwiftUI approval screens in your brand
//   TouchqueBridge  one string-keyed API for cross-platform wrappers
//               (React Native, Flutter); apps written in Swift don't need it
import PackageDescription

let package = Package(
    name: "Touchque",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "Touchque", targets: ["Touchque"]),
        .library(name: "TouchqueUI", targets: ["TouchqueUI"]),
        .library(name: "TouchqueBridge", targets: ["TouchqueBridge"]),
    ],
    targets: [
        .target(name: "Touchque", path: "Sources/Touchque", resources: [.copy("PrivacyInfo.xcprivacy")]),
        .target(name: "TouchqueUI", dependencies: ["Touchque"], path: "Sources/TouchqueUI"),
        .target(name: "TouchqueBridge", dependencies: ["Touchque", "TouchqueUI"], path: "Sources/TouchqueBridge"),
        .testTarget(name: "TouchqueTests", dependencies: ["Touchque"], path: "Tests/TouchqueTests"),
        .testTarget(name: "TouchqueBridgeTests", dependencies: ["Touchque", "TouchqueBridge"], path: "Tests/TouchqueBridgeTests"),
    ]
)
