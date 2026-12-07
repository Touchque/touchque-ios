# Touchque Mobile SDK for iOS through CocoaPods (React Native, Flutter and
# CocoaPods apps). Swift Package Manager is the main route; the products are
# the same: Core = Touchque, UI = TouchqueUI, Bridge = TouchqueBridge, built
# here as one module, Touchque.
#
#   pod 'Touchque', :git => 'https://github.com/Touchque/touchque-ios.git', :tag => '1.0.0'
Pod::Spec.new do |s|
  s.name = 'Touchque'
  s.version = '1.0.0'
  s.summary = 'Your own app approves for your users: end-to-end encrypted, Secure Enclave signed approvals.'
  s.description = <<~DESC
    Touchque Mobile SDK: your app becomes the approver of your users (white-label).
    Requests your backend sends (sign-ins, payments, a new delivery address, an AI
    agent's request) reach the app end-to-end encrypted; the user approves with
    Face ID and the Secure Enclave signs exactly what was shown. Number matching,
    Vishing Shield, Second Thought, offline codes and drop-in SwiftUI screens.
  DESC
  s.homepage = 'https://touchque.com'
  s.documentation_url = 'https://support.touchque.com/docs'
  s.license = { :type => 'MIT', :file => 'LICENSE' }
  s.author = { 'Touchque' => 'developer@touchque.com' }
  s.source = { :git => 'https://github.com/Touchque/touchque-ios.git', :tag => s.version.to_s }
  s.ios.deployment_target = '16.0'
  s.swift_versions = ['5.9']
  s.pod_target_xcconfig = { 'SWIFT_ACTIVE_COMPILATION_CONDITIONS' => '$(inherited) TOUCHQUE_COCOAPODS' }
  s.default_subspecs = 'Core', 'UI'

  s.subspec 'Core' do |core|
    core.source_files = 'Sources/Touchque/**/*.swift'
    core.frameworks = 'CallKit', 'CryptoKit', 'DeviceCheck', 'LocalAuthentication', 'Security', 'UIKit'
    # UserDefaults (CA92.1: the SDK's own state) and the boot-session clock (35F9.1: time anchor for offline codes).
    core.resource_bundles = { 'Touchque_privacy' => ['Sources/Touchque/PrivacyInfo.xcprivacy'] }
  end

  s.subspec 'UI' do |ui|
    ui.source_files = 'Sources/TouchqueUI/**/*.swift'
    ui.frameworks = 'SwiftUI'
    ui.dependency 'Touchque/Core'
  end

  s.subspec 'Bridge' do |bridge|
    bridge.source_files = 'Sources/TouchqueBridge/**/*.swift'
    bridge.dependency 'Touchque/UI'
  end
end
