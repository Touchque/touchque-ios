//
//  Keys.swift
//  Touchque
//
//  Where the SDK keeps its secrets: the Keychain (this device only, never in
//  a backup) and the Secure Enclave. Items live under their own Keychain
//  service, apart from anything else in your app.
//

import CryptoKit
import DeviceCheck
import Foundation
import LocalAuthentication
import Security

final class TQKeychain: Sendable {
    private let service: String
    private let accessGroup: String?

    init(service: String, accessGroup: String?) {
        self.service = service
        self.accessGroup = accessGroup
        wipeAfterReinstall()
    }

    enum Key: String, CaseIterable {
        case deviceId = "device_id"
        case deviceSecret = "device_secret"
        case enrollment
        case hardwareKey = "hardware_key"
        case offlineKey = "offline_key"
        case offlineConfig = "offline_config"
        /// The bundle id of the app that enrolled (see `wipeAfterReinstall`).
        case owner
    }

    subscript(key: Key) -> String? {
        get { read(key.rawValue) }
        set {
            if let newValue { save(key.rawValue, newValue) } else { delete(key.rawValue) }
        }
    }

    func clearAll() {
        Key.allCases.forEach { delete($0.rawValue) }
    }

    /// Keychain items outlive an uninstall; a reinstalled app must start fresh
    /// (its old device was never unenrolled, but its keys are useless now).
    private func wipeAfterReinstall() {
        let marker = "\(service).installed"
        if !UserDefaults.standard.bool(forKey: marker) {
            if Self.wipesAfterReinstall(accessGroup: accessGroup, owner: read(Key.owner.rawValue), app: Bundle.main.bundleIdentifier) { clearAll() }
            UserDefaults.standard.set(true, forKey: marker)
        }
    }

    /// The marker lives in this process's own UserDefaults. With a shared access
    /// group an app extension or a sibling app has none on its first run: only
    /// the app that enrolled erases the enrollment it finds.
    static func wipesAfterReinstall(accessGroup: String?, owner: String?, app: String?) -> Bool {
        accessGroup == nil || owner == nil || owner == app
    }

    private func base() -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    private func save(_ account: String, _ value: String) {
        delete(account)
        var q = base()
        q[kSecAttrAccount as String] = account
        q[kSecValueData as String] = Data(value.utf8)
        // After first unlock: a push may wake the app while the phone is locked.
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }

    private func read(_ account: String) -> String? {
        var q = base()
        q[kSecAttrAccount as String] = account
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func delete(_ account: String) {
        var q = base()
        q[kSecAttrAccount as String] = account
        SecItemDelete(q as CFDictionary)
    }
}

/// The P-256 approval key in the Secure Enclave. It signs only after Face ID /
/// Touch ID / passcode; the approval flow hands it the LAContext it just
/// evaluated, so there is no second prompt. No Secure Enclave (simulator):
/// `isAvailable` is false and approvals use the deviceSecret proof instead.
final class TQHardwareKey {
    private let keychain: TQKeychain

    init(keychain: TQKeychain) {
        self.keychain = keychain
    }

    var isAvailable: Bool { SecureEnclave.isAvailable }
    var exists: Bool { keychain[.hardwareKey] != nil }

    /// Creates the key (no prompt: only signing needs the user) and returns its public half, base64 X9.63.
    func createPublicKey() throws -> String {
        keychain[.hardwareKey] = nil
        return try loadOrCreate(context: nil).publicKey.x963Representation.base64EncodedString()
    }

    func sign(_ message: String, context: LAContext) -> String? {
        guard isAvailable, exists, let key = try? loadOrCreate(context: context),
              let signature = try? key.signature(for: Data(message.utf8)) else { return nil }
        return signature.derRepresentation.base64EncodedString()
    }

    /// The key is gone for good when the passcode was removed: it can never sign again.
    var isInvalidated: Bool {
        guard isAvailable, let stored = keychain[.hardwareKey], let data = Data(base64Encoded: stored) else { return false }
        do {
            _ = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
            return false
        } catch {
            return true
        }
    }

    private func loadOrCreate(context: LAContext?) throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let stored = keychain[.hardwareKey], let data = Data(base64Encoded: stored) {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: context)
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], &error
        ) else { throw TouchqueError.hardwareKeyUnavailable }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
        keychain[.hardwareKey] = key.dataRepresentation.base64EncodedString()
        return key
    }
}

/// Apple App Attest: proves to Touchque that the key being enrolled was
/// created by your genuine app on a genuine Apple device. Needs the App
/// Attest capability on your app and your TEAMID.bundle.id in the workspace's
/// Mobile SDK settings; without either, enrollment simply goes unattested.
enum TQAppAttest {
    static func attest(clientData: String) async -> [String: Any]? {
        let service = DCAppAttestService.shared
        guard service.isSupported else { return nil }
        do {
            let keyId = try await service.generateKey()
            let hash = Data(SHA256.hash(data: Data(clientData.utf8)))
            let object = try await service.attestKey(keyId, clientDataHash: hash)
            return ["platform": "ios", "keyId": keyId, "attestationObject": object.base64EncodedString()]
        } catch {
            return nil
        }
    }
}

/// Face ID / Touch ID, falling back to the passcode.
enum TQBiometrics {
    static func authenticate(reason: String) async -> LAContext? {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else { return nil }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) ? context : nil
        } catch {
            return nil
        }
    }
}
