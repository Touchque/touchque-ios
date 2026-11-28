//
//  Offline.swift
//  Touchque
//
//  Offline approval codes, for when the phone has no connection (test
//  vectors: fixtures/offline-sign-vectors.json):
//
//  - Time-based code: K = HKDF(ECDH(this phone's Secure Enclave key, Touchque's
//    KEM key), "touchque-offline-v1", "{deviceId}|{kid}"); the 7-character code
//    is HMAC(K, "touchque-offline-totp:v1\n{iid}\n{user}\n{step}") on a 30 s step
//    of Touchque's clock (TQTimeAnchor), so moving the phone's clock does not
//    move the code. Low assurance: the server never accepts it for critical actions.
//  - Offline QR (TQ2): the other screen shows a challenge encrypted to this
//    phone (keys derived from the deviceSecret); the code covers the challenge,
//    its details and, with number matching, the number the user picked.
//

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

struct OfflineSignConfig: Codable, Equatable {
    let kid: String
    let serverKemPublic: String
    let serverSigPublic: String
}

struct OfflineChallengeBody: Decodable, Equatable, Sendable {
    struct Detail: Decodable, Equatable, Sendable { let label: String; let value: String }
    struct Context: Decodable, Equatable, Sendable { let loc: String?; let dev: String?; let ip: String? }
    let v: Int
    let cid: String
    let kid: String
    let iid: String
    let aud: String
    let usr: String
    let type: String
    let tn: String
    let crit: Bool
    let det: [Detail]
    let ctx: Context
    let n: String
    let iat: Int
    let exp: Int
    let nm: [String]?
}

/// Server-anchored time: the Date header of every Touchque response with the
/// monotonic clock at that moment (it survives sleep, can't be set in
/// Settings, resets at reboot — checked with the boot session id).
final class TQTimeAnchor: Sendable {
    static let shared = TQTimeAnchor()
    private struct Anchor: Codable { let serverEpochMs: Double; let monotonicNs: UInt64; let bootSession: String }
    private let key = "com.touchque.sdk.time_anchor"
    private let lock = NSLock()

    static func monotonicNs() -> UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }

    static func bootSession() -> String? {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else { return nil }
        let value = String(cString: buffer)
        return value.isEmpty ? nil : value
    }

    private static let httpDate: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "GMT")
        f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        return f
    }()

    func record(httpDate value: String?) {
        guard let value, let date = Self.httpDate.date(from: value), let boot = Self.bootSession() else { return }
        let anchor = Anchor(serverEpochMs: date.timeIntervalSince1970 * 1000, monotonicNs: Self.monotonicNs(), bootSession: boot)
        guard let data = try? JSONEncoder().encode(anchor) else { return }
        lock.lock(); defer { lock.unlock() }
        UserDefaults.standard.set(data, forKey: key)
    }

    func now(wallClock: Date = Date()) -> (date: Date, anchored: Bool) {
        lock.lock()
        let data = UserDefaults.standard.data(forKey: key)
        lock.unlock()
        let mono = Self.monotonicNs()
        guard let data, let anchor = try? JSONDecoder().decode(Anchor.self, from: data),
              let boot = Self.bootSession(), boot == anchor.bootSession, mono >= anchor.monotonicNs else {
            return (wallClock, false)
        }
        return (Date(timeIntervalSince1970: (anchor.serverEpochMs + Double(mono - anchor.monotonicNs) / 1_000_000) / 1000), true)
    }
}

protocol TQKeyAgreementKey {
    var publicKey: P256.KeyAgreement.PublicKey { get }
    func sharedSecretFromKeyAgreement(with publicKeyShare: P256.KeyAgreement.PublicKey) throws -> SharedSecret
}
extension SecureEnclave.P256.KeyAgreement.PrivateKey: TQKeyAgreementKey {}
extension P256.KeyAgreement.PrivateKey: TQKeyAgreementKey {}

final class TQOffline {
    static let codeLength = 7
    static let stepSeconds = 30
    private static let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
    private let keychain: TQKeychain

    init(keychain: TQKeychain) {
        self.keychain = keychain
    }

    var config: OfflineSignConfig? {
        get { keychain[.offlineConfig].flatMap { try? JSONDecoder().decode(OfflineSignConfig.self, from: Data($0.utf8)) } }
        set { keychain[.offlineConfig] = newValue.flatMap { try? JSONEncoder().encode($0) }.flatMap { String(data: $0, encoding: .utf8) } }
    }

    /// The offline key's public half (created on first use), base64 X9.63.
    func publicKey() throws -> String {
        try loadOrCreate(context: nil).publicKey.x963Representation.base64EncodedString()
    }

    /// Throws `.offline(.notReady)` when Touchque's offline key has not reached
    /// this phone yet, or this phone's offline key cannot be used (no Secure
    /// Enclave, or the key was invalidated).
    func deriveK(deviceId: String, context: LAContext?) throws -> SymmetricKey {
        guard let config, let kemData = Data(base64Encoded: config.serverKemPublic),
              let kem = try? P256.KeyAgreement.PublicKey(x963Representation: kemData) else {
            throw TouchqueError.offline(.notReady)
        }
        let shared: SharedSecret
        do { shared = try loadOrCreate(context: context).sharedSecretFromKeyAgreement(with: kem) } catch {
            throw TouchqueError.offline(.notReady)
        }
        return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("touchque-offline-v1".utf8),
                                               sharedInfo: Data("\(deviceId)|\(config.kid)".utf8), outputByteCount: 32)
    }

    static func totpMessage(iid: String, usr: String, step: Int, anchored: Bool) -> String {
        [anchored ? "touchque-offline-totp:v1" : "touchque-offline-totp:v1-unanchored", iid, usr.lowercased(), String(step)].joined(separator: "\n")
    }

    static func codeMessage(_ c: OfflineChallengeBody, pick: String?) -> String {
        let details = c.det.map { TouchqueRequest.Detail(label: $0.label, value: $0.value) }
        var lines = ["touchque-offline:v1", c.cid, c.iid, c.type, c.n, String(c.exp), TQCrypto.detailsDigest(details)]
        if let pick, !pick.isEmpty { lines.append("nm:\(pick)") }
        return lines.joined(separator: "\n")
    }

    static func code(key: SymmetricKey, message: String) -> String {
        let bytes = [UInt8](Data(HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: key)))
        var out = ""
        for i in 0..<codeLength {
            let bitOffset = i * 5
            let byteIndex = bitOffset >> 3
            let shift = 16 - (bitOffset & 7) - 5
            let window = (Int(bytes[byteIndex]) << 8) | Int(bytes[byteIndex + 1])
            out.append(alphabet[(window >> shift) & 31])
        }
        return out
    }

    /// Opens a "TQ2.<kid>.<data>" QR with this account's key. No Face ID needed to read it.
    func open(qr: String, integrationId: String, externalUsername: String) throws -> OfflineChallengeBody {
        guard let config else { throw TouchqueError.offline(.notReady) }
        guard let secret = keychain[.deviceSecret] else { throw TouchqueError.notEnrolled }
        return try Self.open(qr: qr, kid: config.kid, deviceSecret: secret, integrationId: integrationId, externalUsername: externalUsername)
    }

    /// Every failure is one `TouchqueOfflineFailure`: not a TQ2 code, damaged, or
    /// an unsupported body → `.qrInvalid`; made for Touchque keys other than this
    /// phone's → `.keysRenewed`; sealed for another phone or account, or naming
    /// one → `.notForThisPhone`.
    static func open(qr: String, kid: String, deviceSecret secret: String, integrationId: String, externalUsername: String) throws -> OfflineChallengeBody {
        let parts = qr.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == "TQ2", !parts[1].isEmpty, !parts[2].isEmpty else { throw TouchqueError.offline(.qrInvalid) }
        guard parts[1] == kid else { throw TouchqueError.offline(.keysRenewed) }
        guard let raw = Data(base64URLEncoded: parts[2]), raw.count >= 30,
              let nonce = try? AES.GCM.Nonce(data: raw.prefix(12)),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: raw.dropFirst(12).dropLast(16), tag: raw.suffix(16)) else {
            throw TouchqueError.offline(.qrInvalid)
        }
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: Data(secret.utf8)), salt: Data("touchque-offline-qr-v2".utf8),
                                         info: Data("aes-256-gcm|\(integrationId)|\(externalUsername.lowercased())".utf8), outputByteCount: 32)
        // Sealed with another phone's secret or for another account: it does not open here.
        guard let plain = try? AES.GCM.open(box, using: key, authenticating: Data("TQ2|\(parts[1])".utf8)) else {
            throw TouchqueError.offline(.notForThisPhone)
        }
        guard let body = try? JSONDecoder().decode(OfflineChallengeBody.self, from: plain), body.v == 2, body.kid == parts[1] else {
            throw TouchqueError.offline(.qrInvalid)
        }
        guard body.iid == integrationId, body.usr.lowercased() == externalUsername.lowercased() else {
            throw TouchqueError.offline(.notForThisPhone)
        }
        return body
    }

    /// Secure Enclave key agreement key (user presence to use); a software key on the simulator.
    private func loadOrCreate(context: LAContext?) throws -> any TQKeyAgreementKey {
        #if targetEnvironment(simulator)
        if let stored = keychain[.offlineKey], stored.hasPrefix("sw:"), let raw = Data(base64Encoded: String(stored.dropFirst(3))),
           let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: raw) { return key }
        let key = P256.KeyAgreement.PrivateKey()
        keychain[.offlineKey] = "sw:" + key.rawRepresentation.base64EncodedString()
        return key
        #else
        guard SecureEnclave.isAvailable else { throw TouchqueError.hardwareKeyUnavailable }
        if let stored = keychain[.offlineKey], let data = Data(base64Encoded: stored) {
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data, authenticationContext: context)
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], &error) else {
            throw TouchqueError.hardwareKeyUnavailable
        }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access, authenticationContext: context)
        keychain[.offlineKey] = key.dataRepresentation.base64EncodedString()
        return key
        #endif
    }
}

/// Approvals given during a call, waiting for "Was this you?" (Second
/// Thought). Not secret (request id, title, brand), kept in UserDefaults so
/// the question survives the app being suspended or killed.
final class TQSecondThought {
    static let reminderDelay: TimeInterval = 600
    static let maxAge: TimeInterval = 12 * 3600
    private let key = "com.touchque.sdk.pending_reconfirmations"

    var all: [TouchqueReconfirmation] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let list = try? JSONDecoder().decode([TouchqueReconfirmation].self, from: data) else { return [] }
        let fresh = list.filter { Date().timeIntervalSince($0.approvedAt) < Self.maxAge }
        if fresh.count != list.count { save(fresh) }
        return fresh.sorted { $0.approvedAt < $1.approvedAt }
    }

    func add(_ item: TouchqueReconfirmation) { save(all.filter { $0.requestId != item.requestId } + [item]) }
    func remove(_ requestId: String) { save(all.filter { $0.requestId != requestId }) }
    func clear() { UserDefaults.standard.removeObject(forKey: key) }

    /// Due when no call is going on and (a call ended after the approval, or 10 minutes passed).
    static func isDue(_ item: TouchqueReconfirmation, now: Date, callActive: Bool, lastCallEndedAt: Date?) -> Bool {
        guard !callActive else { return false }
        if now.timeIntervalSince(item.approvedAt) >= reminderDelay { return true }
        if let ended = lastCallEndedAt, ended >= item.approvedAt { return true }
        return false
    }

    private func save(_ list: [TouchqueReconfirmation]) {
        if let data = try? JSONEncoder().encode(list) { UserDefaults.standard.set(data, forKey: key) }
    }
}

/// A code typed back (e.g. an SMS code) sealed to the requester's one-time
/// P-256 key: ECDH → HKDF-SHA256 (salt: request id, info
/// "touchque-code-reply-v1") → AES-256-GCM (AAD "touchque-code-reply:<id>").
/// Touchque only carries the ciphertext.
enum TQCodeReply {
    static func clean(_ typed: String, spec: TouchqueRequest.CodeReply) -> String? {
        let code = typed.filter { $0 != " " && $0 != "-" }
        guard code.count >= spec.minLength, code.count <= spec.maxLength,
              code.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        return code
    }

    static func seal(code: String, to spec: TouchqueRequest.CodeReply, requestId: String) throws -> String {
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: spec.key)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let key = try ephemeral.sharedSecretFromKeyAgreement(with: peer).hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data(requestId.utf8), sharedInfo: Data("touchque-code-reply-v1".utf8), outputByteCount: 32
        )
        let box = try AES.GCM.seal(Data(code.utf8), using: key, authenticating: Data("touchque-code-reply:\(requestId)".utf8))
        guard let combined = box.combined else { throw TouchqueError.invalidCode }
        return "v1.\(ephemeral.publicKey.x963Representation.base64URLEncoded).\(combined.base64URLEncoded)"
    }
}
