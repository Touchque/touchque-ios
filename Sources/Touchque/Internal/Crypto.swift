//
//  Crypto.swift
//  Touchque
//
//  The signatures and the end-to-end socket encryption the Touchque server
//  expects, byte for byte the same as the Touchque app:
//
//  - HTTP device signature: HMAC(deviceSecret, "{deviceId}.{ts}.{nonce}.{sha256(body)}")
//  - socket join:           HMAC(deviceSecret, "{deviceId}.{ts}.{nonce}")
//  - key exchange (v2):     X25519 → HKDF-SHA256 (salt "touchque-socket-e2e-v1",
//                           info "tq-socket-session-key:{sessionId}") → AES-256-GCM,
//                           AAD "tq-e2e-v2|{dir}|{event}|{sessionId}|{seq}"
//  - approval message:      "touchque-approve:v2\n{id}\n{type}\n{number}\n{detailsDigest}"
//

import CryptoKit
import Foundation

enum TQCrypto {
    static func nonce() -> String {
        UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    /// Milliseconds on Touchque's clock once a response has anchored it since
    /// the phone restarted (the server refuses a signature more than 60 s off,
    /// and a phone clock can be set by hand), on the phone's clock before that.
    static func timestamp() -> Int {
        Int(TQTimeAnchor.shared.now().date.timeIntervalSince1970 * 1000)
    }

    static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func hmacSHA256(message: String, secret: String) -> String {
        let key = SymmetricKey(data: Data(secret.utf8))
        return hex(HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: key))
    }

    static func sha256Hex(_ text: String) -> String {
        hex(SHA256.hash(data: Data(text.utf8)))
    }

    /// Constant-time comparison of two strings.
    static func equal(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        return zip(x, y).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    // MARK: - Device signatures

    static func socketJoinSignature(deviceId: String, timestamp: Int, nonce: String, secret: String) -> String {
        hmacSHA256(message: "\(deviceId).\(timestamp).\(nonce)", secret: secret)
    }

    static func signedHeaders(deviceId: String, deviceSecret: String, rawBody: String) -> [String: String] {
        let ts = timestamp()
        let n = nonce()
        let message = "\(deviceId).\(ts).\(n).\(sha256Hex(rawBody))"
        return [
            "x-device-id": deviceId,
            "x-device-signature": hmacSHA256(message: message, secret: deviceSecret),
            "x-timestamp": String(ts),
            "x-nonce": n,
        ]
    }

    /// Proof that an approval was given after the user authenticated, for a
    /// device without a hardware key: HMAC(deviceSecret, "biometric_approve.{requestId}.{ts}").
    static func biometricApprovalSignature(requestId: String, timestamp: Int, secret: String) -> String {
        hmacSHA256(message: "biometric_approve.\(requestId).\(timestamp)", secret: secret)
    }

    // MARK: - Socket key exchange (v2)

    static func keyExchangeSignature(deviceId: String, timestamp: Int, publicKey: String, secret: String) -> String {
        hmacSHA256(message: "key_exchange.v2.\(deviceId).\(timestamp).\(publicKey)", secret: secret)
    }

    /// The server signs its ephemeral key over the whole handshake: a man in the
    /// middle can't substitute its own.
    static func verifyKeyExchangeAck(deviceId: String, sessionId: String, clientPublicKey: String,
                                     serverPublicKey: String, signature: String, secret: String) -> Bool {
        let expected = hmacSHA256(
            message: "key_exchange_ack.v2.\(deviceId).\(sessionId).\(clientPublicKey).\(serverPublicKey)",
            secret: secret
        )
        return equal(expected, signature)
    }

    /// X25519 public key as DER/SPKI base64 (what the server parses).
    static func spkiBase64(_ key: Curve25519.KeyAgreement.PrivateKey) -> String {
        let prefix: [UInt8] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00]
        return (Data(prefix) + key.publicKey.rawRepresentation).base64EncodedString()
    }

    static func sessionKey(privateKey: Curve25519.KeyAgreement.PrivateKey, serverSpki: String, sessionId: String) -> SymmetricKey? {
        guard let der = Data(base64Encoded: serverSpki), der.count >= 32,
              let server = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: der.suffix(32)),
              let shared = try? privateKey.sharedSecretFromKeyAgreement(with: server) else { return nil }
        return shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("touchque-socket-e2e-v1".utf8),
            sharedInfo: Data("tq-socket-session-key:\(sessionId)".utf8),
            outputByteCount: 32
        )
    }

    static func e2eAAD(direction: String, event: String, sessionId: String, seq: Int) -> Data {
        Data("tq-e2e-v2|\(direction)|\(event)|\(sessionId)|\(seq)".utf8)
    }

    static func seal(_ data: Data, key: SymmetricKey, aad: Data) -> (ciphertext: Data, iv: Data, tag: Data)? {
        let nonce = AES.GCM.Nonce()
        guard let box = try? AES.GCM.seal(data, using: key, nonce: nonce, authenticating: aad) else { return nil }
        return (box.ciphertext, Data(nonce), box.tag)
    }

    static func open(ciphertext: Data, iv: Data, tag: Data, key: SymmetricKey, aad: Data) -> Data? {
        guard let nonce = try? AES.GCM.Nonce(data: iv),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag) else { return nil }
        return try? AES.GCM.open(box, using: key, authenticating: aad)
    }

    // MARK: - What the hardware key signs

    /// SHA-256 over "label\u{1F}value" items joined by "\u{1E}", hex; "" without details.
    static func detailsDigest(_ details: [TouchqueRequest.Detail]) -> String {
        guard !details.isEmpty else { return "" }
        let canonical = details.map { "\($0.label)\u{1F}\($0.value)" }.joined(separator: "\u{1E}")
        return sha256Hex(canonical)
    }

    /// "What you see is what you sign": the request, its type, the number the
    /// user typed and the digest of the details on screen.
    static func approvalMessage(requestId: String, type: String, challengeCode: String?, details: [TouchqueRequest.Detail]) -> String {
        ["touchque-approve:v2", requestId, type, challengeCode ?? "", detailsDigest(details)].joined(separator: "\n")
    }

    /// Second Thought answers in the asked order: "id1=yes;id2=no".
    static func answersString(_ questions: [TouchqueRequest.Question], _ answers: [String: Bool]) -> String? {
        var parts: [String] = []
        for q in questions {
            guard let a = answers[q.id] else { return nil }
            parts.append("\(q.id)=\(a ? "yes" : "no")")
        }
        return parts.joined(separator: ";")
    }

    /// What the hardware key signs next to the approval: the Second Thought answers.
    static func answersMessage(requestId: String, answers: String) -> String {
        ["touchque-answers:v1", requestId, answers].joined(separator: "\n")
    }

    static func postureMessage(requestId: String, posture: String) -> String {
        ["touchque-posture:v1", requestId, posture].joined(separator: "\n")
    }

    static func offlineKeyMessage(deviceId: String, challenge: String, publicKey: String) -> String {
        ["touchque-offline-key:v1", deviceId, challenge, publicKey].joined(separator: "\n")
    }

    /// What App Attest binds at enrollment: the enrollment token's hash and the hardware key.
    static func enrollClientData(enrollmentToken: String, publicKey: String) -> String {
        "touchque-mobile-enroll:v1\n\(sha256Hex(enrollmentToken))\n\(publicKey)"
    }
}

extension Data {
    init?(base64URLEncoded text: String) {
        var b = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b.append("=") }
        self.init(base64Encoded: b)
    }

    var base64URLEncoded: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
