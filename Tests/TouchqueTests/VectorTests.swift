//
//  VectorTests.swift
//  The SDK's texts and codes are byte for byte the server's: checked against
//  the shared test vectors in fixtures/ (offline-sign-vectors.json,
//  vishing-shield-vectors.json). Each offline failure has its stable code.
//  Run on an iOS simulator:
//    xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17'
//

import CryptoKit
import XCTest
@testable import Touchque

final class VectorTests: XCTestCase {
    private func fixture(_ name: String) throws -> [String: Any] {
        try Fixtures.json(name)
    }

    func testVishingShieldContextAndMessages() throws {
        let v = try fixture("vishing-shield-vectors.json")
        let cases = try XCTUnwrap((v["ctx"] as? [String: Any])?["cases"] as? [[String: Any]])
        for c in cases {
            let f = try XCTUnwrap(c["fields"] as? [String: String])
            let ctx = VishingShield.Context(
                call: try XCTUnwrap(VishingShield.CallState(rawValue: f["call"]!)),
                capture: try XCTUnwrap(VishingShield.Flag(rawValue: f["capture"]!)),
                remote: try XCTUnwrap(VishingShield.Flag(rawValue: f["remote"]!))
            )
            XCTAssertEqual(ctx.canonical, c["expected"] as? String, "\(c["name"] ?? "")")
            XCTAssertEqual(ctx.isCoaching, c["coaching"] as? Bool, "\(c["name"] ?? "")")
        }
        for m in try XCTUnwrap(v["messages"] as? [[String: Any]]) {
            let id = m["requestId"] as! String
            switch m["name"] as! String {
            case "ctx": XCTAssertEqual(VishingShield.ctxMessage(requestId: id, ctx: m["ctx"] as! String), m["expected"] as? String)
            case "reconfirm": XCTAssertEqual(VishingShield.reconfirmMessage(requestId: id, ctx: m["ctx"] as! String), m["expected"] as? String)
            case "revokeCoached": XCTAssertEqual(VishingShield.revokeMessage(requestId: id, reason: "COACHED"), m["expected"] as? String)
            case "revokeUndo": XCTAssertEqual(VishingShield.revokeMessage(requestId: id, reason: "UNDO"), m["expected"] as? String)
            default: break
            }
        }
    }

    func testCallBucketFromLooks() throws {
        let v = try fixture("vishing-shield-vectors.json")
        let callState = try XCTUnwrap(v["callState"] as? [String: Any])
        XCTAssertEqual(callState["windowSeconds"] as? Int, Int(VishingShield.recentCallWindow))
        let cases = try XCTUnwrap(callState["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let name = "\(c["name"] ?? "")"
            let looks = try XCTUnwrap(c["looks"] as? [[String: Any]])
            let expected = try XCTUnwrap(c["expected"] as? [String: Any])
            var memory = VishingShield.CallMemory()
            for look in looks {
                memory.look(active: try XCTUnwrap(look["active"] as? Bool), at: try XCTUnwrap(look["at"] as? NSNumber).doubleValue)
            }
            let last = try XCTUnwrap(looks.last)
            let state = memory.callState(active: try XCTUnwrap(last["active"] as? Bool), at: try XCTUnwrap(last["at"] as? NSNumber).doubleValue)
            XCTAssertEqual(state.rawValue, expected["call"] as? String, name)
            XCTAssertEqual(memory.lastEndedAt, (expected["endedAt"] as? NSNumber)?.doubleValue, name)
        }
        var legacy = VishingShield.CallMemory(wasActive: true)
        XCTAssertNil(legacy.look(active: false, at: 1000))
        XCTAssertEqual(legacy.callState(active: false, at: 1000), .none)
    }

    func testOfflineKeyCodesAndTotp() throws {
        let v = try fixture("offline-sign-vectors.json")
        let dk = try XCTUnwrap(v["deviceKey"] as? [String: Any])
        let device = try P256.KeyAgreement.PrivateKey(rawRepresentation: hexData(dk["devicePrivateRawHex"] as! String))
        let kem = try P256.KeyAgreement.PublicKey(x963Representation: XCTUnwrap(Data(base64Encoded: dk["serverKemPublicX963B64"] as! String)))
        let K = try device.sharedSecretFromKeyAgreement(with: kem).hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data("touchque-offline-v1".utf8),
            sharedInfo: Data("\(dk["deviceId"] as! String)|\(dk["kid"] as! String)".utf8), outputByteCount: 32)
        XCTAssertEqual(K.withUnsafeBytes { TQCrypto.hex($0) }, dk["expectedKHex"] as? String)

        for c in try XCTUnwrap(v["code"] as? [[String: Any]]) {
            let f = c["fields"] as! [String: Any]
            let details = (f["details"] as? [[String: String]] ?? []).map { OfflineChallengeBody.Detail(label: $0["label"]!, value: $0["value"]!) }
            let body = OfflineChallengeBody(v: 2, cid: f["cid"] as! String, kid: "k1", iid: f["iid"] as! String, aud: "", usr: "", type: f["type"] as! String,
                                            tn: "", crit: false, det: details, ctx: .init(loc: nil, dev: nil, ip: nil), n: f["n"] as! String,
                                            iat: 0, exp: f["exp"] as! Int, nm: nil)
            let message = TQOffline.codeMessage(body, pick: f["pick"] as? String)
            if let expected = c["expectedMessage"] as? String { XCTAssertEqual(message, expected, "\(c["name"] ?? "")") }
            XCTAssertEqual(TQOffline.code(key: K, message: message), c["expectedCode"] as? String, "\(c["name"] ?? "")")
        }

        for name in ["totp", "totpUnanchored"] {
            let t = try XCTUnwrap(v[name] as? [String: Any])
            let f = t["fields"] as! [String: Any]
            let anchored = f["anchored"] as? Bool ?? true
            let message = TQOffline.totpMessage(iid: f["iid"] as! String, usr: f["usr"] as! String, step: f["step"] as! Int, anchored: anchored)
            XCTAssertEqual(message, t["expectedMessage"] as? String)
            XCTAssertEqual(TQOffline.code(key: K, message: message), t["expectedCode"] as? String)
        }
    }

    func testOfflineQrOpensOnlyForItsAccount() throws {
        let v = try fixture("offline-sign-vectors.json")
        let c = try XCTUnwrap(v["challenge"] as? [String: Any])
        let secret = c["deviceSecret"] as! String
        let account = c["qrAccount"] as! [String: String]
        let body = try TQOffline.open(qr: c["qr"] as! String, kid: "k1", deviceSecret: secret, integrationId: account["iid"]!, externalUsername: account["usr"]!)
        XCTAssertEqual(body.kid, "k1")
        XCTAssertEqual(body.iid, account["iid"])
        let other = c["otherAccount"] as! [String: String]
        assertOffline(.notForThisPhone, "another account") {
            try TQOffline.open(qr: c["qr"] as! String, kid: "k1", deviceSecret: secret, integrationId: other["iid"]!, externalUsername: other["usr"]!)
        }
        assertOffline(.notForThisPhone, "another phone's secret") {
            try TQOffline.open(qr: c["qr"] as! String, kid: "k1", deviceSecret: "another-phone", integrationId: account["iid"]!, externalUsername: account["usr"]!)
        }
        assertOffline(.notForThisPhone, "changed on the way") {
            try TQOffline.open(qr: c["tamperedQr"] as! String, kid: "k1", deviceSecret: secret, integrationId: account["iid"]!, externalUsername: account["usr"]!)
        }
        assertOffline(.keysRenewed, "made for keys this phone no longer has") {
            try TQOffline.open(qr: c["qr"] as! String, kid: "k2", deviceSecret: secret, integrationId: account["iid"]!, externalUsername: account["usr"]!)
        }
    }

    /// Every way an offline code or QR can fail is one stable code (the Android SDK uses the same).
    func testEveryOfflineFailureHasItsCode() throws {
        let secret = "device-secret", iid = "integration-1", usr = "Ada"
        let open = { (qr: String) in try TQOffline.open(qr: qr, kid: "k1", deviceSecret: secret, integrationId: iid, externalUsername: usr) }
        let body: [String: Any] = [
            "v": 2, "cid": "c1", "kid": "k1", "iid": iid, "aud": "Demo Shop", "usr": "ada", "type": "LOGIN", "tn": "Sign in",
            "crit": false, "det": [], "ctx": [:], "n": "n1", "iat": 1_790_000_000, "exp": 1_790_000_300,
        ]
        XCTAssertEqual(try open(try sealedQr(body, secret: secret, iid: iid, usr: usr)).cid, "c1", "a well-made QR opens")

        for text in ["", "hello", "https://example.com", "TQ1.k1.AAAA", "TQ2.k1", "TQ2..AAAA", "TQ2.k1.", "TQ2.k1.AAAA.BBBB", "TQ2.k1.***", "TQ2.k1.AAAAAAAA"] {
            assertOffline(.qrInvalid, text) { try open(text) }
        }
        var newer = body
        newer["v"] = 3
        assertOffline(.qrInvalid, "a version this SDK does not read") { try open(try self.sealedQr(newer, secret: secret, iid: iid, usr: usr)) }
        var otherKid = body
        otherKid["kid"] = "k9"
        assertOffline(.qrInvalid, "a body that contradicts its QR") { try open(try self.sealedQr(otherKid, secret: secret, iid: iid, usr: usr)) }
        var otherUser = body
        otherUser["usr"] = "grace"
        assertOffline(.notForThisPhone, "names another account") { try open(try self.sealedQr(otherUser, secret: secret, iid: iid, usr: usr)) }
        assertOffline(.keysRenewed, "older keys") { try TQOffline.open(qr: try self.sealedQr(body, secret: secret, iid: iid, usr: usr, kid: "k0"), kid: "k1", deviceSecret: secret, integrationId: iid, externalUsername: usr) }

        // No offline key from Touchque yet (the app has not been online since it enrolled).
        let offline = TQOffline(keychain: TQKeychain(service: "com.touchque.sdk.tests.offline", accessGroup: nil))
        offline.config = nil
        assertOffline(.notReady, "no offline key yet") { try offline.deriveK(deviceId: "d1", context: nil) }
        assertOffline(.notReady, "no offline key yet") { try offline.open(qr: "TQ2.k1.AAAA", integrationId: iid, externalUsername: usr) }
        XCTAssertEqual(Set(TouchqueOfflineFailure.allCases.map(\.rawValue)), ["offline_not_ready", "not_for_this_phone", "offline_qr_invalid", "offline_keys_renewed"])
    }

    /// "TQ2.<kid>.<base64url(nonce | ciphertext | tag)>", sealed as Touchque seals it for this phone and account.
    private func sealedQr(_ body: [String: Any], secret: String, iid: String, usr: String, kid: String = "k1") throws -> String {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: Data(secret.utf8)), salt: Data("touchque-offline-qr-v2".utf8),
                                         info: Data("aes-256-gcm|\(iid)|\(usr.lowercased())".utf8), outputByteCount: 32)
        let box = try AES.GCM.seal(try JSONSerialization.data(withJSONObject: body), using: key, authenticating: Data("TQ2|\(kid)".utf8))
        return "TQ2.\(kid).\(try XCTUnwrap(box.combined).base64URLEncoded)"
    }

    private func assertOffline(_ expected: TouchqueOfflineFailure, _ what: String, _ body: () throws -> Any, line: UInt = #line) {
        XCTAssertThrowsError(try body(), what, line: line) { error in
            XCTAssertEqual(error as? TouchqueError, .offline(expected), what, line: line)
        }
    }

    func testApprovalMessageAndRequestParsing() throws {
        let details = [TouchqueRequest.Detail(label: "New delivery address", value: "12 Market Street, Springfield")]
        let digest = TQCrypto.sha256Hex("New delivery address\u{1F}12 Market Street, Springfield")
        XCTAssertEqual(TQCrypto.approvalMessage(requestId: "r1", type: "CHANGE_ADDRESS", challengeCode: "42", details: details),
                       "touchque-approve:v2\nr1\nCHANGE_ADDRESS\n42\n\(digest)")
        XCTAssertEqual(TQCrypto.approvalMessage(requestId: "r1", type: "LOGIN", challengeCode: nil, details: []), "touchque-approve:v2\nr1\nLOGIN\n\n")

        let request = try XCTUnwrap(TouchqueRequest.parse([
            "requestId": "r1", "externalUsername": "ada", "integrationId": "i1", "type": "CHANGE_ADDRESS",
            "typeInfo": ["name": "Change delivery address", "critical": true], "challengeDigits": 2, "shield": 1,
            "details": [["label": "New delivery address", "value": "12 Market Street, Springfield"]],
            "riskContext": ["level": "elevated", "reasons": ["new_country", "unknown_reason"]],
            "mirror": ["verdict": "proxy", "origin": "https://shоp.example/login"],
            "createdAt": "2026-10-26T10:00:00.000Z", "expiresAt": "2026-10-26T10:00:30.000Z",
        ]))
        XCTAssertEqual(request.title, "Change delivery address")
        XCTAssertTrue(request.critical && request.asksNumber && request.callAware)
        XCTAssertEqual(request.risk?.reasons, ["new_country"])
        XCTAssertEqual(request.mirror?.isPhishing, true)
        XCTAssertTrue(request.mirror?.host?.hasPrefix("xn--") == true, "a look-alike host shows as punycode")
        XCTAssertEqual(request.lifetime, 30, accuracy: 0.01)
    }

    func testSecondThoughtAnswers() throws {
        let request = try XCTUnwrap(TouchqueRequest.parse([
            "requestId": "r1", "externalUsername": "ada", "integrationId": "i1",
            "secondThought": ["questions": [["id": "someone_guiding", "text": "Is someone telling you to do this?"], ["id": "know_recipient", "text": "Do you know the recipient?"]]],
        ]))
        XCTAssertEqual(request.questions.map(\.id), ["someone_guiding", "know_recipient"])
        XCTAssertNil(TQCrypto.answersString(request.questions, ["someone_guiding": false]))
        let answers = try XCTUnwrap(TQCrypto.answersString(request.questions, ["know_recipient": true, "someone_guiding": false]))
        XCTAssertEqual(answers, "someone_guiding=no;know_recipient=yes")
        XCTAssertEqual(TQCrypto.answersMessage(requestId: "r1", answers: answers), "touchque-answers:v1\nr1\nsomeone_guiding=no;know_recipient=yes")
        XCTAssertEqual(TouchqueReconfirmation(requestId: "r1", title: "t", companyName: "c", approvedAt: Date(), context: "answers").situation, "answers")
    }

    func testPushPayloadIsRecognised() {
        XCTAssertTrue(Touchque.isTouchquePush(["touchque": "{\"v\":1,\"k\":\"approval\",\"did\":\"d1\"}"]))
        XCTAssertTrue(Touchque.isTouchquePush(["touchque": ["v": 1, "did": "d1"]]))
        XCTAssertFalse(Touchque.isTouchquePush(["aps": ["alert": "hi"]]))
    }

    private func hexData(_ hex: String) -> Data {
        var data = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let next = hex.index(i, offsetBy: 2)
            data.append(UInt8(hex[i..<next], radix: 16)!)
            i = next
        }
        return data
    }
}
