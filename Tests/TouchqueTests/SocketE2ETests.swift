//
//  SocketE2ETests.swift
//  The socket reads only `joined`, a `key_exchange_ack` signed with the
//  device secret over the handshake, and `error` in plain text. A request, its
//  update and an approval or rejection count only when they come end-to-end
//  encrypted with the session's key: before the key exchange and after it, a
//  plain-text one gives no callback. The test plays the Touchque server.
//    xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17'
//

import CryptoKit
import XCTest
@testable import Touchque

@MainActor
final class SocketE2ETests: XCTestCase {
    private let request: [String: Any] = [
        "requestId": "r1", "externalUsername": "ada", "integrationId": "i1", "type": "CHANGE_ADDRESS",
        "details": [["label": "New delivery address", "value": "12 Market Street, Springfield"]], "approvalToken": "token-1",
    ]

    func testPlainTextEventsBeforeTheKeyExchangeGiveNoCallback() {
        let server = FakeServer()
        let (client, recorder) = connected(to: server)
        defer { client.close() }
        client.handle(server.message("login_request", request))
        client.handle(server.message("login_request_update", ["requestId": "r1", "mirror": ["verdict": "proxy", "origin": "https://shop.example"]]))
        client.handle(server.message("approve_success", ["requestId": "r1"]))
        client.handle(server.message("reject_success", ["requestId": "r1"]))
        client.handle(server.message("approve_success", ["__e2e": true, "requestId": "r1", "seq": 1]))
        client.handle(server.message("something_new", ["requestId": "r1"]))
        XCTAssertEqual(recorder.calls, [])
        XCTAssertFalse(client.isSecure)
        XCTAssertNil(client.approvalToken(for: "r1"))

        // The server's refusals stay readable in plain text.
        client.handle(server.message("error", ["message": "Request expired", "code": "REQUEST_EXPIRED", "requestId": "r1", "terminal": true]))
        XCTAssertEqual(recorder.calls, ["refused REQUEST_EXPIRED r1 terminal"])
    }

    func testAfterTheKeyExchangeOnlyEncryptedEventsGiveCallbacks() throws {
        var server = FakeServer()
        let (client, recorder) = connected(to: server)
        defer { client.close() }
        client.handle(server.message("joined", ["room": server.deviceId, "type": "device"]))
        let clientKey = try XCTUnwrap(client.ecdhPublic, "joined starts the key exchange")
        client.handle(server.ack(clientPublicKey: clientKey))
        XCTAssertTrue(client.isSecure)

        // Plain text after the key exchange: still nothing, even a well-formed request or approval.
        client.handle(server.message("login_request", request))
        client.handle(server.message("login_request_update", ["requestId": "r1", "riskContext": ["level": "high"]]))
        client.handle(server.message("approve_success", ["requestId": "r1"]))
        client.handle(server.message("reject_success", ["requestId": "r1"]))
        XCTAssertEqual(recorder.calls, [])

        // The same events encrypted with the session key arrive.
        client.handle(server.encrypted("login_request", request))
        XCTAssertEqual(recorder.calls, ["request r1 12 Market Street, Springfield"])
        XCTAssertEqual(client.approvalToken(for: "r1"), "token-1")
        client.handle(server.encrypted("login_request_update", ["requestId": "r1", "riskContext": ["level": "high"]]))
        client.handle(server.encrypted("approve_success", ["requestId": "r1"]))
        client.handle(server.encrypted("reject_success", ["requestId": "r2"]))
        XCTAssertEqual(recorder.calls.dropFirst(), ["update r1", "approved r1", "rejected r2"])
        XCTAssertNil(client.approvalToken(for: "r1"))
    }

    func testAnEncryptedEventMustMatchItsNameTheSessionKeyAndTheOrder() throws {
        var server = FakeServer()
        let (client, recorder) = connected(to: server)
        defer { client.close() }
        client.handle(server.message("joined", [:]))
        client.handle(server.ack(clientPublicKey: try XCTUnwrap(client.ecdhPublic)))

        // Sealed as a rejection, sent as an approval: the additional data binds the name.
        client.handle(server.encrypted("reject_success", ["requestId": "r1"], sentAs: "approve_success"))
        // Sealed with another session's key.
        var other = FakeServer()
        _ = other.ack(clientPublicKey: TQCrypto.spkiBase64(Curve25519.KeyAgreement.PrivateKey()))
        client.handle(other.encrypted("approve_success", ["requestId": "r1"]))
        XCTAssertEqual(recorder.calls, [])

        // A sequence number already seen is a replay.
        let approval = server.encrypted("approve_success", ["requestId": "r1"])
        client.handle(approval)
        client.handle(approval)
        XCTAssertEqual(recorder.calls, ["approved r1"])

        // An approval that names no request is not one.
        client.handle(server.encrypted("approve_success", [:]))
        client.handle(server.encrypted("approve_success", ["requestId": ""]))
        XCTAssertEqual(recorder.calls, ["approved r1"])
    }

    func testOnlyAnAckSignedWithTheDeviceSecretOpensTheSession() throws {
        var server = FakeServer()
        let (client, recorder) = connected(to: server)
        defer { client.close() }
        // No key exchange started: an ack is ignored.
        client.handle(server.ack(clientPublicKey: TQCrypto.spkiBase64(Curve25519.KeyAgreement.PrivateKey())))
        XCTAssertFalse(client.isSecure)

        client.handle(server.message("joined", [:]))
        let clientKey = try XCTUnwrap(client.ecdhPublic)
        // A man in the middle's key, not signed with the device secret: ignored, and the exchange still waits.
        var intruder = FakeServer()
        client.handle(intruder.ack(clientPublicKey: clientKey, signedWith: "not-the-device-secret"))
        XCTAssertFalse(client.isSecure)
        client.handle(intruder.encrypted("login_request", request))
        XCTAssertEqual(recorder.calls, [])

        // The server's own ack completes it.
        client.handle(server.ack(clientPublicKey: clientKey))
        XCTAssertTrue(client.isSecure)
        // A late or forged ack does not tear the session down.
        client.handle(intruder.ack(clientPublicKey: clientKey, signedWith: "not-the-device-secret"))
        XCTAssertTrue(client.isSecure)
        client.handle(server.encrypted("login_request", request))
        XCTAssertEqual(recorder.calls, ["request r1 12 Market Street, Springfield"])
    }

    func testConnectedOnlyOnceTheKeyExchangeCompletes() throws {
        var server = FakeServer()
        let (client, recorder) = connected(to: server)
        defer { client.close() }
        XCTAssertEqual(client.state, .connecting, "Socket.IO is connected, the encrypted channel is not")
        client.handle(server.message("joined", [:]))
        let clientKey = try XCTUnwrap(client.ecdhPublic)
        // A refused key exchange names no request: the state stays, and the refusal still reaches the delegate.
        client.handle(server.message("error", ["message": "Timestamp out of range", "code": "E2E_TIMESTAMP"]))
        XCTAssertEqual(client.state, .connecting)
        XCTAssertEqual(recorder.calls, ["refused E2E_TIMESTAMP - open"])
        var intruder = FakeServer()
        client.handle(intruder.ack(clientPublicKey: clientKey, signedWith: "not-the-device-secret"))
        XCTAssertEqual(client.state, .connecting, "an ack not signed with the device secret connects nothing")
        client.handle(server.ack(clientPublicKey: clientKey))
        XCTAssertEqual(client.state, .connected)
        XCTAssertEqual(recorder.states, [.connecting, .connected])
    }

    func testARefusalOfNoRequestIsLoggableText() {
        XCTAssertEqual(Touchque.loggable("Invalid key exchange signature"), "Invalid key exchange signature")
        XCTAssertEqual(Touchque.loggable("bad\nline\u{7}é"), "badline")
        XCTAssertEqual(Touchque.loggable(String(repeating: "x", count: 500)).count, 200)
    }

    private func connected(to server: FakeServer) -> (TQSocketClient, Recorder) {
        let device = (deviceId: server.deviceId, secret: server.secret)
        let client = TQSocketClient(baseURL: URL(string: "https://api.touchque.com")!) { device }
        let recorder = Recorder()
        client.delegate = recorder
        client.handle("40") // Socket.IO connected: the client sends its signed join
        return (client, recorder)
    }
}

/// What the socket told its delegate, in order.
private final class Recorder: TQSocketDelegate {
    var calls: [String] = []
    var states: [TouchqueConnectionState] = []
    func socketStateChanged(_ state: TouchqueConnectionState) { states.append(state) }
    func socketReceivedRequest(_ request: TouchqueRequest) { calls.append("request \(request.id) \(request.details.first?.value ?? "")") }
    func socketRequestUpdated(id: String, risk: TouchqueRequest.Risk?, mirror: TouchqueRequest.Mirror?) { calls.append("update \(id)") }
    func socketApproved(id: String, provisional: Bool) { calls.append("approved \(id)") }
    func socketRejected(id: String) { calls.append("rejected \(id)") }
    func socketRefused(message: String, code: String?, requestId: String?, terminal: Bool?) {
        calls.append("refused \(code ?? "-") \(requestId ?? "-") \(terminal == true ? "terminal" : "open")")
    }
}

/// The Touchque server's side of one connection: Socket.IO messages, the key
/// exchange answer and AES-256-GCM events.
private struct FakeServer {
    let deviceId = "device-1"
    let secret = "device-secret-1"
    let key = Curve25519.KeyAgreement.PrivateKey()
    let sessionId = UUID().uuidString.lowercased()
    var sessionKey: SymmetricKey?
    var seq = 0

    func message(_ event: String, _ payload: Any) -> String {
        "42" + String(decoding: try! JSONSerialization.data(withJSONObject: [event, payload]), as: UTF8.self)
    }

    /// key_exchange_ack: the server's key, signed over the whole handshake.
    mutating func ack(clientPublicKey: String, signedWith secret: String? = nil) -> String {
        let serverPublic = TQCrypto.spkiBase64(key)
        sessionKey = TQCrypto.sessionKey(privateKey: key, serverSpki: clientPublicKey, sessionId: sessionId)
        let sig = TQCrypto.hmacSHA256(message: "key_exchange_ack.v2.\(deviceId).\(sessionId).\(clientPublicKey).\(serverPublic)",
                                      secret: secret ?? self.secret)
        return message("key_exchange_ack", ["serverPublicKey": serverPublic, "sessionId": sessionId, "v": 2, "sig": sig])
    }

    /// An event as the server sends it after the key exchange.
    mutating func encrypted(_ event: String, _ payload: [String: Any], sentAs name: String? = nil) -> String {
        seq += 1
        let plain = try! JSONSerialization.data(withJSONObject: payload)
        let sealed = TQCrypto.seal(plain, key: sessionKey!, aad: TQCrypto.e2eAAD(direction: "s2c", event: event, sessionId: sessionId, seq: seq))!
        return message(name ?? event, [
            "__e2e": true, "encrypted": sealed.ciphertext.base64EncodedString(), "iv": sealed.iv.base64EncodedString(),
            "tag": sealed.tag.base64EncodedString(), "seq": seq,
        ])
    }
}
