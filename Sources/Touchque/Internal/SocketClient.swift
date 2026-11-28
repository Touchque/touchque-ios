//
//  SocketClient.swift
//  Touchque
//
//  A minimal Engine.IO v4 / Socket.IO v4 client over URLSessionWebSocketTask
//  (no third-party dependency), speaking the Touchque device protocol:
//  HMAC-signed `join`, X25519 key exchange whose answer the server signs over
//  the whole handshake, then AES-256-GCM events whose AAD binds direction,
//  event name, session and sequence number. Approvals never travel outside
//  the encrypted channel. The same protocol as the Touchque app.
//
//  Only three events are read in plain text: `joined`, `key_exchange_ack`
//  (used only when its HMAC over the handshake verifies) and `error`. Every
//  other event (a request, its update, an approval or rejection the server
//  confirms) counts only when it is `__e2e` and opens with this session's key;
//  anything else is dropped, so a proxy or anyone else who can write into the
//  stream can't add, change or end a request.
//

import CryptoKit
import Foundation
import os

protocol TQSocketDelegate: AnyObject {
    func socketStateChanged(_ state: TouchqueConnectionState)
    func socketReceivedRequest(_ request: TouchqueRequest)
    func socketRequestUpdated(id: String, risk: TouchqueRequest.Risk?, mirror: TouchqueRequest.Mirror?)
    func socketApproved(id: String, provisional: Bool)
    func socketRejected(id: String)
    /// The server's plain `error` event: { message, code?, requestId?, terminal? }.
    func socketRefused(message: String, code: String?, requestId: String?, terminal: Bool?)
}

/// `connected` means the end-to-end encrypted channel is up (the key exchange
/// completed), not only the socket: until then the state stays `connecting`
/// (or `reconnecting`).
public enum TouchqueConnectionState: String, Sendable {
    case disconnected, connecting, connected, reconnecting
}

/// Main thread only: Touchque (@MainActor) drives it, and its URLSession and
/// timers call back on the main queue.
final class TQSocketClient: NSObject, URLSessionWebSocketDelegate, @unchecked Sendable {
    weak var delegate: TQSocketDelegate?
    private let baseURL: URL
    /// The enrolled device's id and secret: from the Keychain, or a test's own.
    private let credentials: () -> (deviceId: String, secret: String)?

    private(set) var state: TouchqueConnectionState = .disconnected {
        didSet { if state != oldValue { delegate?.socketStateChanged(state) } }
    }
    /// The encrypted channel is up (requests can be decided).
    private(set) var isSecure = false

    private static let log = Logger(subsystem: "com.touchque.sdk", category: "socket")

    private var task: URLSessionWebSocketTask?
    private lazy var session = URLSession(configuration: .default, delegate: self, delegateQueue: .main)
    private var ecdhKey: Curve25519.KeyAgreement.PrivateKey?
    /// The public half of the key exchange this client started and is waiting to complete.
    private(set) var ecdhPublic: String?
    private var sessionKey: SymmetricKey?
    private var sessionId: String?
    private var sendSeq = 0
    private var recvSeq = 0
    private var approvalTokens: [String: String] = [:]
    private var reconnectAttempts = 0
    private var reconnectTimer: Timer?
    private var intentional = false
    private var closed = false
    private var onSecure: [() -> Void] = []

    convenience init(baseURL: URL, keychain: TQKeychain) {
        self.init(baseURL: baseURL) {
            guard let deviceId = keychain[.deviceId], let secret = keychain[.deviceSecret] else { return nil }
            return (deviceId, secret)
        }
    }

    init(baseURL: URL, credentials: @escaping () -> (deviceId: String, secret: String)?) {
        self.baseURL = baseURL
        self.credentials = credentials
        super.init()
    }

    // MARK: - Connection

    func connect() {
        guard !closed, state == .disconnected || state == .reconnecting, credentials() != nil, TQBaseURL.socketURL(baseURL) != nil else { return }
        intentional = false
        reconnectAttempts = 0
        state = .connecting
        open()
    }

    /// Calls `body` once the encrypted channel is up (now, if it already is).
    func whenSecure(_ body: @escaping () -> Void) {
        if isSecure { body() } else { onSecure.append(body); connect() }
    }

    func disconnect() {
        intentional = true
        reconnectTimer?.invalidate()
        task?.cancel(with: .goingAway, reason: nil)
        task = nil
        resetE2E()
        state = .disconnected
    }

    func reconnect() {
        disconnect()
        connect()
    }

    /// The enrollment ended: the approval tokens and queued answers of its requests go too.
    func forgetRequests() {
        approvalTokens.removeAll()
        onSecure = []
    }

    /// For good (Touchque was configured again): no reconnect, no more events,
    /// and the URLSession lets go of this client.
    func close() {
        disconnect()
        forgetRequests()
        closed = true
        delegate = nil
        session.invalidateAndCancel()
    }

    private func open() {
        task?.cancel(with: .goingAway, reason: nil)
        // wss for https, ws only for the http a debug build allows; nothing else.
        guard let url = TQBaseURL.socketURL(baseURL) else { return }
        var request = URLRequest(url: url)
        request.timeoutInterval = 15
        task = session.webSocketTask(with: request)
        task?.resume()
    }

    private func receive() {
        let current = task
        current?.receive { [weak self] result in
            guard let self, current === self.task else { return }
            switch result {
            case .success(.string(let text)):
                self.handle(text)
                self.receive()
            case .success(.data(let data)):
                if let text = String(data: data, encoding: .utf8) { self.handle(text) }
                self.receive()
            case .success:
                self.receive()
            case .failure:
                self.scheduleReconnect()
            }
        }
    }

    // MARK: - Engine.IO / Socket.IO

    /// One Engine.IO message (internal for the tests, which play the server).
    func handle(_ text: String) {
        if text.hasPrefix("0") { return sendRaw("40") }  // Engine.IO open → Socket.IO connect
        if text == "2" { return sendRaw("3") }           // ping → pong
        guard text.hasPrefix("4") else { return }
        let packet = String(text.dropFirst())
        if packet.hasPrefix("0") {
            // Socket.IO is connected; `connected` waits for the key exchange.
            state = .connecting
            reconnectAttempts = 0
            join()
        } else if packet.hasPrefix("2"),
                  let data = String(packet.dropFirst()).data(using: .utf8),
                  let array = try? JSONSerialization.jsonObject(with: data) as? [Any],
                  let name = array.first as? String {
            event(name, array.count > 1 ? array[1] : nil)
        }
    }

    private func event(_ name: String, _ data: Any?) {
        switch name {
        case "joined":
            keyExchange()
        case "key_exchange_ack":
            guard let d = data as? [String: Any], let server = d["serverPublicKey"] as? String, let sid = d["sessionId"] as? String,
                  completeKeyExchange(serverPublicKey: server, sessionId: sid, version: d["v"] as? Int, signature: d["sig"] as? String)
            else { return drop(name) }
        case "error":
            // The server's refusals are plain text by design: { message, code?, requestId?, terminal? }.
            let d = data as? [String: Any]
            if d?["terminal"] as? Bool == true, let id = d?["requestId"] as? String { approvalTokens[id] = nil }
            delegate?.socketRefused(message: d?["message"] as? String ?? "Unknown error", code: d?["code"] as? String,
                                    requestId: d?["requestId"] as? String, terminal: d?["terminal"] as? Bool)
        case "login_request", "login_request_update", "approve_success", "reject_success":
            guard let d = decrypt(data, event: name) else { return drop(name) }
            encryptedEvent(name, d)
        default:
            drop(name)
        }
    }

    /// An event that came end-to-end encrypted with this session's key.
    private func encryptedEvent(_ name: String, _ d: [String: Any]) {
        switch name {
        case "login_request":
            guard let request = TouchqueRequest.parse(d) else { return }
            if let token = d["approvalToken"] as? String { approvalTokens[request.id] = token }
            delegate?.socketReceivedRequest(request)
        case "login_request_update":
            guard let id = d["requestId"] as? String else { return }
            delegate?.socketRequestUpdated(id: id, risk: TouchqueRequest.risk(d["riskContext"]), mirror: TouchqueRequest.mirror(d["mirror"]))
        case "approve_success":
            guard let id = d["requestId"] as? String, !id.isEmpty else { return }
            approvalTokens[id] = nil
            delegate?.socketApproved(id: id, provisional: TouchqueRequest.isTrue(d["provisional"]))
        case "reject_success":
            guard let id = d["requestId"] as? String, !id.isEmpty else { return }
            approvalTokens[id] = nil
            delegate?.socketRejected(id: id)
        default:
            break
        }
    }

    /// Dropped without a callback. The debug log names only the event, never its content.
    private func drop(_ name: String) {
        let event = String(String.UnicodeScalarView(name.unicodeScalars.filter { $0.value > 0x20 && $0.value < 0x7F }.prefix(64)))
        Self.log.debug("Dropped the socket event \(event, privacy: .public): not end-to-end encrypted with this session, or not one the SDK reads")
    }

    // MARK: - Authentication + end-to-end encryption

    private func join() {
        guard let device = credentials() else { return }
        let ts = TQCrypto.timestamp(), nonce = TQCrypto.nonce()
        emit("join", ["deviceId": device.deviceId, "ts": ts, "nonce": nonce,
                      "sig": TQCrypto.socketJoinSignature(deviceId: device.deviceId, timestamp: ts, nonce: nonce, secret: device.secret)])
    }

    private func keyExchange() {
        guard let device = credentials() else { return }
        let key = Curve25519.KeyAgreement.PrivateKey()
        let publicKey = TQCrypto.spkiBase64(key)
        ecdhKey = key
        ecdhPublic = publicKey
        let ts = TQCrypto.timestamp()
        emit("key_exchange", ["v": 2, "publicKey": publicKey, "deviceId": device.deviceId, "ts": ts,
                              "sig": TQCrypto.keyExchangeSignature(deviceId: device.deviceId, timestamp: ts, publicKey: publicKey, secret: device.secret)])
    }

    /// Completes the key exchange this client started. An answer that is not
    /// expected now, or not signed with the device secret over this handshake
    /// (maybe a man in the middle's key), is ignored: no session comes from it,
    /// and a session that is up stays up.
    private func completeKeyExchange(serverPublicKey: String, sessionId: String, version: Int?, signature: String?) -> Bool {
        guard let key = ecdhKey, let clientPublic = ecdhPublic, version == 2, let signature, let device = credentials(),
              TQCrypto.verifyKeyExchangeAck(deviceId: device.deviceId, sessionId: sessionId, clientPublicKey: clientPublic,
                                            serverPublicKey: serverPublicKey, signature: signature, secret: device.secret),
              let derived = TQCrypto.sessionKey(privateKey: key, serverSpki: serverPublicKey, sessionId: sessionId) else {
            return false
        }
        sessionKey = derived
        self.sessionId = sessionId
        sendSeq = 0
        recvSeq = 0
        ecdhKey = nil
        ecdhPublic = nil
        isSecure = true
        state = .connected
        let waiting = onSecure
        onSecure = []
        waiting.forEach { $0() }
        return true
    }

    /// The event's payload, only when it is `__e2e` and opens with this
    /// session's key, for this event and direction, with a sequence number
    /// above the last one. Anything else is nil: there is no plain-text fallback.
    private func decrypt(_ data: Any?, event: String) -> [String: Any]? {
        guard let d = data as? [String: Any], d["__e2e"] as? Bool == true,
              let key = sessionKey, let sid = sessionId,
              let ct = (d["encrypted"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let iv = (d["iv"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let tag = (d["tag"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let seq = d["seq"] as? Int, seq > recvSeq,
              let plain = TQCrypto.open(ciphertext: ct, iv: iv, tag: tag, key: key,
                                        aad: TQCrypto.e2eAAD(direction: "s2c", event: event, sessionId: sid, seq: seq))
        else { return nil }
        // Only a verified message moves the counter: a forged huge seq can't lock the channel.
        recvSeq = seq
        return (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any]
    }

    func approvalToken(for requestId: String) -> String? { approvalTokens[requestId] }

    /// Sends an encrypted event; without an encrypted session nothing is sent.
    @discardableResult
    func emitEncrypted(_ name: String, _ payload: [String: Any]) -> Bool {
        guard let key = sessionKey, let sid = sessionId,
              let plain = try? JSONSerialization.data(withJSONObject: payload) else { return false }
        sendSeq += 1
        guard let sealed = TQCrypto.seal(plain, key: key, aad: TQCrypto.e2eAAD(direction: "c2s", event: name, sessionId: sid, seq: sendSeq)) else { return false }
        emit(name, ["__e2e": true, "encrypted": sealed.ciphertext.base64EncodedString(), "iv": sealed.iv.base64EncodedString(),
                    "tag": sealed.tag.base64EncodedString(), "seq": sendSeq])
        return true
    }

    private func emit(_ name: String, _ data: Any) {
        guard let json = try? JSONSerialization.data(withJSONObject: [name, data]),
              let text = String(data: json, encoding: .utf8) else { return }
        sendRaw("42\(text)")
    }

    private func sendRaw(_ text: String) {
        task?.send(.string(text)) { _ in }
    }

    private func resetE2E() {
        ecdhKey = nil
        ecdhPublic = nil
        sessionKey = nil
        sessionId = nil
        sendSeq = 0
        recvSeq = 0
        isSecure = false
        // The approval tokens stay: the server keeps a request's token until the
        // request ends and sends the same one again after a reconnect, so an
        // answer queued while the channel was down still carries it.
    }

    // MARK: - Reconnect: 1, 2, 4, 8, 15 s…, then a 30 s pause

    private func scheduleReconnect() {
        guard !intentional else { return }
        task?.cancel(with: .goingAway, reason: nil)
        task = nil
        resetE2E()
        reconnectTimer?.invalidate()
        reconnectAttempts += 1
        state = .reconnecting
        let delay = reconnectAttempts > 15 ? 30 : min(pow(2.0, Double(reconnectAttempts - 1)), 15)
        if reconnectAttempts > 15 { reconnectAttempts = 0 }
        reconnectTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in self?.open() }
    }

    // MARK: - URLSessionWebSocketDelegate

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocol: String?) {
        receive()
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask,
                    didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        if !intentional, webSocketTask === task { scheduleReconnect() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        if error != nil, !intentional, task === self.task { scheduleReconnect() }
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        TQPinnedTrust.handle(challenge, completionHandler: completionHandler)
    }
}
