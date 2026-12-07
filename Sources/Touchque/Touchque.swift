//
//  Touchque.swift
//  Touchque Mobile SDK
//
//  Your app becomes the approver of your users. Your backend asks Touchque
//  for a one-time enrollment token (POST /mobile/enrollments) for a signed-in
//  user; the app hands it to `enroll(token:)`. From then on every request your
//  backend sends (/login/request: a sign-in, a new delivery address, a
//  payment, an AI agent's request…) reaches this app over an end-to-end
//  encrypted connection, and the user approves it with Face ID / Touch ID; the
//  Secure Enclave signs exactly what was shown.
//
//      try Touchque.shared.configure(TouchqueConfiguration())
//      try await Touchque.shared.enroll(token: tokenFromYourBackend)
//      // AppDelegate: Touchque.shared.setPushToken(deviceToken)
//      // UNUserNotificationCenterDelegate: Touchque.shared.handlePush(userInfo)
//
//  Show requests with TouchqueUI (`.touchqueApprovals()`), or headless:
//  observe `requests` and call `approve` / `reject`.
//

import Combine
import CryptoKit
import Foundation
import LocalAuthentication
import os
import UIKit

public struct TouchqueConfiguration: Sendable {
    /// Touchque API. Default https://api.touchque.com (TLS root-key pinned).
    /// It must be https; `configure(_:)` throws `TouchqueError.insecureBaseURL`
    /// for anything else, except plain http to localhost, 127.0.0.1, ::1 or
    /// 10.0.2.2 in a debug build. Its scheme and host are used in lowercase.
    public var baseURL: URL
    /// Keychain service the SDK keeps its secrets under.
    public var keychainService: String
    /// A Keychain access group, to share the enrollment with your app extensions.
    public var keychainAccessGroup: String?
    /// The text of the Face ID / Touch ID prompt for a request. Called on the
    /// main actor, so it may read your main-actor state.
    public var authenticationReason: @MainActor @Sendable (TouchqueRequest) -> String
    /// Connect while the app is in the foreground (requests arrive live without a push).
    public var connectInForeground: Bool

    public init(
        baseURL: URL = URL(string: "https://api.touchque.com")!,
        keychainService: String = "com.touchque.sdk",
        keychainAccessGroup: String? = nil,
        authenticationReason: @escaping @MainActor @Sendable (TouchqueRequest) -> String = { "Approve: \($0.title)" },
        connectInForeground: Bool = true
    ) {
        self.baseURL = baseURL
        self.keychainService = keychainService
        self.keychainAccessGroup = keychainAccessGroup
        self.authenticationReason = authenticationReason
        self.connectInForeground = connectInForeground
    }
}

@MainActor
public final class Touchque: ObservableObject {
    public static let shared = Touchque()
    public static let version = "1.0.0"

    /// The user this app approves for; nil before `enroll` (or after the
    /// enrollment was replaced, removed by your backend, or `unenroll`).
    @Published public private(set) var enrollment: TouchqueEnrollment?
    /// Requests waiting for the user, newest first.
    @Published public private(set) var requests: [TouchqueRequest] = []
    @Published public private(set) var connectionState: TouchqueConnectionState = .disconnected
    /// An approval given during a call whose "Was this you?" is due now.
    @Published public private(set) var dueReconfirmation: TouchqueReconfirmation?
    /// The phone's live call / screen-share state (refreshed when a request arrives).
    @Published public private(set) var onCall = false
    @Published public private(set) var screenShared = false
    /// The Secure Enclave key is gone (the passcode was turned off): the user must enrol again.
    @Published public private(set) var keysLost = false

    /// Called for each new request (also when TouchqueUI shows it).
    public var onRequest: ((TouchqueRequest) -> Void)?
    /// Called when a request ended: approved, rejected or refused by the server.
    public var onOutcome: ((String, TouchqueOutcome) -> Void)?
    /// The enrollment ended on the server (replaced, removed, signed out).
    public var onUnenrolled: ((String) -> Void)?

    public var isEnrolled: Bool { enrollment != nil }

    private var config: TouchqueConfiguration?
    private var keychain: TQKeychain!
    private var api: TQAPIClient!
    private var socket: TQSocketClient!
    private var hardwareKey: TQHardwareKey!
    private var offline: TQOffline!
    private let secondThought = TQSecondThought()
    /// One answer per request: `attempt` tells a later answer's waiter from an earlier one's.
    private var waiters: [String: (attempt: UUID, continuation: CheckedContinuation<TouchqueOutcome, Never>)] = [:]
    private var approving: [String: (request: TouchqueRequest, ctx: String?)] = [:]
    private var needsOfflineProof = false
    private var pendingPushToken: String?
    private var timers: [Timer] = []
    private var observers: [NSObjectProtocol] = []

    private init() {}

    // MARK: - Setup

    /// Call once at launch, before anything else. Throws only
    /// `TouchqueError.insecureBaseURL`, for a `baseURL` that is not https
    /// (plain http works only for localhost, 127.0.0.1, ::1 and 10.0.2.2 in a
    /// debug build); the previous configuration, if any, then stays as it was.
    public func configure(_ configuration: TouchqueConfiguration) throws {
        guard let baseURL = TQBaseURL.normalized(configuration.baseURL) else { throw TouchqueError.insecureBaseURL }
        var configuration = configuration
        configuration.baseURL = baseURL
        // Configured again (a React Native reload, new settings): the previous
        // connection stops for good instead of reconnecting next to the new one.
        socket?.close()
        config = configuration
        keychain = TQKeychain(service: configuration.keychainService, accessGroup: configuration.keychainAccessGroup)
        api = TQAPIClient(baseURL: baseURL, keychain: keychain)
        socket = TQSocketClient(baseURL: baseURL, keychain: keychain)
        socket.delegate = self
        hardwareKey = TQHardwareKey(keychain: keychain)
        offline = TQOffline(keychain: keychain)
        enrollment = keychain[.enrollment].flatMap { try? JSONDecoder().decode(TouchqueEnrollment.self, from: Data($0.utf8)) }
        TQCoachingSignals.shared.start()
        observeLifecycle()
        if enrollment != nil {
            if UIApplication.shared.applicationState != .background, configuration.connectInForeground { socket.connect() }
            Task { await self.sync() }
        }
    }

    private func require() throws {
        guard config != nil else { throw TouchqueError.notConfigured }
    }

    // MARK: - Enrollment

    /// Makes this app the approver of the user your backend issued `token` for.
    /// Creates the Secure Enclave key, proves the app with App Attest when it
    /// can, and links it in one step. A token works once. When the key can't be
    /// made (no passcode set, a Secure Enclave error) the enrollment goes on
    /// without it and `enrollment.hardwareKey` is false: see SECURITY.md.
    @discardableResult
    public func enroll(token: String) async throws -> TouchqueEnrollment {
        try require()
        guard enrollment == nil else { throw TouchqueError.alreadyEnrolled }
        keychain.clearAll()
        var body: [String: Any] = ["enrollmentToken": token, "platform": "ios", "sdkVersion": Self.version]
        if let bundleId = Bundle.main.bundleIdentifier { body["appId"] = bundleId }
        if let pendingPushToken { body["pushToken"] = pendingPushToken }
        if hardwareKey.isAvailable, let publicKey = try? hardwareKey.createPublicKey() {
            body["publicKey"] = publicKey
            if let attestation = await TQAppAttest.attest(clientData: TQCrypto.enrollClientData(enrollmentToken: token, publicKey: publicKey)) {
                body["attestation"] = attestation
            }
        }
        let response: [String: Any]
        do {
            response = try await api.post("/mobile/enroll", body: body)
        } catch TouchqueError.server(_, let code, let message) {
            keychain.clearAll()
            throw TouchqueError.enrollment(code: code ?? "enrollment_failed", message: message)
        }
        guard let deviceId = response["deviceId"] as? String, let secret = response["deviceSecret"] as? String,
              let user = response["externalUsername"] as? String, let integrationId = response["integrationId"] as? String else {
            keychain.clearAll()
            throw TouchqueError.enrollment(code: "bad_response", message: "Touchque answered without a device.")
        }
        let integration = response["integration"] as? [String: Any] ?? [:]
        let hw = response["hardwareKey"] as? [String: Any] ?? [:]
        let enrolled = TouchqueEnrollment(
            deviceId: deviceId, externalUsername: user, integrationId: integrationId,
            companyName: integration["companyName"] as? String ?? "", brandColor: integration["color"] as? String ?? "#007AFF",
            hardwareKey: hw["registered"] as? Bool ?? false, attestation: hw["attestation"] as? String
        )
        keychain[.deviceId] = deviceId
        keychain[.deviceSecret] = secret
        keychain[.enrollment] = (try? JSONEncoder().encode(enrolled)).flatMap { String(data: $0, encoding: .utf8) }
        keychain[.owner] = Bundle.main.bundleIdentifier
        guard keychain[.deviceSecret] == secret else {
            // An unsigned build has no Keychain: nothing could be kept, so nothing would work.
            keychain.clearAll()
            throw TouchqueError.enrollment(code: "keychain_unavailable", message: "The Keychain is not available to this app (is it code-signed?).")
        }
        if let logo = integration["logo"] as? String { TQBrandLogo.save(dataURL: logo) }
        enrollment = enrolled
        keysLost = false
        if config?.connectInForeground == true { socket.connect() }
        await sync()
        return enrolled
    }

    /// The user signs out of your app: this phone stops approving for them.
    public func unenroll() async {
        guard config != nil else { return }
        if enrollment != nil { _ = try? await api.signed("POST", "/mobile/me/unenroll", body: [:]) }
        clearLocal(reason: "signed_out")
    }

    /// Asks Touchque whether this phone is still the user's approver (your
    /// backend may have enrolled a new phone or removed this one).
    public func refreshEnrollment() async {
        guard config != nil, enrollment != nil else { return }
        do {
            let me = try await api.signed("GET", "/mobile/me")
            if me["enrolled"] as? Bool == false { clearLocal(reason: me["reason"] as? String ?? "unlinked") }
        } catch TouchqueError.server(let status, let code, _) where Self.isUnlinked(status: status, code: code) {
            clearLocal(reason: "unlinked")
        } catch {}
    }

    /// The server's word that this phone's device is gone: a device it no
    /// longer knows, a secret that no longer matches, not an SDK device. A
    /// phone clock set wrong (TIMESTAMP_EXPIRED), a reused nonce or a proxy's
    /// own 401 / 403 / 404 are not, and the enrollment stays.
    static let unlinkedCodes: Set<String> = ["DEVICE_NOT_REGISTERED", "DEVICE_SECRET_MISSING", "SIGNATURE_INVALID", "not_mobile_device"]

    static func isUnlinked(status: Int, code: String?) -> Bool {
        [401, 403, 404].contains(status) && unlinkedCodes.contains(code ?? "")
    }

    private func clearLocal(reason: String) {
        let wasEnrolled = enrollment != nil
        socket?.disconnect()
        socket?.forgetRequests()
        keychain?.clearAll()
        secondThought.clear()
        TQBrandLogo.clear()
        enrollment = nil
        requests = []
        dueReconfirmation = nil
        if wasEnrolled { onUnenrolled?(reason) }
    }

    /// After enrollment and at each launch: integrity report, key health, the
    /// offline key, the push token.
    private func sync() async {
        await refreshEnrollment()
        guard enrollment != nil else { return }
        if hardwareKey.exists && hardwareKey.isInvalidated {
            keysLost = true
            _ = try? await api.signed("POST", "/device/hardware-key/lost", body: ["reason": "passcode_removed"])
            return
        }
        _ = try? await api.signed("POST", "/device/integrity", body: [
            "jailbroken": TQIntegrity.isJailbroken(), "tampered": false, "proxy": TQIntegrity.isProxyConfigured(),
            "debugger": TQIntegrity.isBeingDebugged(), "simulator": TQIntegrity.isSimulator,
            "appVersion": TQPosture.appVersion() ?? "", "osVersion": UIDevice.current.systemVersion,
        ])
        if let token = pendingPushToken { await sendPushToken(token) }
        await syncOfflineKey()
        checkSecondThought()
    }

    private func syncOfflineKey() async {
        guard let publicKey = try? offline.publicKey() else { return }
        do {
            let r = try await api.signed("POST", "/device/offline-key", body: ["publicKey": publicKey])
            pinOffline(r)
            needsOfflineProof = false
        } catch TouchqueError.server(409, let code, _) where code == "offline_key_proof_required" {
            needsOfflineProof = hardwareKey.exists
        } catch {}
    }

    private func pinOffline(_ r: [String: Any]) {
        guard let kid = r["kid"] as? String, let kem = r["serverKemPublic"] as? String, let sig = r["serverSigPublic"] as? String else { return }
        offline.config = OfflineSignConfig(kid: kid, serverKemPublic: kem, serverSigPublic: sig)
    }

    /// The server asked for the hardware key's signature over the offline key:
    /// signed with the approval's own LAContext (no second prompt).
    private func enrollOfflineKey(context: LAContext) async {
        guard needsOfflineProof, let deviceId = keychain[.deviceId], let publicKey = try? offline.publicKey() else { return }
        needsOfflineProof = false
        do {
            let challenge = try await api.signed("POST", "/device/hardware-key/challenge", body: [:])["challenge"] as? String ?? ""
            guard let signature = hardwareKey.sign(TQCrypto.offlineKeyMessage(deviceId: deviceId, challenge: challenge, publicKey: publicKey), context: context) else {
                needsOfflineProof = true
                return
            }
            pinOffline(try await api.signed("POST", "/device/offline-key", body: ["publicKey": publicKey, "challenge": challenge, "signature": signature]))
        } catch {
            needsOfflineProof = true
        }
    }

    // MARK: - Push (your app's APNs token)

    /// Hand over your app's APNs token. Touchque pushes to it with the APNs
    /// key your workspace gave it, or puts it in the MOBILE_PUSH webhook so
    /// your backend pushes to exactly this phone.
    public func setPushToken(_ deviceToken: Data) {
        setPushToken(deviceToken.map { String(format: "%02x", $0) }.joined())
    }

    public func setPushToken(_ token: String) {
        pendingPushToken = token
        guard enrollment != nil else { return }
        Task { await sendPushToken(token) }
    }

    private func sendPushToken(_ token: String) async {
        if (try? await api.signed("POST", "/device/push-token", body: ["pushToken": token, "platform": "ios"])) != nil {
            pendingPushToken = nil
        }
    }

    /// Whether a notification's payload is Touchque's (the "touchque" key your backend copied from the webhook).
    public nonisolated static func isTouchquePush(_ userInfo: [AnyHashable: Any]) -> Bool {
        payload(userInfo) != nil
    }

    /// Pass every notification here (received in the foreground, tapped, or a
    /// background push). Returns false when it is not Touchque's. The request
    /// itself comes over the encrypted connection, never in the push.
    @discardableResult
    public func handlePush(_ userInfo: [AnyHashable: Any]) -> Bool {
        guard let p = Self.payload(userInfo) else { return false }
        guard config != nil, let enrollment, p["did"] as? String == enrollment.deviceId else { return true }
        if socket.isSecure {
            // Already connected: the request was delivered live (or is on its way).
            return true
        }
        socket.connect()
        return true
    }

    nonisolated static func payload(_ userInfo: [AnyHashable: Any]) -> [String: Any]? {
        let raw = userInfo["touchque"]
        if let dict = raw as? [String: Any], dict["v"] != nil { return dict }
        if let text = raw as? String, let data = text.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any], dict["v"] != nil { return dict }
        return nil
    }

    // MARK: - Connection

    public func connect() {
        guard config != nil, enrollment != nil, !keysLost else { return }
        socket.connect()
    }

    public func disconnect() {
        socket?.disconnect()
    }

    private func observeLifecycle() {
        observers.forEach(NotificationCenter.default.removeObserver)
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    guard let self, self.enrollment != nil else { return }
                    if self.config?.connectInForeground == true { self.socket.connect() }
                    await self.refreshEnrollment()
                    self.checkSecondThought()
                }
            },
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in self?.socket.disconnect() }
            },
            center.addObserver(forName: TQCoachingSignals.callEnded, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in self?.checkSecondThought() }
            },
        ]
    }

    // MARK: - Decisions

    /// Approves `request` after Face ID / Touch ID / passcode. `number`: the
    /// number the other screen shows (number matching). `code`: the code the
    /// user received, when the request asks for one. `answers`: the user's
    /// yes (true) / no (false) to each of `request.questions`, by question id.
    /// The Secure Enclave signs the request, its type, the number and the
    /// details as shown; the call and screen-share context, the answers and
    /// the phone's posture are signed with it.
    @discardableResult
    public func approve(_ request: TouchqueRequest, number: String? = nil, code: String? = nil, answers: [String: Bool] = [:]) async throws -> TouchqueOutcome {
        try require()
        guard let config, enrollment != nil else { throw TouchqueError.notEnrolled }
        let current = requests.first { $0.id == request.id } ?? request
        guard current.mirror?.isPhishing != true else { throw TouchqueError.phishingSite }
        var typed: String?
        if current.asksNumber {
            let digits = (number ?? "").filter(\.isNumber)
            guard digits.count == current.numberDigits else { throw TouchqueError.invalidNumber }
            typed = digits
        }
        var answered: String?
        if !current.questions.isEmpty {
            guard let a = TQCrypto.answersString(current.questions, answers) else { throw TouchqueError.unansweredQuestions }
            answered = a
        }
        var reply: String?
        if let spec = current.codeReply {
            guard let clean = TQCodeReply.clean(code ?? "", spec: spec) else { throw TouchqueError.invalidCode }
            reply = try TQCodeReply.seal(code: clean, to: spec, requestId: current.id)
        }
        guard let context = await TQBiometrics.authenticate(reason: config.authenticationReason(current)) else {
            throw TouchqueError.authenticationCancelled
        }
        // Taken after the user authenticated: what was true at the moment of the tap.
        let ctx = current.callAware ? TQCoachingSignals.shared.snapshot().canonical : nil
        var payload: [String: Any] = ["requestId": current.id]
        if hardwareKey.exists {
            guard let sig = hardwareKey.sign(TQCrypto.approvalMessage(requestId: current.id, type: current.type, challengeCode: typed, details: current.details), context: context) else {
                throw TouchqueError.hardwareKeyUnavailable
            }
            payload["hardwareSig"] = sig
            if let ctx, let ctxSig = hardwareKey.sign(VishingShield.ctxMessage(requestId: current.id, ctx: ctx), context: context) {
                payload["ctxSig"] = ctxSig
            }
            if let answered {
                guard let answersSig = hardwareKey.sign(TQCrypto.answersMessage(requestId: current.id, answers: answered), context: context) else {
                    throw TouchqueError.hardwareKeyUnavailable
                }
                payload["answersSig"] = answersSig
            }
            if let posture = TQPosture.snapshot(sdkVersion: Self.version),
               let postureSig = hardwareKey.sign(TQCrypto.postureMessage(requestId: current.id, posture: posture), context: context) {
                payload["posture"] = posture
                payload["postureSig"] = postureSig
            }
        }
        if let ctx { payload["ctx"] = ctx }
        if let typed { payload["challengeCode"] = typed }
        if let reply { payload["reply"] = reply }
        if let answered { payload["answers"] = answered }
        if let secret = keychain[.deviceSecret] {
            let ts = TQCrypto.timestamp()
            payload["biometricTs"] = ts
            payload["biometricSig"] = TQCrypto.biometricApprovalSignature(requestId: current.id, timestamp: ts, secret: secret)
        }
        // A provisional approval is asked about again later: because of the call / shared screen, or of an answer.
        let coached = ctx.map { $0.contains("call=active") || $0.contains("call=recent") || $0.contains("capture=1") || $0.contains("remote=1") } ?? false
        approving[current.id] = (current, coached || answered == nil ? ctx : "answers")
        let outcome = await send("approve_login", requestId: current.id, payload: payload)
        if needsOfflineProof { Task { await self.enrollOfflineKey(context: context) } }
        return outcome
    }

    /// Rejects `request`. `.notMe` and `.coached` also freeze the user's
    /// approvals and tell your backend (a likely account-takeover or scam call).
    @discardableResult
    public func reject(_ request: TouchqueRequest, reason: TouchqueRejectReason = .decline) async throws -> TouchqueOutcome {
        try require()
        guard enrollment != nil else { throw TouchqueError.notEnrolled }
        var payload: [String: Any] = ["requestId": request.id]
        if reason != .decline { payload["reason"] = reason.rawValue }
        return await send("reject_login", requestId: request.id, payload: payload)
    }

    /// Sends an answer once the encrypted channel is up and waits for the
    /// server's word (internal for the tests).
    func send(_ event: String, requestId: String, payload: [String: Any]) async -> TouchqueOutcome {
        await withCheckedContinuation { (continuation: CheckedContinuation<TouchqueOutcome, Never>) in
            waiters[requestId]?.continuation.resume(returning: .refusal(code: "SUPERSEDED", message: "Another answer was sent."))
            let attempt = UUID()
            waiters[requestId] = (attempt, continuation)
            var payload = payload
            socket.whenSecure { [weak self] in
                // An answer that already ended (timed out, replaced by another) is never sent late.
                guard let self, self.waiters[requestId]?.attempt == attempt else { return }
                if let token = self.socket.approvalToken(for: requestId) { payload["approvalToken"] = token }
                if !self.socket.emitEncrypted(event, payload) {
                    self.finish(requestId, .refusal(code: "NOT_CONNECTED", message: TouchqueError.notConnected.localizedDescription), attempt: attempt)
                }
            }
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 25_000_000_000)
                self?.finish(requestId, .refusal(code: "TIMEOUT", message: TouchqueError.timeout.localizedDescription), attempt: attempt)
            }
        }
    }

    /// `attempt`: the SDK's own refusal (a timeout, no channel), which ends only
    /// that answer and only while it waits. Without it the outcome is the
    /// server's, and it still counts after the SDK stopped waiting: an approval
    /// confirmed just after the timeout leaves the screen too. A retryable
    /// outcome (`TouchqueOutcome.isRetryable`) keeps the request.
    private func finish(_ requestId: String, _ outcome: TouchqueOutcome, attempt: UUID? = nil) {
        if let attempt, waiters[requestId]?.attempt != attempt { return }
        let waiter = waiters.removeValue(forKey: requestId)?.continuation
        let retryable = outcome.isRetryable
        guard waiter != nil || (!retryable && requests.contains { $0.id == requestId }) else { return }
        if case .approved(let provisional) = outcome, provisional, let item = approving[requestId] {
            secondThought.add(TouchqueReconfirmation(requestId: requestId, title: item.request.title, companyName: item.request.companyName,
                                                      approvedAt: Date(), context: item.ctx))
            scheduleSecondThought()
        }
        // Kept past a timeout: the server's late answer still needs what was approved.
        if !retryable {
            approving[requestId] = nil
            requests.removeAll { $0.id == requestId }
        }
        onOutcome?(requestId, outcome)
        waiter?.resume(returning: outcome)
    }

    // MARK: - Second Thought ("Was this you?")

    /// Answers a due reconfirmation. `yes`: signed "it was me" (refused while a
    /// call is still going on). `no`: the approval is taken back as coached,
    /// the user's approvals are frozen and your backend is told.
    public func reconfirm(_ item: TouchqueReconfirmation, yes: Bool) async throws {
        try require()
        if yes && TQCoachingSignals.shared.isCallActive { throw TouchqueError.server(status: 409, code: "call_active", message: "Finish the call first.") }
        let reason = yes ? "Confirm it was you: \(item.title)" : "Take back: \(item.title)"
        guard let context = await TQBiometrics.authenticate(reason: reason) else { throw TouchqueError.authenticationCancelled }
        let path = "/device/approvals/\(TQAPIClient.pathSegment(item.requestId))/" + (yes ? "reconfirm" : "revoke")
        var body: [String: Any]
        if yes {
            let ctx = TQCoachingSignals.shared.snapshot().canonical
            body = ["ctx": ctx]
            if hardwareKey.exists {
                guard let sig = hardwareKey.sign(VishingShield.reconfirmMessage(requestId: item.requestId, ctx: ctx), context: context) else { throw TouchqueError.hardwareKeyUnavailable }
                body["signature"] = sig
            }
        } else {
            body = ["reason": "COACHED"]
            if hardwareKey.exists {
                guard let sig = hardwareKey.sign(VishingShield.revokeMessage(requestId: item.requestId, reason: "COACHED"), context: context) else { throw TouchqueError.hardwareKeyUnavailable }
                body["signature"] = sig
            }
        }
        do {
            _ = try await api.signed("POST", path, body: body)
        } catch TouchqueError.server(let status, let code, _) where (status == 404 || status == 409 || status == 410) && code != "call_active" {
            // No longer provisional (already confirmed, taken back or expired).
        }
        secondThought.remove(item.requestId)
        dueReconfirmation = nil
        checkSecondThought()
    }

    /// Ask again later (it stays pending for up to 12 hours).
    public func postponeReconfirmation() {
        dueReconfirmation = nil
    }

    public var pendingReconfirmations: [TouchqueReconfirmation] { secondThought.all }

    private func checkSecondThought() {
        scheduleSecondThought()
        guard dueReconfirmation == nil, requests.isEmpty else { return }
        let signals = TQCoachingSignals.shared
        dueReconfirmation = secondThought.all.first {
            TQSecondThought.isDue($0, now: Date(), callActive: signals.isCallActive, lastCallEndedAt: signals.lastCallEndedAt)
        }
    }

    private func scheduleSecondThought() {
        timers.forEach { $0.invalidate() }
        let now = Date()
        guard let next = secondThought.all.map({ $0.approvedAt.addingTimeInterval(TQSecondThought.reminderDelay) }).filter({ $0 > now }).min() else { return }
        timers = [Timer.scheduledTimer(withTimeInterval: next.timeIntervalSince(now) + 1, repeats: false) { [weak self] _ in
            Task { @MainActor in self?.checkSecondThought() }
        }]
    }

    // MARK: - Offline codes

    /// A time-based code for when the phone is offline (after Face ID / Touch ID).
    public func offlineCode() async throws -> TouchqueOfflineCode {
        try await offlineCodeGenerator().code()
    }

    /// One Face ID / Touch ID, then a fresh code every 30 seconds for as long
    /// as you keep the generator (keep it only while the code is on screen).
    public func offlineCodeGenerator() async throws -> TouchqueOfflineCodeGenerator {
        try require()
        guard let enrollment else { throw TouchqueError.notEnrolled }
        guard let context = await TQBiometrics.authenticate(reason: "Show your offline code") else { throw TouchqueError.authenticationCancelled }
        let key = try offline.deriveK(deviceId: enrollment.deviceId, context: context)
        return TouchqueOfflineCodeGenerator(key: key, integrationId: enrollment.integrationId, externalUsername: enrollment.externalUsername)
    }

    /// Opens a Touchque offline QR (scanned by your app) without any prompt.
    public func openOfflineQR(_ text: String) throws -> TouchqueOfflineChallenge {
        try require()
        guard let enrollment else { throw TouchqueError.notEnrolled }
        let b = try offline.open(qr: text, integrationId: enrollment.integrationId, externalUsername: enrollment.externalUsername)
        return TouchqueOfflineChallenge(
            id: b.cid, companyName: b.aud, externalUsername: b.usr, type: b.type, title: b.tn, critical: b.crit,
            details: b.det.map { .init(label: $0.label, value: $0.value) }, location: b.ctx.loc, device: b.ctx.dev, ip: b.ctx.ip,
            expiresAt: Date(timeIntervalSince1970: TimeInterval(b.exp)), numberChoices: b.nm, raw: b
        )
    }

    /// The code to type on the other screen, after Face ID / Touch ID.
    /// `pick`: with number matching, the number the user chose.
    public func offlineQRCode(for challenge: TouchqueOfflineChallenge, pick: String? = nil) async throws -> String {
        try require()
        guard let enrollment else { throw TouchqueError.notEnrolled }
        guard let context = await TQBiometrics.authenticate(reason: "Approve: \(challenge.title)") else { throw TouchqueError.authenticationCancelled }
        let key = try offline.deriveK(deviceId: enrollment.deviceId, context: context)
        let code = TQOffline.code(key: key, message: TQOffline.codeMessage(challenge.raw, pick: pick))
        return "\(code.prefix(3))-\(code.suffix(4))"
    }

    /// The workspace logo Touchque sent at enrollment (when your theme sets none).
    public var serverLogo: UIImage? { TQBrandLogo.load() }
}

// MARK: - Socket events

extension Touchque: TQSocketDelegate {
    private static let socketLog = Logger(subsystem: "com.touchque.sdk", category: "socket")

    /// The server's text for the log: printable ASCII only, at most 200 characters.
    nonisolated static func loggable(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.filter { $0.value >= 0x20 && $0.value < 0x7F }.prefix(200)))
    }

    nonisolated func socketStateChanged(_ state: TouchqueConnectionState) {
        Task { @MainActor in self.connectionState = state }
    }

    nonisolated func socketReceivedRequest(_ request: TouchqueRequest) {
        Task { @MainActor in
            guard !request.isExpired else { return }
            let signals = TQCoachingSignals.shared.snapshot()
            self.onCall = signals.call == .active
            self.screenShared = signals.capture == .on
            if let i = self.requests.firstIndex(where: { $0.id == request.id }) {
                self.requests[i] = request
            } else {
                self.requests.insert(request, at: 0)
                self.onRequest?(request)
                self.dueReconfirmation = nil
            }
            // Gone when its time is up.
            let id = request.id
            Timer.scheduledTimer(withTimeInterval: request.timeRemaining + 0.5, repeats: false) { [weak self] _ in
                Task { @MainActor in self?.requests.removeAll { $0.id == id && $0.isExpired } }
            }
        }
    }

    nonisolated func socketRequestUpdated(id: String, risk: TouchqueRequest.Risk?, mirror: TouchqueRequest.Mirror?) {
        Task { @MainActor in
            guard let i = self.requests.firstIndex(where: { $0.id == id }) else { return }
            if let risk { self.requests[i].risk = risk }
            // A phishing verdict is never taken back on this screen.
            if let mirror, self.requests[i].mirror?.isPhishing != true { self.requests[i].mirror = mirror }
        }
    }

    nonisolated func socketApproved(id: String, provisional: Bool) {
        Task { @MainActor in self.finish(id, .approved(provisional: provisional)) }
    }

    nonisolated func socketRejected(id: String) {
        Task { @MainActor in self.finish(id, .rejected) }
    }

    /// `terminal: false`: the server keeps the request pending (and its approval
    /// token), so the request stays here too, whatever the code.
    nonisolated func socketRefused(message: String, code: String?, requestId: String?, terminal: Bool?) {
        Task { @MainActor in
            guard let requestId else {
                // A refusal of no request (the key exchange, the join...): no request to end, but never silent.
                let what = Self.loggable(code ?? "-"), why = Self.loggable(message)
                Self.socketLog.error("Touchque refused on the connection: \(what, privacy: .public) \(why, privacy: .public)")
                return
            }
            self.finish(requestId, .refusal(code: code, message: message, terminal: terminal))
        }
    }
}

/// Time-based offline codes from a key derived once (see `Touchque.offlineCodeGenerator`).
public final class TouchqueOfflineCodeGenerator: Sendable {
    private let key: SymmetricKey
    private let integrationId: String
    private let externalUsername: String

    init(key: SymmetricKey, integrationId: String, externalUsername: String) {
        self.key = key
        self.integrationId = integrationId
        self.externalUsername = externalUsername
    }

    /// The code for now, on Touchque's clock when the phone has reached it since it restarted.
    public func code(at wallClock: Date = Date()) -> TouchqueOfflineCode {
        let clock = TQTimeAnchor.shared.now(wallClock: wallClock)
        let step = Int(clock.date.timeIntervalSince1970) / TQOffline.stepSeconds
        let code = TQOffline.code(key: key, message: TQOffline.totpMessage(iid: integrationId, usr: externalUsername, step: step, anchored: clock.anchored))
        let offset = wallClock.timeIntervalSince(clock.date)
        return TouchqueOfflineCode(
            code: code,
            validUntil: Date(timeIntervalSince1970: TimeInterval((step + 1) * TQOffline.stepSeconds)).addingTimeInterval(offset),
            anchored: clock.anchored,
            clockSkew: clock.anchored ? offset : nil
        )
    }
}

/// The workspace logo sent at enrollment, as a file in Application Support.
enum TQBrandLogo {
    static var url: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("Touchque", isDirectory: true).appendingPathComponent("logo.img")
    }

    static func save(dataURL: String) {
        guard let url, let comma = dataURL.firstIndex(of: ","), dataURL.hasPrefix("data:"),
              let data = Data(base64Encoded: String(dataURL[dataURL.index(after: comma)...])) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: url, options: .completeFileProtectionUntilFirstUserAuthentication)
    }

    static func load() -> UIImage? {
        guard let url, let data = try? Data(contentsOf: url) else { return nil }
        return UIImage(data: data)
    }

    static func clear() {
        if let url { try? FileManager.default.removeItem(at: url) }
    }
}
