//
//  TouchqueBridge.swift
//  TouchqueBridge
//
//  One string-keyed API over Touchque and TouchqueUI for cross-platform
//  wrappers (React Native, Flutter, …). Arguments and results are plain
//  dictionaries, arrays, strings, numbers and booleans; dates are
//  milliseconds since 1970; absent values are NSNull. A wrapper only moves
//  messages: `call(method, args)` in, `emit(event, body)` out.
//
//  Events: "state" (a full snapshot, after any change), "request" (a new
//  request), "outcome" ({ requestId, outcome }), "unenrolled" ({ reason }).
//

import Combine
import Foundation
import SwiftUI
import UIKit
#if !TOUCHQUE_COCOAPODS
import Touchque
import TouchqueUI
#endif

/// A failed call: `code` is stable (e.g. "authentication_cancelled",
/// "not_enrolled", "invalid_number", "insecure_base_url", "tls_pin_mismatch",
/// an offline code such as "offline_not_ready", a server code), `message` is
/// for people.
public struct TouchqueBridgeError: Error, Equatable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

@MainActor
public final class TouchqueBridge {
    public static let shared = TouchqueBridge()

    /// Set by the wrapper: forwards an event to JavaScript / Dart.
    public var emit: ((String, [String: Any]) -> Void)?

    private var configuredWith: String?
    private var generators: [String: TouchqueOfflineCodeGenerator] = [:]
    private var challenges: [String: TouchqueOfflineChallenge] = [:]
    private var presenter: TQBridgePresenter?
    private var stateObserver: AnyCancellable?
    private var statePending = false

    private init() {}

    // MARK: - Calls

    public func call(_ method: String, _ args: [String: Any] = [:]) async throws -> Any {
        let tq = Touchque.shared
        do {
            switch method {
            case "configure":
                try configure(args)
                return state()
            case "state":
                return state()
            case "enroll":
                return Self.encode(try await tq.enroll(token: try Self.string(args, "token")))
            case "unenroll":
                await tq.unenroll()
                return NSNull()
            case "refreshEnrollment":
                await tq.refreshEnrollment()
                return Self.null(tq.enrollment.map(Self.encode))
            case "setPushToken":
                tq.setPushToken(try Self.string(args, "token"))
                return NSNull()
            case "handlePush":
                return tq.handlePush(args["data"] as? [AnyHashable: Any] ?? [:])
            case "isTouchquePush":
                return Touchque.isTouchquePush(args["data"] as? [AnyHashable: Any] ?? [:])
            case "connect":
                tq.connect()
                return NSNull()
            case "disconnect":
                tq.disconnect()
                return NSNull()
            case "approve":
                let request = try pending(args)
                let answers = (args["answers"] as? [String: Any] ?? [:]).compactMapValues { ($0 as? NSNumber)?.boolValue }
                let outcome = try await tq.approve(request, number: Self.text(args["number"]), code: Self.text(args["code"]), answers: answers)
                return Self.encode(outcome)
            case "reject":
                let request = try pending(args)
                return Self.encode(try await tq.reject(request, reason: try Self.rejectReason(args["reason"])))
            case "reconfirm":
                let id = try Self.string(args, "requestId")
                guard let item = tq.pendingReconfirmations.first(where: { $0.requestId == id }) else {
                    throw TouchqueBridgeError(code: "reconfirmation_not_found", message: "Nothing to confirm for this request any more.")
                }
                try await tq.reconfirm(item, yes: (args["yes"] as? NSNumber)?.boolValue ?? false)
                return NSNull()
            case "postponeReconfirmation":
                tq.postponeReconfirmation()
                return NSNull()
            case "offlineCode":
                return Self.encode(try await tq.offlineCode())
            case "startOfflineCodes":
                let generator = try await tq.offlineCodeGenerator()
                let handle = UUID().uuidString
                generators[handle] = generator
                return ["handle": handle, "code": Self.encode(generator.code())]
            case "nextOfflineCode":
                guard let generator = generators[try Self.string(args, "handle")] else {
                    throw TouchqueBridgeError(code: "offline_codes_stopped", message: "Show the offline code again.")
                }
                return Self.encode(generator.code())
            case "stopOfflineCodes":
                generators[try Self.string(args, "handle")] = nil
                return NSNull()
            case "openOfflineQR":
                let challenge = try tq.openOfflineQR(try Self.string(args, "text"))
                challenges[challenge.id] = challenge
                return Self.encode(challenge)
            case "offlineQRCode":
                guard let challenge = challenges[try Self.string(args, "challengeId")] else {
                    throw TouchqueBridgeError(code: "challenge_not_found", message: "Scan the code again.")
                }
                return try await tq.offlineQRCode(for: challenge, pick: Self.text(args["pick"]))
            case "presentApprovals":
                presenter?.stop()
                presenter = TQBridgePresenter(theme: Self.theme(args["theme"] as? [String: Any] ?? [:]))
                presenter?.start()
                return NSNull()
            case "dismissApprovals":
                presenter?.stop()
                presenter = nil
                return NSNull()
            case "showOfflineCode":
                TQBridgePresenter.showOfflineCode(theme: Self.theme(args["theme"] as? [String: Any] ?? [:]))
                return NSNull()
            case "simulateCall":
                // iOS: launch the app with `-touchqueSimulateCall active` (DEBUG builds).
                return false
            default:
                throw TouchqueBridgeError(code: "unknown_method", message: "Touchque has no method \"\(method)\".")
            }
        } catch let error as TouchqueError {
            throw Self.bridgeError(error)
        }
    }

    // MARK: - Setup and state

    /// Refuses a `baseUrl` that is not https (`insecure_base_url`; plain http only
    /// for localhost, 127.0.0.1, ::1 and 10.0.2.2 in a debug build), as Android does.
    private func configure(_ args: [String: Any]) throws {
        let signature = Self.canonical(args)
        guard signature != configuredWith else { return } // a JavaScript reload calls it again
        var config = TouchqueConfiguration()
        if let text = Self.text(args["baseUrl"]) {
            guard let url = URL(string: text) else { throw Self.bridgeError(.insecureBaseURL) }
            config.baseURL = url
        }
        if let service = Self.text(args["keychainService"]) { config.keychainService = service }
        if let group = Self.text(args["keychainAccessGroup"]) { config.keychainAccessGroup = group }
        if let live = args["connectInForeground"] as? NSNumber { config.connectInForeground = live.boolValue }
        if let template = Self.text(args["promptTitle"]) {
            config.authenticationReason = { Self.fill(template, $0) }
        }
        let tq = Touchque.shared
        try tq.configure(config)
        configuredWith = signature
        tq.onRequest = { [weak self] request in self?.emit?("request", ["request": Self.encode(request)]) }
        tq.onOutcome = { [weak self] id, outcome in self?.emit?("outcome", ["requestId": id, "outcome": Self.encode(outcome)]) }
        tq.onUnenrolled = { [weak self] reason in self?.emit?("unenrolled", ["reason": reason]) }
        stateObserver = tq.objectWillChange.sink { [weak self] _ in self?.scheduleState() }
    }

    /// objectWillChange fires before the change: read the values on the next turn, once per burst.
    private func scheduleState() {
        guard !statePending else { return }
        statePending = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.statePending = false
            self.emit?("state", self.state())
        }
    }

    public func state() -> [String: Any] {
        let tq = Touchque.shared
        return [
            "platform": "ios",
            "version": Touchque.version,
            "enrollment": Self.null(tq.enrollment.map(Self.encode)),
            "requests": tq.requests.map(Self.encode),
            "connectionState": tq.connectionState.rawValue,
            "dueReconfirmation": Self.null(tq.dueReconfirmation.map(Self.encode)),
            "pendingReconfirmations": tq.pendingReconfirmations.map(Self.encode),
            "onCall": tq.onCall,
            "screenShared": tq.screenShared,
            "keysLost": tq.keysLost,
        ]
    }

    private func pending(_ args: [String: Any]) throws -> TouchqueRequest {
        let id = try Self.string(args, "requestId")
        guard let request = Touchque.shared.requests.first(where: { $0.id == id }) else {
            throw TouchqueBridgeError(code: "request_not_found", message: "This request is no longer waiting (answered or expired).")
        }
        return request
    }

    // MARK: - Encoding

    static func encode(_ r: TouchqueRequest) -> [String: Any] {
        [
            "id": r.id, "type": r.type, "title": r.title, "summary": r.summary, "critical": r.critical,
            "externalUsername": r.externalUsername, "integrationId": r.integrationId, "companyName": r.companyName,
            "brandColor": r.brandColor, "referenceId": null(r.referenceId),
            "createdAt": ms(r.createdAt), "expiresAt": ms(r.expiresAt),
            "details": r.details.map { ["label": $0.label, "value": $0.value] },
            "origin": [
                "location": null(r.origin.location), "ip": null(r.origin.ip), "browser": null(r.origin.browser),
                "os": null(r.origin.os), "deviceType": null(r.origin.deviceType), "summary": null(r.origin.summary),
            ],
            "numberDigits": null(r.numberDigits),
            "risk": null(r.risk.map { ["level": $0.level, "reasons": $0.reasons] as [String: Any] }),
            "mirror": null(r.mirror.map { ["verdict": $0.verdict, "host": null($0.host), "isPhishing": $0.isPhishing] as [String: Any] }),
            "codeReply": null(r.codeReply.map {
                ["channel": null($0.channel), "target": null($0.target), "minLength": $0.minLength, "maxLength": $0.maxLength, "numeric": $0.numeric] as [String: Any]
            }),
            "callAware": r.callAware,
            "questions": r.questions.map { ["id": $0.id, "text": $0.text] },
        ]
    }

    static func encode(_ e: TouchqueEnrollment) -> [String: Any] {
        [
            "deviceId": e.deviceId, "externalUsername": e.externalUsername, "integrationId": e.integrationId,
            "companyName": e.companyName, "brandColor": e.brandColor, "hardwareKey": e.hardwareKey, "attestation": null(e.attestation),
        ]
    }

    /// A refused outcome says whether it is `retryable`: nothing was decided and
    /// the request stays in `requests` (`TouchqueOutcome.isRetryable`).
    static func encode(_ o: TouchqueOutcome) -> [String: Any] {
        switch o {
        case .approved(let provisional): return ["status": "approved", "provisional": provisional]
        case .rejected: return ["status": "rejected"]
        case .refused(let code, let message, let retryable):
            return ["status": "refused", "code": null(code), "message": message, "retryable": retryable]
        }
    }

    static func encode(_ r: TouchqueReconfirmation) -> [String: Any] {
        [
            "requestId": r.requestId, "title": r.title, "companyName": r.companyName, "approvedAt": ms(r.approvedAt),
            "context": null(r.context), "situation": r.situation,
        ]
    }

    static func encode(_ c: TouchqueOfflineCode) -> [String: Any] {
        [
            "code": c.code, "formatted": c.formatted, "validUntil": ms(c.validUntil), "anchored": c.anchored,
            "clockSkewMs": null(c.clockSkew.map { Int(($0 * 1000).rounded()) }),
        ]
    }

    static func encode(_ c: TouchqueOfflineChallenge) -> [String: Any] {
        [
            "id": c.id, "companyName": c.companyName, "externalUsername": c.externalUsername, "type": c.type, "title": c.title,
            "critical": c.critical, "details": c.details.map { ["label": $0.label, "value": $0.value] },
            "location": null(c.location), "device": null(c.device), "ip": null(c.ip), "expiresAt": ms(c.expiresAt),
            "numberChoices": null(c.numberChoices),
        ]
    }

    static func bridgeError(_ e: TouchqueError) -> TouchqueBridgeError {
        let message = e.errorDescription ?? "Touchque failed."
        switch e {
        case .notConfigured: return .init(code: "not_configured", message: message)
        case .insecureBaseURL: return .init(code: "insecure_base_url", message: message)
        case .notEnrolled: return .init(code: "not_enrolled", message: message)
        case .alreadyEnrolled: return .init(code: "already_enrolled", message: message)
        case .enrollment(let code, _): return .init(code: code, message: message)
        case .server(_, let code, _): return .init(code: code ?? "server_error", message: message)
        case .featureUnavailable(_, let reason, _): return .init(code: reason.rawValue, message: message)
        case .network: return .init(code: "network", message: message)
        case .tlsPinMismatch: return .init(code: "tls_pin_mismatch", message: message)
        case .authenticationCancelled: return .init(code: "authentication_cancelled", message: message)
        case .hardwareKeyUnavailable: return .init(code: "hardware_key_unavailable", message: message)
        case .notConnected: return .init(code: "not_connected", message: message)
        case .timeout: return .init(code: "timeout", message: message)
        case .invalidNumber: return .init(code: "invalid_number", message: message)
        case .invalidCode: return .init(code: "invalid_code", message: message)
        case .unansweredQuestions: return .init(code: "unanswered_questions", message: message)
        case .phishingSite: return .init(code: "phishing_site", message: message)
        case .offline(let failure): return .init(code: failure.rawValue, message: message)
        }
    }

    // MARK: - Theme

    /// A theme from plain values: colors "#RRGGBB" / "#RRGGBBAA", `cornerRadius`,
    /// `displayName`, `logo` (a data: URL, a file path or file: URL) and `strings`
    /// (any text by name; "%s" placeholders; maps such as `riskReasons` are merged).
    static func theme(_ d: [String: Any]) -> TouchqueTheme {
        var t = TouchqueTheme()
        if let c = color(d["accent"]) { t.accent = c }
        if let c = color(d["onAccent"]) { t.onAccent = c }
        if let c = color(d["background"]) { t.background = c }
        if let c = color(d["surface"]) { t.surface = c }
        if let c = color(d["text"]) { t.text = c }
        if let c = color(d["secondaryText"]) { t.secondaryText = c }
        if let c = color(d["danger"]) { t.danger = c }
        if let c = color(d["warning"]) { t.warning = c }
        if let c = color(d["success"]) { t.success = c }
        if let r = d["cornerRadius"] as? NSNumber { t.cornerRadius = CGFloat(r.doubleValue) }
        if let name = text(d["displayName"]) { t.displayName = name }
        if let logo = image(d["logo"]) { t.logo = Image(uiImage: logo) }
        if let s = d["strings"] as? [String: Any] { t.strings = strings(s) }
        return t
    }

    static func strings(_ d: [String: Any]) -> TouchqueStrings {
        var s = TouchqueStrings()
        for (key, value) in d {
            if let path = textKeys[key], let v = value as? String {
                s[keyPath: path] = v.replacingOccurrences(of: "%s", with: "%@")
            } else if let path = mapKeys[key], let v = value as? [String: Any] {
                for (k, item) in v { if let item = item as? String { s[keyPath: path][k] = item } }
            }
        }
        return s
    }

    private static let textKeys: [String: WritableKeyPath<TouchqueStrings, String>] = [
        "asking": \.asking, "approve": \.approve, "deny": \.deny, "notMe": \.notMe, "coached": \.coached,
        "typeNumber": \.typeNumber, "typeCode": \.typeCode, "expiresIn": \.expiresIn, "expired": \.expired, "from": \.from,
        "critical": \.critical, "onCallTitle": \.onCallTitle, "onCallBody": \.onCallBody,
        "screenSharedTitle": \.screenSharedTitle, "screenSharedBody": \.screenSharedBody,
        "phishingTitle": \.phishingTitle, "phishingBody": \.phishingBody, "riskTitle": \.riskTitle,
        "approved": \.approved, "approvedProvisional": \.approvedProvisional, "yes": \.yes, "no": \.no,
        "denied": \.denied, "reported": \.reported, "retry": \.retry, "tryAgain": \.tryAgain, "close": \.close,
        "reconfirmTitle": \.reconfirmTitle, "reconfirmBody": \.reconfirmBody, "reconfirmYes": \.reconfirmYes,
        "reconfirmNo": \.reconfirmNo, "reconfirmLater": \.reconfirmLater, "reconfirmDoneYes": \.reconfirmDoneYes,
        "reconfirmDoneNo": \.reconfirmDoneNo, "offlineTitle": \.offlineTitle, "offlineBody": \.offlineBody,
        "offlineShow": \.offlineShow, "offlineClockOff": \.offlineClockOff, "securedBy": \.securedBy,
    ]

    private static let mapKeys: [String: WritableKeyPath<TouchqueStrings, [String: String]>] = [
        "codeFrom": \.codeFrom, "riskReasons": \.riskReasons, "refused": \.refused, "reconfirmSituation": \.reconfirmSituation,
    ]

    static func color(_ value: Any?) -> Color? {
        guard var s = text(value)?.trimmingCharacters(in: .whitespaces) else { return nil }
        if s.hasPrefix("#") { s.removeFirst() }
        guard s.count == 6 || s.count == 8, let v = UInt64(s, radix: 16) else { return nil }
        let rgba = s.count == 6 ? (v << 8) | 0xFF : v
        return Color(.sRGB, red: Double((rgba >> 24) & 0xFF) / 255, green: Double((rgba >> 16) & 0xFF) / 255,
                     blue: Double((rgba >> 8) & 0xFF) / 255, opacity: Double(rgba & 0xFF) / 255)
    }

    static func image(_ value: Any?) -> UIImage? {
        guard let s = text(value) else { return nil }
        if s.hasPrefix("data:"), let comma = s.firstIndex(of: ","), let data = Data(base64Encoded: String(s[s.index(after: comma)...])) {
            return UIImage(data: data)
        }
        let path = s.hasPrefix("file:") ? URL(string: s)?.path : s
        return path.flatMap { UIImage(contentsOfFile: $0) }
    }

    // MARK: - Small helpers

    nonisolated static func fill(_ template: String, _ request: TouchqueRequest) -> String {
        template.replacingOccurrences(of: "{title}", with: request.title).replacingOccurrences(of: "{company}", with: request.companyName)
    }

    static func rejectReason(_ value: Any?) throws -> TouchqueRejectReason {
        switch text(value) ?? "decline" {
        case "decline": return .decline
        case "not_me": return .notMe
        case "coached": return .coached
        case let other: throw TouchqueBridgeError(code: "invalid_argument", message: "Unknown reject reason \"\(other)\".")
        }
    }

    static func string(_ args: [String: Any], _ key: String) throws -> String {
        guard let v = text(args[key]) else { throw TouchqueBridgeError(code: "invalid_argument", message: "\(key) is required.") }
        return v
    }

    static func text(_ value: Any?) -> String? {
        guard let s = value as? String, !s.isEmpty else { return nil }
        return s
    }

    static func null(_ value: Any?) -> Any { value ?? NSNull() }

    static func ms(_ date: Date) -> Int64 { Int64((date.timeIntervalSince1970 * 1000).rounded()) }

    static func canonical(_ args: [String: Any]) -> String {
        (try? JSONSerialization.data(withJSONObject: args, options: [.sortedKeys])).flatMap { String(data: $0, encoding: .utf8) } ?? UUID().uuidString
    }
}

// MARK: - Drop-in screens over a React Native / Flutter app

/// Presents TouchqueUI's approval and "Was this you?" screens modally over
/// whatever the app shows, one at a time, like `.touchqueApprovals()`.
@MainActor
final class TQBridgePresenter: NSObject, UIAdaptivePresentationControllerDelegate {
    private let theme: TouchqueTheme
    private var subscriptions: Set<AnyCancellable> = []
    private weak var current: UIViewController?
    private var showing = false

    init(theme: TouchqueTheme) {
        self.theme = theme
    }

    func start() {
        let tq = Touchque.shared
        tq.$requests.combineLatest(tq.$dueReconfirmation)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.update() }
            .store(in: &subscriptions)
    }

    func stop() {
        subscriptions = []
        current?.dismiss(animated: true)
        current = nil
        showing = false
    }

    private func update() {
        guard !showing, let top = Self.topViewController() else { return }
        let tq = Touchque.shared
        if let next = tq.requests.first(where: { !$0.isExpired }) {
            let host = UIHostingController(rootView: TouchqueApprovalView(request: next, theme: theme) { [weak self] _ in self?.finished() })
            host.isModalInPresentation = true
            present(host, on: top)
        } else if let due = tq.dueReconfirmation {
            let host = UIHostingController(rootView: TouchqueReconfirmView(item: due, theme: theme) { [weak self] in self?.finished() })
            host.sheetPresentationController?.detents = [.medium(), .large()]
            host.presentationController?.delegate = self
            present(host, on: top)
        }
    }

    private func present(_ controller: UIViewController, on top: UIViewController) {
        showing = true
        current = controller
        top.present(controller, animated: true)
    }

    private func finished() {
        guard let current else { return next() }
        current.dismiss(animated: true) { [weak self] in self?.next() }
    }

    private func next() {
        current = nil
        showing = false
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in self?.update() }
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        // "Was this you?" swiped away: ask again later.
        Touchque.shared.postponeReconfirmation()
        next()
    }

    static func showOfflineCode(theme: TouchqueTheme) {
        guard let top = topViewController() else { return }
        let host = UIHostingController(rootView: TouchqueOfflineCodeView(theme: theme))
        host.sheetPresentationController?.detents = [.medium()]
        host.sheetPresentationController?.prefersGrabberVisible = true
        top.present(host, animated: true)
    }

    static func topViewController() -> UIViewController? {
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
        var top = (windows.first { $0.isKeyWindow } ?? windows.first)?.rootViewController
        while let presented = top?.presentedViewController, !presented.isBeingDismissed { top = presented }
        return top
    }
}
