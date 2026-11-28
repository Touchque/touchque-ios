//
//  Models.swift
//  Touchque
//

import Foundation

/// A request your user is asked to approve: a sign-in, a protected action
/// (a new delivery address, a payment, sharing a record, moving miles…), an
/// AI agent's request or a recovery notice. Everything on it was rendered by
/// the Touchque server from what your backend sent; the approval signs the
/// details exactly as shown.
public struct TouchqueRequest: Identifiable, Equatable, Sendable {
    public struct Detail: Hashable, Sendable {
        public let label: String
        public let value: String
        public init(label: String, value: String) {
            self.label = label
            self.value = value
        }
    }

    /// What the server noticed about the request (never the score).
    public struct Risk: Equatable, Sendable {
        /// "none" | "elevated" | "high"
        public let level: String
        /// Known reason codes, most important first (see `TouchqueStrings.riskReasons`).
        public let reasons: [String]
        public var isHigh: Bool { level == "high" }
        public var isVisible: Bool { level != "none" || !reasons.isEmpty }
    }

    /// Mirror Alarm: the page that asked for this approval is not the real
    /// site (a phishing proxy). Approving is impossible; the server refuses it too.
    public struct Mirror: Equatable, Sendable {
        public let verdict: String
        /// ASCII / punycode host, to show as text only (never as a link).
        public let host: String?
        public var isPhishing: Bool { verdict == "proxy" }
    }

    /// The approver types a code back (e.g. a code sent by SMS); it is
    /// encrypted on the phone to the requester's one-time key.
    public struct CodeReply: Equatable, Sendable {
        /// "sms" | "whatsapp" | "email" | "app" | "backup" | "other"
        public let channel: String?
        /// Masked target, e.g. "+90 *** ** 26"
        public let target: String?
        public let minLength: Int
        public let maxLength: Int
        let key: Data
        public var numeric: Bool { ["sms", "whatsapp", "app"].contains(channel ?? "") }
    }

    /// A yes/no question asked before Approve (Second Thought).
    public struct Question: Equatable, Sendable {
        public let id: String
        public let text: String
    }

    /// Where the request came from (parsed from the requester's browser).
    public struct Origin: Equatable, Sendable {
        public let location: String?
        public let ip: String?
        public let browser: String?
        public let os: String?
        /// "mobile" | "tablet" | "desktop"
        public let deviceType: String?
        public var summary: String? {
            let parts = [browser, os].compactMap { $0 }
            return parts.isEmpty ? nil : parts.joined(separator: " · ")
        }
    }

    public let id: String
    /// The action type key ("LOGIN", "CHANGE_ADDRESS", …).
    public let type: String
    /// The action type's display name, e.g. "Change delivery address".
    public let title: String
    public let summary: String
    /// The workspace marked this action type critical.
    public let critical: Bool
    public let externalUsername: String
    public let integrationId: String
    public let companyName: String
    /// The workspace's brand color (hex), used when your theme sets none.
    public let brandColor: String
    public let referenceId: String?
    public let createdAt: Date
    public let expiresAt: Date
    public let details: [Detail]
    public let origin: Origin
    /// Number matching: how many digits the user must type from the screen
    /// that asked (the number itself never reaches the phone).
    public let numberDigits: Int?
    public internal(set) var risk: Risk?
    public internal(set) var mirror: Mirror?
    public let codeReply: CodeReply?
    /// Vishing Shield: the server wants the phone's call/screen-share context with the approval.
    public let callAware: Bool
    /// Second Thought questions of this action type (at most two, in its
    /// language): each needs a yes or no before Approve. The answers are
    /// signed with the approval; a risky one makes the approval provisional.
    public let questions: [Question]
    let requireBiometric: Bool

    public var asksNumber: Bool { (numberDigits ?? 0) > 0 }
    public var timeRemaining: TimeInterval { max(0, expiresAt.timeIntervalSinceNow) }
    public var lifetime: TimeInterval { max(1, expiresAt.timeIntervalSince(createdAt)) }
    public var isExpired: Bool { timeRemaining <= 0 }
}

/// How a decision ended.
public enum TouchqueOutcome: Equatable, Sendable {
    /// Approved. `provisional`: given during a phone call, so the server holds
    /// risky follow-ups until the user confirms it later (Second Thought).
    case approved(provisional: Bool)
    case rejected
    /// The answer was refused: `code` says why (e.g. CHALLENGE_MISMATCH,
    /// REQUEST_EXPIRED, PASSKEY_STEP_UP_ON_CALL, VISHING_SUSPECTED,
    /// PHISHING_ORIGIN, or the SDK's own NOT_CONNECTED and TIMEOUT), `message`
    /// is the server's text for developers. `retryable`: nothing was decided
    /// (see `isRetryable`).
    case refused(code: String?, message: String, retryable: Bool)

    /// Nothing was decided: the request stays in `Touchque.shared.requests`
    /// until it is answered or expires, and the user can simply try again.
    /// True for the codes in `retryableCodes` (no secure connection yet, no
    /// answer in time, a check to repeat, a service that is busy for a moment)
    /// and for any refusal the server marks `terminal: false`, whatever its code.
    public var isRetryable: Bool {
        if case .refused(_, _, let retryable) = self { return retryable }
        return false
    }

    /// The refusal codes the user can simply try again; the Android SDK uses
    /// the same set. `NOT_CONNECTED` and `TIMEOUT` are the SDK's own.
    public static let retryableCodes: Set<String> = [
        "APPROVAL_TOKEN_REQUIRED", "APPROVE_FAILED", "BIOMETRIC_ATTESTATION_EXPIRED", "BIOMETRIC_ATTESTATION_REQUIRED",
        "CHALLENGE_REQUIRED", "DEVICE_SECRET_UNAVAILABLE", "HARDWARE_SIGNATURE_REQUIRED", "NOT_AUTHENTICATED",
        "NOT_CONNECTED", "RISK_ENGINE_UNAVAILABLE", "TIMEOUT",
    ]

    /// A refusal, retryable when its code is in `retryableCodes` or the server
    /// said `terminal: false` (it keeps the request pending, and its approval token).
    static func refusal(code: String?, message: String, terminal: Bool? = nil) -> TouchqueOutcome {
        .refused(code: code, message: message, retryable: terminal == false || retryableCodes.contains(code ?? ""))
    }
}

/// Why the user said no.
public enum TouchqueRejectReason: String, Sendable {
    /// A plain "no".
    case decline
    /// "This wasn't me": the server freezes approvals and tells your backend.
    case notMe = "NOT_ME"
    /// "Someone on the phone told me to approve": frozen, and reported as a scam attempt.
    case coached = "COACHED"
}

/// The user enrolled in this app.
public struct TouchqueEnrollment: Codable, Equatable, Sendable {
    public let deviceId: String
    public let externalUsername: String
    public let integrationId: String
    public let companyName: String
    public let brandColor: String
    /// Approvals are signed by a Secure Enclave key over exactly what was shown.
    /// False on the simulator, and on a phone where the key could not be made
    /// at enrollment (no passcode set then, or a Secure Enclave error): those
    /// approvals carry only the device-secret proof, for this enrollment's whole life.
    public let hardwareKey: Bool
    /// "apple-appattest" when the app was proven genuine at enrollment.
    public let attestation: String?
}

/// An approval given during a call, waiting for "Was this you?".
public struct TouchqueReconfirmation: Codable, Identifiable, Equatable, Sendable {
    public let requestId: String
    public let title: String
    public let companyName: String
    public let approvedAt: Date
    /// The context sent with the approval ("call=active;capture=0;remote=na").
    public let context: String?
    public var id: String { requestId }

    /// Why the user is asked: "call", "screen", "remote" or "answers" (an answer to a Second Thought question).
    public var situation: String {
        let c = context ?? ""
        if c == "answers" { return "answers" }
        if c.contains("call=active") || c.contains("call=recent") || c.isEmpty { return "call" }
        if c.contains("capture=1") { return "screen" }
        if c.contains("remote=1") { return "remote" }
        return "call"
    }
}

/// A time-based offline code (no connection needed).
public struct TouchqueOfflineCode: Equatable, Sendable {
    /// 7 characters, show as `formatted`.
    public let code: String
    public var formatted: String { code.count == 7 ? "\(code.prefix(3))-\(code.suffix(4))" : code }
    public let validUntil: Date
    /// False when the phone has not reached Touchque since it restarted: the
    /// code then follows the phone's own clock.
    public let anchored: Bool
    /// How far the phone's clock is off (seconds, + ahead), when known.
    public let clockSkew: TimeInterval?
}

/// A Touchque offline QR (TQ2) opened on this phone.
public struct TouchqueOfflineChallenge: Equatable, Sendable {
    public let id: String
    public let companyName: String
    public let externalUsername: String
    public let type: String
    public let title: String
    public let critical: Bool
    public let details: [TouchqueRequest.Detail]
    public let location: String?
    public let device: String?
    public let ip: String?
    public let expiresAt: Date
    /// Number matching: pick the number shown under the QR (one of these).
    public let numberChoices: [String]?
    let raw: OfflineChallengeBody
}

/// Why Touchque refused a feature for the organization behind this app (HTTP 403,
/// `{ "error", "feature": "mobile_sdk", "message" }`).
public enum TouchqueFeatureRefusal: String, Equatable, Sendable {
    /// `feature_not_in_plan`: not in the organization's plan; an owner or admin
    /// adds it in the Touchque dashboard. Only your backend's calls get it.
    case notInPlan = "feature_not_in_plan"
    /// `feature_read_only`: being turned off; reads still work for 14 days,
    /// changes are refused. Only your backend's calls get it.
    case readOnly = "feature_read_only"
    /// `feature_off`: the Mobile SDK is switched off on Touchque. This is the
    /// one the SDK's own calls get.
    case off = "feature_off"
}

/// Why an offline code or an offline QR could not be made or opened. The raw
/// value is the stable code (the same on Android and in the cross-platform wrappers).
public enum TouchqueOfflineFailure: String, Equatable, Sendable, CaseIterable {
    /// `offline_not_ready`: this phone has no usable offline key: it has not
    /// reached Touchque since the enrollment, or the key cannot be used (no
    /// Secure Enclave, or the key was invalidated).
    case notReady = "offline_not_ready"
    /// `not_for_this_phone`: the QR was made for another phone or account. It may be fake.
    case notForThisPhone = "not_for_this_phone"
    /// `offline_qr_invalid`: not a Touchque offline QR, damaged, or a version this SDK does not read.
    case qrInvalid = "offline_qr_invalid"
    /// `offline_keys_renewed`: the QR was made for keys this phone has renewed since (or not received yet).
    case keysRenewed = "offline_keys_renewed"

    /// What to tell the user.
    public var message: String {
        switch self {
        case .notReady: return "Offline codes are not ready on this phone yet. Open the app once with an internet connection."
        case .notForThisPhone: return "This code is not for this phone. It may be fake: do not approve."
        case .qrInvalid: return "This is not a Touchque code."
        case .keysRenewed: return "Security keys were renewed. Open the app once with an internet connection."
        }
    }
}

public enum TouchqueError: LocalizedError, Equatable, Sendable {
    case notConfigured
    /// `configure(_:)` refused the `baseURL`: https only; plain http only for
    /// localhost, 127.0.0.1, ::1 and 10.0.2.2, and only in a debug build.
    case insecureBaseURL
    case notEnrolled
    case alreadyEnrolled
    case enrollment(code: String, message: String)
    case server(status: Int, code: String?, message: String)
    /// The organization cannot use this feature here (`feature` is its catalog id,
    /// `mobile_sdk` for this SDK's calls). The enrollment on this phone stays.
    case featureUnavailable(feature: String?, reason: TouchqueFeatureRefusal, message: String)
    case network(String)
    /// The connection to Touchque presented a certificate that does not chain to
    /// one of the root keys this SDK pins (a proxy or a network that inspects
    /// TLS). Nothing was sent.
    case tlsPinMismatch
    case authenticationCancelled
    case hardwareKeyUnavailable
    /// Not thrown: `approve` and `reject` return `.refused(code: "NOT_CONNECTED", …)`.
    case notConnected
    /// Not thrown: `approve` and `reject` return `.refused(code: "TIMEOUT", …)`.
    case timeout
    case invalidNumber
    case invalidCode
    case unansweredQuestions
    case phishingSite
    case offline(TouchqueOfflineFailure)

    public var errorDescription: String? {
        switch self {
        case .notConfigured: return "Touchque is not configured. Call Touchque.shared.configure(_:) first."
        case .insecureBaseURL:
            return "The Touchque baseURL must be an https URL (plain http works only for localhost, 127.0.0.1, ::1 and 10.0.2.2 in a debug build)."
        case .notEnrolled: return "This app is not enrolled as an approver yet."
        case .alreadyEnrolled: return "This app is already enrolled. Unenroll first."
        case .enrollment(_, let message): return message
        case .server(_, _, let message): return message
        case .featureUnavailable(_, _, let message): return message
        case .network(let message): return message
        case .tlsPinMismatch:
            return "The connection to Touchque was not trusted: this network may be inspecting secure traffic. Try another network."
        case .authenticationCancelled: return "Authentication was cancelled."
        case .hardwareKeyUnavailable: return "The secure hardware key could not sign. Try again."
        case .notConnected: return "No secure connection to Touchque. Check the internet connection and try again."
        case .timeout: return "Touchque did not answer in time. Try again."
        case .invalidNumber: return "Type the number shown on the other screen."
        case .invalidCode: return "The code is not valid."
        case .unansweredQuestions: return "Answer every question first."
        case .phishingSite: return "This request came from a fake site and cannot be approved."
        case .offline(let failure): return failure.message
        }
    }
}
