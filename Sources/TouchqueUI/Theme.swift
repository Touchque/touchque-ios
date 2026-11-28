//
//  Theme.swift
//  TouchqueUI
//
//  Your brand on Touchque's approval screens: colors, corner radius, logo and
//  every text (English by default; translate by setting your own strings).
//

import SwiftUI
#if !TOUCHQUE_COCOAPODS
import Touchque // CocoaPods builds one Touchque module
#endif

public struct TouchqueTheme: Sendable {
    /// Buttons, the number boxes' focus, the countdown. Default: the
    /// workspace's brand color from Touchque.
    public var accent: Color?
    public var onAccent: Color
    public var background: Color
    public var surface: Color
    public var text: Color
    public var secondaryText: Color
    public var danger: Color
    public var warning: Color
    public var success: Color
    public var cornerRadius: CGFloat
    /// Your logo; default: the workspace logo Touchque sent at enrollment, then the initial.
    public var logo: Image?
    /// Your name as the user knows it; default: the workspace's company name.
    public var displayName: String?
    public var strings: TouchqueStrings

    public init(
        accent: Color? = nil,
        onAccent: Color = .white,
        background: Color = Color(uiColor: .systemBackground),
        surface: Color = Color(uiColor: .secondarySystemBackground),
        text: Color = Color(uiColor: .label),
        secondaryText: Color = Color(uiColor: .secondaryLabel),
        danger: Color = Color(red: 0.84, green: 0.16, blue: 0.16),
        warning: Color = Color(red: 0.86, green: 0.52, blue: 0.0),
        success: Color = Color(red: 0.13, green: 0.6, blue: 0.33),
        cornerRadius: CGFloat = 14,
        logo: Image? = nil,
        displayName: String? = nil,
        strings: TouchqueStrings = TouchqueStrings()
    ) {
        self.accent = accent
        self.onAccent = onAccent
        self.background = background
        self.surface = surface
        self.text = text
        self.secondaryText = secondaryText
        self.danger = danger
        self.warning = warning
        self.success = success
        self.cornerRadius = cornerRadius
        self.logo = logo
        self.displayName = displayName
        self.strings = strings
    }

    @MainActor func accent(for request: TouchqueRequest?) -> Color {
        accent ?? Color(hex: request?.brandColor ?? Touchque.shared.enrollment?.brandColor ?? "#007AFF") ?? .accentColor
    }
}

/// Every text on the approval screens. Placeholders: %@ in the order given.
public struct TouchqueStrings: Sendable {
    public var asking = "%@ is asking you to approve"
    public var approve = "Approve"
    public var deny = "Deny"
    public var notMe = "This wasn't me"
    public var coached = "Someone on the phone told me to approve"
    public var typeNumber = "Type the number shown on your other screen"
    public var typeCode = "Type the code you received"
    public var codeFrom: [String: String] = [
        "sms": "Code from the SMS", "whatsapp": "Code from WhatsApp", "email": "Code from the e-mail",
        "app": "Code from your authenticator app", "backup": "One of your backup codes",
    ]
    public var expiresIn = "Expires in %@ s"
    public var expired = "This request expired"
    public var from = "From"
    public var critical = "Important action"
    public var onCallTitle = "You are on a call"
    public var onCallBody = "We never ask you to approve during a call. If someone on the phone asked you to approve, hang up and tap \"Someone on the phone told me to approve\"."
    public var screenSharedTitle = "Your screen is being shared"
    public var screenSharedBody = "Someone may be watching. Stop sharing before you approve."
    public var phishingTitle = "This request came from a fake site"
    public var phishingBody = "The page that asked is not the real site (%@). Do not approve. Close it and go to the site yourself."
    public var riskTitle = "Check this request carefully"
    public var riskReasons: [String: String] = [
        "anonymizer_tor": "It comes from a network that hides who is connecting (e.g. Tor)",
        "device_compromised": "A security problem was seen on this phone",
        "recent_fraud_report": "A suspicious request was recently reported on this account",
        "hosting_provider": "It comes from a server or VPN address",
        "unusual_travel": "The location is unusually far from the last one",
        "location_unverified": "The location could not be verified",
        "new_country": "First request from this country",
        "phishing_site": "It may come from a fake site",
        "call_active": "It arrived during a phone call",
    ]
    public var approved = "Approved"
    public var approvedProvisional = "Approved for now. We will ask you once more in a little while to be sure it was you."
    public var yes = "Yes"
    public var no = "No"
    public var denied = "Denied"
    public var reported = "Reported. Your approvals are paused and %@ has been told."
    /// The line shown for a refusal, by its code. The retryable codes
    /// (`TouchqueOutcome.retryableCodes`) keep the request open with "Try again";
    /// the others end it. A code without a line shows `retry` when retryable,
    /// else the server's message.
    public var refused: [String: String] = [
        "CHALLENGE_MISMATCH": "The number did not match. The request was stopped.",
        "PASSKEY_STEP_UP_ON_CALL": "This request was started during a call. Continue on your computer with a passkey.",
        "VISHING_SUSPECTED": "This looks like a scam call. The request was stopped.",
        "PHISHING_ORIGIN": "This request came from a fake site. It was stopped.",
        "REQUEST_EXPIRED": "This request expired.",
        "REQUEST_ALREADY_HANDLED": "This request was already answered.",
        "DEVICE_INTEGRITY_FAILED": "This phone failed its security check and can't approve important actions.",
        // Retryable: nothing was decided.
        "NOT_CONNECTED": "No connection right now. Check your internet connection and try again.",
        "TIMEOUT": "No answer in time. Check your internet connection and try again.",
        "NOT_AUTHENTICATED": "Still connecting securely. Try again in a moment.",
        "APPROVAL_TOKEN_REQUIRED": "Still connecting securely. Try again in a moment.",
        "APPROVE_FAILED": "Your approval did not go through. Try again.",
        "RISK_ENGINE_UNAVAILABLE": "The security check is busy right now. Try again in a moment.",
        "DEVICE_SECRET_UNAVAILABLE": "This phone could not be checked right now. Try again in a moment.",
        "HARDWARE_SIGNATURE_REQUIRED": "This phone's security key did not sign. Try again.",
        "BIOMETRIC_ATTESTATION_REQUIRED": "Confirm with Face ID, Touch ID or your passcode, then try again.",
        "BIOMETRIC_ATTESTATION_EXPIRED": "Your confirmation took too long. Try again.",
        "CHALLENGE_REQUIRED": "Type the number shown on your other screen, then try again.",
    ]
    /// A retryable refusal whose code has no line in `refused`.
    public var retry = "That did not go through, and nothing was approved or denied. Try again."
    public var tryAgain = "Try again"
    public var close = "Close"
    public var reconfirmTitle = "Was this you?"
    public var reconfirmBody = "You approved \"%@\" %@. If someone talked you into it, take it back now."
    public var reconfirmSituation: [String: String] = [
        "call": "while you were on a phone call", "screen": "while your screen was being shared",
        "remote": "while your phone could be controlled remotely", "answers": "after answering the safety questions",
    ]
    public var reconfirmYes = "Yes, it was me"
    public var reconfirmNo = "No, someone told me to"
    public var reconfirmLater = "Ask me later"
    public var reconfirmDoneYes = "Thanks. The approval is confirmed."
    public var reconfirmDoneNo = "Taken back. Your approvals are paused and %@ has been told."
    public var offlineTitle = "Offline code"
    public var offlineBody = "Type this code on the other screen. It changes every 30 seconds."
    public var offlineShow = "Show my offline code"
    public var offlineClockOff = "Your phone's clock is %@ minutes off. The code follows the real time. If someone asked you to change the clock, it is a scam."
    /// The small line under every screen. Translate it if you like, but keep the
    /// name Touchque in it: a text without it shows this English default.
    public var securedBy = "Secured by Touchque"

    public init() {}

    /// The line as the screens show it: `securedBy`, or the default when it leaves out Touchque.
    public var attribution: String { securedBy.contains("Touchque") ? securedBy : TouchqueStrings().securedBy }
}

/// "Secured by Touchque" under each screen, in the theme's colours. It is always
/// there: your brand leads the screen, Touchque is named once, small.
struct TouchqueAttribution: View {
    let theme: TouchqueTheme

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "lock.fill").font(.caption2)
            Text(theme.strings.attribution).font(.caption2)
        }
        .foregroundStyle(theme.secondaryText)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}

extension Color {
    init?(hex: String) {
        var s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("#") { s.removeFirst() }
        guard s.count == 6, let v = UInt32(s, radix: 16) else { return nil }
        self.init(red: Double((v >> 16) & 0xFF) / 255, green: Double((v >> 8) & 0xFF) / 255, blue: Double(v & 0xFF) / 255)
    }
}

func format(_ template: String, _ args: String...) -> String {
    var out = template
    for arg in args {
        guard let r = out.range(of: "%@") else { break }
        out.replaceSubrange(r, with: arg)
    }
    return out
}
