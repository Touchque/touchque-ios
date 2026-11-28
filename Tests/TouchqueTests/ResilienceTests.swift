//
//  ResilienceTests.swift
//  What must not end an enrollment or lose an answer: a phone clock set
//  wrong, a proxy's own refusal, an answer that comes after the timeout, a
//  refusal the user can try again, an app extension sharing the Keychain, a
//  second configure. And the address rules: https only (http only to this
//  machine in a debug build), and a socket that is TLS whenever the API is.
//  Run on an iOS simulator:
//    xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17'
//

import XCTest
@testable import Touchque

@MainActor
final class ResilienceTests: XCTestCase {
    func testOnlyTheServersWordUnlinksThePhone() {
        XCTAssertTrue(Touchque.isUnlinked(status: 401, code: "DEVICE_NOT_REGISTERED"))
        XCTAssertTrue(Touchque.isUnlinked(status: 401, code: "DEVICE_SECRET_MISSING"))
        XCTAssertTrue(Touchque.isUnlinked(status: 403, code: "SIGNATURE_INVALID"))
        XCTAssertTrue(Touchque.isUnlinked(status: 404, code: "not_mobile_device"))
        XCTAssertFalse(Touchque.isUnlinked(status: 401, code: "TIMESTAMP_EXPIRED"), "a phone clock set wrong")
        XCTAssertFalse(Touchque.isUnlinked(status: 401, code: "NONCE_INVALID"))
        XCTAssertFalse(Touchque.isUnlinked(status: 401, code: "DEVICE_AUTH_REQUIRED"), "a proxy that dropped the headers")
        XCTAssertFalse(Touchque.isUnlinked(status: 403, code: nil), "a proxy's own 403")
        XCTAssertFalse(Touchque.isUnlinked(status: 404, code: nil), "a proxy's own 404")
        XCTAssertFalse(Touchque.isUnlinked(status: 500, code: "DEVICE_NOT_REGISTERED"))
    }

    func testSignaturesUseTouchquesClockOnceAnchored() throws {
        guard TQTimeAnchor.bootSession() != nil else { throw XCTSkip("no boot session id here") }
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.timeZone = TimeZone(identifier: "GMT")
        format.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        defer { TQTimeAnchor.shared.record(httpDate: format.string(from: Date())) }

        // The phone's clock is two minutes behind Touchque's (set by hand).
        let server = Date().addingTimeInterval(120)
        TQTimeAnchor.shared.record(httpDate: format.string(from: server))
        let ts = Double(TQCrypto.timestamp()) / 1000
        XCTAssertEqual(ts, server.timeIntervalSince1970, accuracy: 3, "signed on the server's clock, inside its ±60 s")
    }

    func testAnAnswerConfirmedAfterTheTimeoutStillEndsTheRequest() async throws {
        let tq = Touchque.shared
        try tq.configure(TouchqueConfiguration(keychainService: "com.touchque.sdk.tests", connectInForeground: false))
        defer { tq.onOutcome = nil }
        let request = try XCTUnwrap(TouchqueRequest.parse(["requestId": "late-1", "externalUsername": "ada", "integrationId": "i1"]))
        tq.socketReceivedRequest(request)
        try await waitUntil { tq.requests.contains { $0.id == "late-1" } }

        var outcomes: [TouchqueOutcome] = []
        let reported = expectation(description: "onOutcome")
        reported.assertForOverFulfill = true
        tq.onOutcome = { id, outcome in
            guard id == "late-1" else { return }
            outcomes.append(outcome)
            reported.fulfill()
        }
        // Nobody waits any more (the SDK's 25 s ran out). A refusal the user
        // can retry changes nothing; the server's approval ends the request.
        tq.socketRefused(message: "Approval token required", code: "APPROVAL_TOKEN_REQUIRED", requestId: "late-1", terminal: false)
        tq.socketApproved(id: "late-1", provisional: false)
        await fulfillment(of: [reported], timeout: 2)
        XCTAssertEqual(outcomes, [.approved(provisional: false)])
        XCTAssertFalse(tq.requests.contains { $0.id == "late-1" })

        // A second confirmation of the same request is not reported again.
        tq.socketApproved(id: "late-1", provisional: false)
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(outcomes.count, 1)
    }

    func testReinstallWipeLeavesASharedEnrollmentToItsApp() {
        XCTAssertTrue(TQKeychain.wipesAfterReinstall(accessGroup: nil, owner: "com.shop.app", app: "com.shop.app.widget"),
                      "no shared group: the Keychain is this app's own")
        XCTAssertTrue(TQKeychain.wipesAfterReinstall(accessGroup: "T1.com.shop", owner: "com.shop.app", app: "com.shop.app"),
                      "the enrolling app, reinstalled")
        XCTAssertFalse(TQKeychain.wipesAfterReinstall(accessGroup: "T1.com.shop", owner: "com.shop.app", app: "com.shop.app.notifications"),
                       "an app extension's first run")
        XCTAssertFalse(TQKeychain.wipesAfterReinstall(accessGroup: "T1.com.shop", owner: "com.shop.app", app: "com.shop.wallet"),
                       "a sibling app's first run")
        XCTAssertTrue(TQKeychain.wipesAfterReinstall(accessGroup: "T1.com.shop", owner: nil, app: "com.shop.app"), "nothing enrolled")
    }

    func testHttpsOnlyAndPlainHttpOnlyToThisMachineInADebugBuild() {
        let use = { (text: String, debug: Bool) in TQBaseURL.normalized(URL(string: text)!, debugBuild: debug)?.absoluteString }
        XCTAssertEqual(use("https://api.touchque.com", false), "https://api.touchque.com")
        XCTAssertEqual(use("HTTPS://API.Touchque.COM", false), "https://api.touchque.com", "scheme and host in lowercase, once")
        XCTAssertEqual(use("Https://auth.example.com:8443/base", false), "https://auth.example.com:8443/base", "any https host")
        for local in ["http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "http://10.0.2.2:5001", "HTTP://LOCALHOST:4600"] {
            XCTAssertNil(use(local, false), "a release build: \(local)")
            XCTAssertNotNil(use(local, true), "a debug build: \(local)")
        }
        XCTAssertEqual(use("HTTP://LocalHost:4600", true), "http://localhost:4600")
        XCTAssertNil(use("http://192.168.1.20:8080", true), "a local network address: not even in a debug build")
        XCTAssertNil(use("http://api.touchque.com", true))
        XCTAssertNil(use("ftp://api.touchque.com", true))
        XCTAssertNil(use("wss://api.touchque.com", true))
        XCTAssertNil(use("https:/api.touchque.com", false), "no host")
        XCTAssertNil(use("api.touchque.com", false), "no scheme")
    }

    func testConfigureRefusesAnInsecureBaseURL() {
        for text in ["http://192.168.1.20:4600", "HTTP://api.touchque.com", "ftp://api.touchque.com", "api.touchque.com"] {
            XCTAssertThrowsError(try Touchque.shared.configure(TouchqueConfiguration(baseURL: URL(string: text)!)), text) { error in
                XCTAssertEqual(error as? TouchqueError, .insecureBaseURL, text)
            }
        }
    }

    func testTheSocketUsesTLSWheneverTheAPIDoes() {
        let socket = { (text: String, debug: Bool) in TQBaseURL.socketURL(URL(string: text)!, debugBuild: debug)?.absoluteString }
        XCTAssertEqual(socket("https://api.touchque.com", false), "wss://api.touchque.com/socket.io/?EIO=4&transport=websocket")
        XCTAssertEqual(socket("HTTPS://API.TOUCHQUE.COM", false), "wss://api.touchque.com/socket.io/?EIO=4&transport=websocket",
                       "an upper-case https never becomes ws")
        XCTAssertEqual(socket("Https://127.0.0.1:9", false), "wss://127.0.0.1:9/socket.io/?EIO=4&transport=websocket")
        XCTAssertEqual(socket("http://localhost:5001", true), "ws://localhost:5001/socket.io/?EIO=4&transport=websocket")
        XCTAssertNil(socket("http://localhost:5001", false), "no plain socket in a release build")
        XCTAssertNil(socket("HTTP://api.touchque.com", true))
        XCTAssertNil(socket("ftp://api.touchque.com", true))
        XCTAssertNil(socket("wss://api.touchque.com", true))
    }

    func testAClosedSocketNeverConnectsAgain() throws {
        let url = try XCTUnwrap(URL(string: "https://127.0.0.1:9"))
        let device = { (deviceId: "d1", secret: "s1") }

        // An enrolled device connects...
        let live = TQSocketClient(baseURL: url, credentials: device)
        live.connect()
        XCTAssertEqual(live.state, .connecting)
        live.close()
        XCTAssertEqual(live.state, .disconnected)

        // ...but a socket closed for good (Touchque configured again) stays down,
        // also when an answer waits for the encrypted channel.
        let old = TQSocketClient(baseURL: url, credentials: device)
        old.close()
        old.connect()
        old.whenSecure {}
        XCTAssertEqual(old.state, .disconnected, "configured again: the old connection stays down")

        // Without an enrolled device nothing connects.
        let none = TQSocketClient(baseURL: url, credentials: { nil })
        none.connect()
        XCTAssertEqual(none.state, .disconnected)
        none.close()
    }

    func testOnlyRetryableRefusalsKeepTheRequest() {
        // The same set as the Android SDK.
        XCTAssertEqual(TouchqueOutcome.retryableCodes.sorted(), [
            "APPROVAL_TOKEN_REQUIRED", "APPROVE_FAILED", "BIOMETRIC_ATTESTATION_EXPIRED", "BIOMETRIC_ATTESTATION_REQUIRED",
            "CHALLENGE_REQUIRED", "DEVICE_SECRET_UNAVAILABLE", "HARDWARE_SIGNATURE_REQUIRED", "NOT_AUTHENTICATED",
            "NOT_CONNECTED", "RISK_ENGINE_UNAVAILABLE", "TIMEOUT",
        ])
        for code in TouchqueOutcome.retryableCodes {
            XCTAssertTrue(TouchqueOutcome.refusal(code: code, message: "").isRetryable, code)
        }
        // E2E_DECRYPT_FAILED names no request, so it never ends or keeps one.
        for code in ["CHALLENGE_MISMATCH", "REQUEST_EXPIRED", "VISHING_SUSPECTED", "PHISHING_ORIGIN", "REQUEST_ALREADY_HANDLED",
                     "E2E_DECRYPT_FAILED", "SAFE_APPROVAL_REQUIRED", "SUPERSEDED"] {
            XCTAssertFalse(TouchqueOutcome.refusal(code: code, message: "").isRetryable, code)
        }
        // The server's terminal: false keeps the request pending, whatever the code.
        XCTAssertTrue(TouchqueOutcome.refusal(code: "SAFE_APPROVAL_REQUIRED", message: "", terminal: false).isRetryable)
        XCTAssertTrue(TouchqueOutcome.refusal(code: nil, message: "", terminal: false).isRetryable)
        XCTAssertFalse(TouchqueOutcome.refusal(code: "CHALLENGE_MISMATCH", message: "", terminal: true).isRetryable)
        XCTAssertFalse(TouchqueOutcome.refusal(code: nil, message: "").isRetryable)
        XCTAssertFalse(TouchqueOutcome.approved(provisional: false).isRetryable)
        XCTAssertFalse(TouchqueOutcome.rejected.isRetryable)
    }

    func testARefusalTheServerMarksNotTerminalKeepsTheRequest() async throws {
        let tq = Touchque.shared
        try tq.configure(TouchqueConfiguration(keychainService: "com.touchque.sdk.tests", connectInForeground: false))
        var reported: [String] = []
        tq.onOutcome = { id, _ in reported.append(id) }
        defer { tq.onOutcome = nil }
        for id in ["keep-1", "end-1"] {
            tq.socketReceivedRequest(try XCTUnwrap(TouchqueRequest.parse(["requestId": id, "externalUsername": "ada", "integrationId": "i1"])))
        }
        try await waitUntil { tq.requests.contains { $0.id == "keep-1" } && tq.requests.contains { $0.id == "end-1" } }

        // An answer waits for the server (nothing is connected here). The
        // engine is busy: terminal false, so the request stays.
        async let kept = tq.send("approve_login", requestId: "keep-1", payload: ["requestId": "keep-1"])
        try await Task.sleep(nanoseconds: 100_000_000)
        tq.socketRefused(message: "Verification service is temporarily unavailable. Please try again.", code: "RISK_ENGINE_UNAVAILABLE",
                         requestId: "keep-1", terminal: false)
        let first = await kept
        XCTAssertTrue(first.isRetryable)
        XCTAssertTrue(tq.requests.contains { $0.id == "keep-1" })

        // A code this SDK does not know, but terminal false: kept too.
        async let unknown = tq.send("approve_login", requestId: "keep-1", payload: ["requestId": "keep-1"])
        try await Task.sleep(nanoseconds: 100_000_000)
        tq.socketRefused(message: "Something to do first.", code: "A_FUTURE_CODE", requestId: "keep-1", terminal: false)
        let second = await unknown
        XCTAssertEqual(second, .refused(code: "A_FUTURE_CODE", message: "Something to do first.", retryable: true))
        XCTAssertTrue(tq.requests.contains { $0.id == "keep-1" })

        // A terminal refusal ends the request.
        async let ended = tq.send("approve_login", requestId: "end-1", payload: ["requestId": "end-1"])
        try await Task.sleep(nanoseconds: 100_000_000)
        tq.socketRefused(message: "Challenge code mismatch", code: "CHALLENGE_MISMATCH", requestId: "end-1", terminal: true)
        let third = await ended
        XCTAssertEqual(third, .refused(code: "CHALLENGE_MISMATCH", message: "Challenge code mismatch", retryable: false))
        XCTAssertFalse(tq.requests.contains { $0.id == "end-1" })
        XCTAssertEqual(reported, ["keep-1", "keep-1", "end-1"])
    }

    func testThePromptTextMayReadMainActorState() throws {
        let request = try XCTUnwrap(TouchqueRequest.parse(["requestId": "r1", "externalUsername": "ada", "integrationId": "i1",
                                                           "typeInfo": ["name": "Change delivery address"]]))
        XCTAssertEqual(ShopScreen().configuration().authenticationReason(request), "Approve in Demo Shop: Change delivery address")
    }

    func testTheWorkspaceLogoIsKeptUnderTouchque() throws {
        let url = try XCTUnwrap(TQBrandLogo.url)
        XCTAssertEqual(url.lastPathComponent, "logo.img")
        XCTAssertEqual(url.deletingLastPathComponent().lastPathComponent, "Touchque")
    }

    /// An app's main-actor screen that builds the Face ID text from its own state.
    @MainActor private final class ShopScreen {
        let appName = "Demo Shop"
        func configuration() -> TouchqueConfiguration {
            TouchqueConfiguration(authenticationReason: { "Approve in \(self.appName): \($0.title)" })
        }
    }

    private func waitUntil(_ condition: () -> Bool, timeout: TimeInterval = 2) async throws {
        let end = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < end else { return XCTFail("timed out") }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
    }
}
