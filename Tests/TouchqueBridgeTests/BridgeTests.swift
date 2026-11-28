//
//  BridgeTests.swift
//  What React Native and Flutter receive: plain values, milliseconds, NSNull
//  for absent fields, a `retryable` flag on every refusal, stable error codes
//  (the same as Android's), themes from plain values.
//    xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17'
//

import SwiftUI
import XCTest
@testable import Touchque
@testable import TouchqueBridge

@MainActor
final class BridgeTests: XCTestCase {
    func testRequestIsPlainValues() throws {
        let request = try XCTUnwrap(TouchqueRequest.parse([
            "requestId": "r1", "externalUsername": "ada", "integrationId": "i1", "type": "CHANGE_ADDRESS",
            "typeInfo": ["name": "Change delivery address", "critical": true], "challengeDigits": 2, "shield": true,
            "integration": ["companyName": "Demo Shop", "color": "#0A7AFF"],
            "details": [["label": "New delivery address", "value": "12 Market Street, Springfield"]],
            "device": ["browser": "Safari", "os": "macOS"],
            "secondThought": ["questions": [["id": "someone_guiding", "text": "Is someone telling you to do this?"]]],
            "createdAt": "2026-10-26T10:00:00.000Z", "expiresAt": "2026-10-26T10:00:30.000Z",
        ]))
        let d = TouchqueBridge.encode(request)
        XCTAssertEqual(d["id"] as? String, "r1")
        XCTAssertEqual(d["title"] as? String, "Change delivery address")
        XCTAssertEqual(d["companyName"] as? String, "Demo Shop")
        XCTAssertEqual(d["createdAt"] as? Int64, 1_793_008_800_000)
        XCTAssertEqual(d["expiresAt"] as? Int64, 1_793_008_830_000)
        XCTAssertEqual(d["numberDigits"] as? Int, 2)
        XCTAssertEqual(d["callAware"] as? Bool, true)
        XCTAssertTrue(d["referenceId"] is NSNull)
        XCTAssertTrue(d["risk"] is NSNull)
        XCTAssertEqual((d["details"] as? [[String: String]])?.first?["value"], "12 Market Street, Springfield")
        XCTAssertEqual((d["origin"] as? [String: Any])?["summary"] as? String, "Safari · macOS")
        XCTAssertEqual((d["questions"] as? [[String: String]])?.first?["id"], "someone_guiding")
        XCTAssertTrue(JSONSerialization.isValidJSONObject(d), "React Native and Flutter can carry it as is")
    }

    func testOutcomesAndErrors() {
        XCTAssertEqual(TouchqueBridge.encode(.approved(provisional: true))["provisional"] as? Bool, true)
        XCTAssertEqual(TouchqueBridge.encode(.rejected)["status"] as? String, "rejected")
        let refused = TouchqueBridge.encode(.refused(code: nil, message: "No", retryable: false))
        XCTAssertEqual(refused["status"] as? String, "refused")
        XCTAssertTrue(refused["code"] is NSNull)
        XCTAssertEqual(refused["retryable"] as? Bool, false)

        // Every refusal says whether the request is still open.
        XCTAssertEqual(TouchqueBridge.encode(.refusal(code: "TIMEOUT", message: "Try again."))["retryable"] as? Bool, true)
        XCTAssertEqual(TouchqueBridge.encode(.refusal(code: "RISK_ENGINE_UNAVAILABLE", message: "Busy", terminal: false))["retryable"] as? Bool, true)
        XCTAssertEqual(TouchqueBridge.encode(.refusal(code: "A_FUTURE_CODE", message: "Later", terminal: false))["retryable"] as? Bool, true)
        XCTAssertEqual(TouchqueBridge.encode(.refusal(code: "CHALLENGE_MISMATCH", message: "No", terminal: true))["retryable"] as? Bool, false)
        XCTAssertTrue(JSONSerialization.isValidJSONObject(TouchqueBridge.encode(.refusal(code: "TIMEOUT", message: "t"))))

        XCTAssertEqual(TouchqueBridge.bridgeError(.authenticationCancelled).code, "authentication_cancelled")
        XCTAssertEqual(TouchqueBridge.bridgeError(.server(status: 409, code: "call_active", message: "Finish the call first.")).code, "call_active")
        XCTAssertEqual(TouchqueBridge.bridgeError(.server(status: 500, code: nil, message: "x")).code, "server_error")
        XCTAssertEqual(TouchqueBridge.bridgeError(.enrollment(code: "token_used", message: "Used")).message, "Used")
        XCTAssertEqual(TouchqueBridge.bridgeError(.insecureBaseURL).code, "insecure_base_url")
        XCTAssertEqual(TouchqueBridge.bridgeError(.tlsPinMismatch).code, "tls_pin_mismatch")
        XCTAssertEqual(TouchqueBridge.bridgeError(.featureUnavailable(feature: "mobile_sdk", reason: .off, message: "Off")).code, "feature_off")
    }

    /// One stable code per offline failure, the same as Android's.
    func testOfflineErrorCodes() {
        XCTAssertEqual(TouchqueBridge.bridgeError(.offline(.notReady)).code, "offline_not_ready")
        XCTAssertEqual(TouchqueBridge.bridgeError(.offline(.notForThisPhone)).code, "not_for_this_phone")
        XCTAssertEqual(TouchqueBridge.bridgeError(.offline(.qrInvalid)).code, "offline_qr_invalid")
        XCTAssertEqual(TouchqueBridge.bridgeError(.offline(.keysRenewed)).code, "offline_keys_renewed")
        XCTAssertEqual(TouchqueBridge.bridgeError(.offline(.notForThisPhone)).message, TouchqueOfflineFailure.notForThisPhone.message)
    }

    /// configure refuses a baseUrl that is not https, as Android does (http only to this machine in a debug build).
    func testConfigureRefusesAnInsecureBaseUrl() async {
        for url in ["http://192.168.1.20:4600", "HTTP://api.touchque.com", "ftp://api.touchque.com", "not a url"] {
            await assertCode("insecure_base_url") { try await TouchqueBridge.shared.call("configure", ["baseUrl": url]) }
            // Refused every time: a refused configuration is not remembered as done.
            await assertCode("insecure_base_url") { try await TouchqueBridge.shared.call("configure", ["baseUrl": url]) }
        }
    }

    func testCallsCheckTheirArguments() async {
        await assertCode("unknown_method") { try await TouchqueBridge.shared.call("nope") }
        await assertCode("invalid_argument") { try await TouchqueBridge.shared.call("approve") }
        await assertCode("request_not_found") { try await TouchqueBridge.shared.call("approve", ["requestId": "gone"]) }
        await assertCode("invalid_argument") { try TouchqueBridge.rejectReason("maybe") }
        await assertCode("offline_codes_stopped") { try await TouchqueBridge.shared.call("nextOfflineCode", ["handle": "h"]) }
        XCTAssertEqual(try TouchqueBridge.rejectReason("coached"), .coached)
        XCTAssertEqual(try TouchqueBridge.rejectReason(nil), .decline)
    }

    func testThemeFromPlainValues() {
        let theme = TouchqueBridge.theme([
            "accent": "#FF6600", "danger": "#11223380", "cornerRadius": 20, "displayName": "Demo Café",
            "strings": [
                "approve": "Allow", "asking": "%s asks you to allow this", "unknownKey": "x",
                "riskReasons": ["new_country": "First request from this country (naïve check)"],
            ],
        ])
        XCTAssertEqual(theme.accent, Color(.sRGB, red: 1, green: 0.4, blue: 0, opacity: 1))
        XCTAssertEqual(theme.danger, Color(.sRGB, red: 0x11 / 255, green: 0x22 / 255, blue: 0x33 / 255, opacity: 0x80 / 255))
        XCTAssertEqual(theme.cornerRadius, 20)
        XCTAssertEqual(theme.displayName, "Demo Café", "non-ASCII text arrives unchanged")
        XCTAssertEqual(theme.strings.approve, "Allow")
        XCTAssertEqual(theme.strings.asking, "%@ asks you to allow this", "%s becomes the iOS placeholder")
        XCTAssertEqual(theme.strings.riskReasons["new_country"], "First request from this country (naïve check)")
        XCTAssertNotNil(theme.strings.riskReasons["anonymizer_tor"], "a map is merged, not replaced")
        XCTAssertNil(TouchqueBridge.color("#12345"))
        XCTAssertNil(TouchqueBridge.image("not-a-file"))
    }

    func testRetryTextsCanBeTranslated() {
        let theme = TouchqueBridge.theme(["strings": ["retry": "Nothing happened. Try again.", "refused": ["TIMEOUT": "Too slow."]]])
        XCTAssertEqual(theme.strings.retry, "Nothing happened. Try again.")
        XCTAssertEqual(theme.strings.refused["TIMEOUT"], "Too slow.")
        XCTAssertNotNil(theme.strings.refused["RISK_ENGINE_UNAVAILABLE"], "the other lines stay")
        let defaults = TouchqueBridge.theme([:]).strings
        for code in TouchqueOutcome.retryableCodes {
            XCTAssertNotNil(defaults.refused[code], "a line for people, not the server's text: \(code)")
        }
    }

    func testAttributionCanBeTranslatedButNotRemoved() {
        let translated = TouchqueBridge.theme(["strings": ["securedBy": "Protected by Touchque"]])
        XCTAssertEqual(translated.strings.attribution, "Protected by Touchque")
        let removed = TouchqueBridge.theme(["strings": ["securedBy": "Secured by Acme"]])
        XCTAssertEqual(removed.strings.attribution, "Secured by Touchque", "a text without Touchque falls back to the default")
        let empty = TouchqueBridge.theme(["strings": ["securedBy": ""]])
        XCTAssertEqual(empty.strings.attribution, "Secured by Touchque")
    }

    private func assertCode(_ code: String, _ body: () async throws -> Any, line: UInt = #line) async {
        do {
            _ = try await body()
            XCTFail("expected \(code)", line: line)
        } catch let error as TouchqueBridgeError {
            XCTAssertEqual(error.code, code, line: line)
        } catch {
            XCTFail("unexpected \(error)", line: line)
        }
    }
}
