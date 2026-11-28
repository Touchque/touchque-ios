//
//  TLSPinTests.swift
//  The pinned root keys are exactly the ones in fixtures/mobile-tls-pins.json
//  (the Android SDK checks the same file), for touchque.com and its
//  subdomains only; the SDK's own SPKI hash of the official root certificates
//  is the file's value; and a chain the system trusts but that carries no
//  pinned key (a proxy that inspects TLS) is told apart: tls_pin_mismatch.
//    xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17'
//

import Security
import XCTest
@testable import Touchque

final class TLSPinTests: XCTestCase {
    func testThePinnedKeysAreTheFixturesKeys() throws {
        let pins = try XCTUnwrap(try Fixtures.json("mobile-tls-pins.json")["pins"] as? [[String: Any]])
        let keys = pins.compactMap { $0["spkiSha256"] as? String }
        XCTAssertEqual(keys.count, pins.count)
        XCTAssertEqual(Set(keys), TQPinnedTrust.pinnedSPKIHashes)
        XCTAssertEqual(TQPinnedTrust.pinnedSPKIHashes.count, 6)
    }

    func testOnlyTouchqueHostsArePinned() throws {
        let v = try Fixtures.json("mobile-tls-pins.json")
        XCTAssertEqual(v["hosts"] as? [String], ["touchque.com", "**.touchque.com"])
        let examples = try XCTUnwrap(v["hostExamples"] as? [String: [String]])
        for host in try XCTUnwrap(examples["pinned"]) {
            XCTAssertTrue(TQPinnedTrust.isPinnedHost(host), host)
            XCTAssertTrue(TQPinnedTrust.isPinnedHost(host.uppercased()), "in any case: \(host)")
            XCTAssertTrue(TQPinnedTrust.isPinnedHost(host + "."), "with the root dot: \(host)")
        }
        for host in try XCTUnwrap(examples["notPinned"]) {
            XCTAssertFalse(TQPinnedTrust.isPinnedHost(host), host)
        }
    }

    /// The SDK's SPKI encoding of the official certificates gives the file's
    /// values, for an RSA-4096 and an EC P-384 root (the two key types pinned).
    func testTheSDKsHashOfTheOfficialRootsIsTheFixturesValue() throws {
        let pins = try XCTUnwrap(try Fixtures.json("mobile-tls-pins.json")["pins"] as? [[String: Any]])
        for (name, der) in [("GTS Root R1", Self.gtsRootR1), ("GTS Root R4", Self.gtsRootR4)] {
            let pin = try XCTUnwrap(pins.first { $0["name"] as? String == name }?["spkiSha256"] as? String, name)
            XCTAssertEqual(TQPinnedTrust.spkiHash(try certificate(der)), pin, name)
        }
    }

    func testAChainWithoutAPinnedKeyIsAPinMismatch() throws {
        let leaf = try certificate(Self.testLeaf), root = try certificate(Self.testRoot)
        // The system trusts this chain (its root is an anchor here), but none of
        // its keys is pinned: what a TLS-inspecting proxy presents.
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "api.touchque.com"), .pinMismatch)
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "API.Touchque.COM."), .pinMismatch)

        // With its root's key pinned the same chain passes (the EC P-256 encoding).
        let rootPin = try XCTUnwrap(TQPinnedTrust.spkiHash(root))
        XCTAssertEqual(rootPin, "36Wa6pQUPE/hZQbMJ6UOboLjoQLqqSOsYLVuG1SNG9k=", "openssl's SPKI SHA-256 of the test root")
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "touchque.com", pins: [rootPin]), .trusted)

        // A chain the system does not trust, or a name the certificate does not cover, is not a pin question.
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: nil), host: "api.touchque.com", pins: [rootPin]), .untrusted)
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "eu.api.touchque.com", pins: [rootPin]), .untrusted)

        // Outside touchque.com the system decides alone.
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "api.example.com"), .systemDefault)
        XCTAssertEqual(TQPinnedTrust.decide(try trust([leaf, root], anchors: [root]), host: "touchque.com.example.com"), .systemDefault)
    }

    private func certificate(_ base64: String) throws -> SecCertificate {
        let der = try XCTUnwrap(Data(base64Encoded: base64, options: .ignoreUnknownCharacters))
        return try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
    }

    /// A trust for `chain` on the test certificates' own date. `anchors`: the
    /// only roots it trusts (nil: the system's roots).
    private func trust(_ chain: [SecCertificate], anchors: [SecCertificate]?) throws -> SecTrust {
        var made: SecTrust?
        XCTAssertEqual(SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateBasicX509(), &made), errSecSuccess)
        let trust = try XCTUnwrap(made)
        if let anchors {
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
        }
        SecTrustSetNetworkFetchAllowed(trust, false)
        SecTrustSetVerifyDate(trust, Date(timeIntervalSince1970: 1_780_000_000) as CFDate) // 2026-05-28, inside the leaf's year
        return trust
    }

    // MARK: - Certificates

    /// GTS Root R1 (RSA-4096), https://i.pki.goog/r1.pem, DER.
    static let gtsRootR1 = """
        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
        gm3c
        """

    /// GTS Root R4 (EC P-384), https://i.pki.goog/r4.pem, DER.
    static let gtsRootR4 = """
        MIICCTCCAY6gAwIBAgINAgPlwGjvYxqccpBQUjAKBggqhkjOPQQDAzBHMQswCQYDVQQGEwJVUzEi
        MCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQw
        HhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAwWjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZ
        R29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwdjAQBgcqhkjO
        PQIBBgUrgQQAIgNiAATzdHOnaItgrkO4NcWBMHtLSZ37wWHO5t5GvWvVYRg1rkDdc/eJkTBa6zzu
        hXyiQHY7qca4R9gq55KRanPpsXI5nymfopjTX15YhmUPoYRlBtHci8nHc8iMai/lxKvRHYqjQjBA
        MA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSATNbrdP9JNqPV2Py1
        PsVq8JQdjDAKBggqhkjOPQQDAwNpADBmAjEA6ED/g94D9J+uHXqnLrmvT/aDHQ4thQEd0dlq7A/C
        r8deVl5c1RxYIigL9zC2L7F8AjEA8GE8p/SgguMh1YQdc4acLa/KNJvxn7kjNuK8YAOdgLOaVsjh
        4rsUecrNIdSUtUlD
        """

    /// A root made for this test only (EC P-256, "Touchque SDK Test Root"); nothing trusts it outside this file.
    static let testRoot = """
        MIIBtzCCAVygAwIBAgIUEMGNNy6aUf6/NoW3tYq0RIyhtBcwCgYIKoZIzj0EAwIwOTEfMB0GA1UE
        AwwWVG91Y2hxdWUgU0RLIFRlc3QgUm9vdDEWMBQGA1UECgwNVG91Y2hxdWUgVGVzdDAeFw0yNjAx
        MDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMDkxHzAdBgNVBAMMFlRvdWNocXVlIFNESyBUZXN0IFJv
        b3QxFjAUBgNVBAoMDVRvdWNocXVlIFRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATJM236
        NYd3+r6N1vWqL5C7CcdP+tQCluiWx9AnNyYFfgBaCjRmNYIHh3ClZaJYMI1dWf3RWg72SEeDDuVi
        ai1Zo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUxyyyHaj/
        HcwtzAHDjOAY1yx3eNIwCgYIKoZIzj0EAwIDSQAwRgIhAKHQKSRbcDYfX6wC0GCDCBwxOkomHnej
        ZqLZlwMSO0zBAiEA+MJ9jaabv7VOwN91RJYQVyljIt79CDgL28Hz7pcXhHw=
        """

    /// A leaf for touchque.com and *.touchque.com issued by the test root, valid in 2026 only.
    static let testLeaf = """
        MIIB9TCCAZygAwIBAgIUEpa4sFlGU32L0Au6gYq2u11S9xYwCgYIKoZIzj0EAwIwOTEfMB0GA1UE
        AwwWVG91Y2hxdWUgU0RLIFRlc3QgUm9vdDEWMBQGA1UECgwNVG91Y2hxdWUgVGVzdDAeFw0yNjAx
        MDEwMDAwMDBaFw0yNjEyMzEwMDAwMDBaMBsxGTAXBgNVBAMMEGFwaS50b3VjaHF1ZS5jb20wWTAT
        BgcqhkjOPQIBBggqhkjOPQMBBwNCAATVc0RlxUauc1y7E5LM2Hd+nI+GktWJl+ORmlcvUiTFJk2E
        T6W5mQJB4WBh00LopaljMD689J1Y3ruClNlrrAbqo4GfMIGcMAwGA1UdEwEB/wQCMAAwDgYDVR0P
        AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCcGA1UdEQQgMB6CDHRvdWNocXVlLmNvbYIO
        Ki50b3VjaHF1ZS5jb20wHQYDVR0OBBYEFNlmLWRKbhwBQv/Nt2/nUlnQdEgxMB8GA1UdIwQYMBaA
        FMcssh2o/x3MLcwBw4zgGNcsd3jSMAoGCCqGSM49BAMCA0cAMEQCIF3KasXK4p+iI+pV8F36Ppkx
        vX46ZLwu/wt+AcMNQbnDAiBQIQNL9NHuanN1yLAkC9PErFGlYspo1ZbHjam+Ol9zMA==
        """
}
