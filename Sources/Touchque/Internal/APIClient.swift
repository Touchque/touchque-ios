//
//  APIClient.swift
//  Touchque
//
//  HTTPS to the Touchque API: device-signed calls (HMAC over the body) and
//  TLS root-key pinning for touchque.com and its subdomains, so a
//  user-installed CA (a proxy, a corporate MITM) can't read or change the
//  traffic. Every response's Date header anchors the offline code to
//  Touchque's clock (TQTimeAnchor).
//

import CryptoKit
import Foundation

struct TQServerError: Decodable {
    let error: String?
    let code: String?
    let message: String?
    let reason: String?
    let feature: String?
}

/// Which Touchque API addresses a configuration may use. A release build: https
/// only, to any host. A debug build: also plain http to this computer or
/// device (localhost, 127.0.0.1, ::1) and to 10.0.2.2. Any other http address,
/// even a local network one, would carry the enrollment's device secret and
/// every signed call in clear text, and any app on the phone can listen on
/// localhost.
enum TQBaseURL {
    static let debugHTTPHosts: Set<String> = ["localhost", "127.0.0.1", "::1", "10.0.2.2"]

    /// The URL with its scheme and host in lowercase, or nil when it may not be used.
    static func normalized(_ url: URL, debugBuild: Bool = isDebugBuild) -> URL? {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true),
              let scheme = components.scheme?.lowercased(),
              let host = components.percentEncodedHost?.lowercased(), !host.isEmpty else { return nil }
        components.scheme = scheme
        components.percentEncodedHost = host
        guard let normalized = components.url, allows(normalized, debugBuild: debugBuild) else { return nil }
        return normalized
    }

    static func allows(_ url: URL, debugBuild: Bool = isDebugBuild) -> Bool {
        let host = hostOf(url)
        guard !host.isEmpty else { return false }
        switch url.scheme?.lowercased() {
        case "https": return true
        case "http": return debugBuild && debugHTTPHosts.contains(host)
        default: return false
        }
    }

    /// The socket's address: wss for https, ws for http (only where http is allowed), nothing for any other scheme.
    static func socketURL(_ baseURL: URL, debugBuild: Bool = isDebugBuild) -> URL? {
        guard allows(baseURL, debugBuild: debugBuild), var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: true) else { return nil }
        switch components.scheme?.lowercased() {
        case "https": components.scheme = "wss"
        case "http": components.scheme = "ws"
        default: return nil
        }
        components.percentEncodedHost = components.percentEncodedHost?.lowercased()
        components.path = "/socket.io/"
        components.queryItems = [URLQueryItem(name: "EIO", value: "4"), URLQueryItem(name: "transport", value: "websocket")]
        components.fragment = nil
        return components.url
    }

    /// The host in lowercase, without IPv6 brackets.
    static func hostOf(_ url: URL) -> String {
        var host = (url.host ?? "").lowercased()
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        return host
    }

    static let isDebugBuild: Bool = {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }()
}

final class TQAPIClient: Sendable {
    private let baseURL: URL
    private let keychain: TQKeychain
    private let session: URLSession
    private let pins: Set<String>

    /// `baseURL`: as normalized by `TQBaseURL.normalized` (configure does it).
    init(baseURL: URL, keychain: TQKeychain, pins: Set<String> = TQPinnedTrust.pinnedSPKIHashes) {
        self.baseURL = baseURL
        self.keychain = keychain
        self.pins = pins
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        session = URLSession(configuration: config, delegate: TQPinnedSessionDelegate(pins: pins), delegateQueue: nil)
    }

    deinit {
        // Touchque was configured again: a URLSession lives until it is invalidated.
        session.finishTasksAndInvalidate()
    }

    /// Unsigned (POST /mobile/enroll: the enrollment token is the credential).
    func post(_ path: String, body: [String: Any]) async throws -> [String: Any] {
        try await send("POST", path, body: body, signed: false)
    }

    func signed(_ method: String, _ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        try await send(method, path, body: body, signed: true)
    }

    private func send(_ method: String, _ path: String, body: [String: Any]?, signed: Bool, retried: Bool = false) async throws -> [String: Any] {
        // configure refuses such a URL already; checked again before any secret leaves the phone.
        guard TQBaseURL.allows(baseURL) else { throw TouchqueError.insecureBaseURL }
        guard let url = URL(string: path, relativeTo: baseURL) else { throw TouchqueError.network("Invalid URL") }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        var raw = ""
        if let body {
            let data = try JSONSerialization.data(withJSONObject: body)
            raw = String(data: data, encoding: .utf8) ?? ""
            request.httpBody = data
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if signed {
            guard let deviceId = keychain[.deviceId], let secret = keychain[.deviceSecret] else { throw TouchqueError.notEnrolled }
            for (k, v) in TQCrypto.signedHeaders(deviceId: deviceId, deviceSecret: secret, rawBody: raw) {
                request.setValue(v, forHTTPHeaderField: k)
            }
        }
        let data: Data
        let response: URLResponse
        // This call's own TLS check: it tells a pin failure from being offline.
        let tls = TQPinCheck(pins: pins)
        do {
            (data, response) = try await session.data(for: request, delegate: tls)
        } catch {
            if tls.pinMismatch { throw TouchqueError.tlsPinMismatch }
            throw TouchqueError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else { throw TouchqueError.network("No response") }
        TQTimeAnchor.shared.record(httpDate: http.value(forHTTPHeaderField: "Date"))
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200...299).contains(http.statusCode) else {
            let e = try? JSONDecoder().decode(TQServerError.self, from: data)
            // The phone's clock is off: this answer's Date header has just anchored
            // Touchque's clock, so the call is signed once more on it.
            if signed, !retried, http.statusCode == 401, (e?.code ?? e?.error) == "TIMESTAMP_EXPIRED", TQTimeAnchor.shared.now().anchored {
                return try await send(method, path, body: body, signed: true, retried: true)
            }
            // A feature refusal is not "unlinked": the enrollment must survive it.
            if let refusal = (e?.error).flatMap(TouchqueFeatureRefusal.init(rawValue:)) {
                throw TouchqueError.featureUnavailable(feature: e?.feature, reason: refusal,
                                                       message: e?.message ?? "This feature is not available for your organization.")
            }
            throw TouchqueError.server(status: http.statusCode, code: e?.code ?? e?.error,
                                       message: e?.message ?? e?.error ?? "Touchque answered \(http.statusCode)")
        }
        return json
    }

    static func pathSegment(_ value: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }
}

/// touchque.com and every subdomain at any depth: the chain must pass the
/// system's own checks for that host, and at least one certificate in it must
/// carry one of these root keys (SHA-256 of the SubjectPublicKeyInfo, base64):
/// the Let's Encrypt (ISRG) roots and the Google Trust Services roots, the two
/// CAs Touchque moves its certificates between. The same list is in
/// fixtures/mobile-tls-pins.json and the Android SDK. Any other host (your own
/// proxy, a local development server) gets the system's trust only.
enum TQPinnedTrust {
    static let pinnedDomain = "touchque.com"
    static let pinnedSPKIHashes: Set<String> = [
        "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=", // ISRG Root X1 (RSA-4096)
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=", // ISRG Root X2 (EC P-384)
        "sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=", // ISRG Root YE (EC P-384)
        "fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=", // ISRG Root YR (RSA-4096)
        "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", // GTS Root R1 (RSA-4096)
        "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=", // GTS Root R4 (EC P-384)
    ]

    enum Decision: Equatable {
        /// Not a Touchque host: the system decides.
        case systemDefault
        /// The system trusts the chain and it carries a pinned key.
        case trusted
        /// The system does not trust the chain (expired, wrong name, unknown CA).
        case untrusted
        /// The system trusts the chain, but no certificate in it carries a pinned key.
        case pinMismatch
    }

    /// The host as compared: lowercase, without a trailing dot.
    static func canonicalHost(_ host: String) -> String {
        var h = host.lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        return h
    }

    static func isPinnedHost(_ host: String) -> Bool {
        let h = canonicalHost(host)
        return h == pinnedDomain || h.hasSuffix("." + pinnedDomain)
    }

    static func decide(_ trust: SecTrust, host: String, pins: Set<String> = pinnedSPKIHashes) -> Decision {
        guard isPinnedHost(host) else { return .systemDefault }
        SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, canonicalHost(host) as CFString))
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else { return .untrusted }
        return chain.contains(where: { spkiHash($0).map(pins.contains) ?? false }) ? .trusted : .pinMismatch
    }

    /// Answers a server-trust challenge (anything else gets the default handling)
    /// and returns what was decided.
    @discardableResult
    static func handle(_ challenge: URLAuthenticationChallenge, pins: Set<String> = pinnedSPKIHashes,
                       completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) -> Decision {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = space.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return .systemDefault
        }
        let decision = decide(trust, host: space.host, pins: pins)
        switch decision {
        case .systemDefault: completionHandler(.performDefaultHandling, nil)
        case .trusted: completionHandler(.useCredential, URLCredential(trust: trust))
        case .untrusted, .pinMismatch: completionHandler(.cancelAuthenticationChallenge, nil)
        }
        return decision
    }

    /// SHA-256 of the certificate key's SubjectPublicKeyInfo, base64: RSA-2048,
    /// RSA-4096, EC P-256 and EC P-384 keys (every pinned root is one of these).
    static func spkiHash(_ certificate: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(certificate),
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              let attrs = SecKeyCopyAttributes(key) as? [CFString: Any],
              let type = attrs[kSecAttrKeyType] as? String,
              let bits = attrs[kSecAttrKeySizeInBits] as? Int else { return nil }
        let rsa = kSecAttrKeyTypeRSA as String, ec = kSecAttrKeyTypeECSECPrimeRandom as String
        let header: String
        switch bits {
        case 2048 where type == rsa: header = "30820122300d06092a864886f70d01010105000382010f00"
        case 4096 where type == rsa: header = "30820222300d06092a864886f70d01010105000382020f00"
        case 256 where type == ec: header = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
        case 384 where type == ec: header = "3076301006072a8648ce3d020106052b81040022036200"
        default: return nil
        }
        var data = Data()
        var i = header.startIndex
        while i < header.endIndex {
            let next = header.index(i, offsetBy: 2)
            data.append(UInt8(header[i..<next], radix: 16)!)
            i = next
        }
        return Data(SHA256.hash(data: data + raw)).base64EncodedString()
    }
}

/// The TLS check of one call (`URLSession.data(for:delegate:)`): it remembers
/// whether the pin check failed, so the call can say `tlsPinMismatch` instead
/// of a network error. A task delegate gets the server-trust challenge because
/// the session's delegate answers only task-level challenges.
final class TQPinCheck: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let pins: Set<String>
    private let lock = NSLock()
    private var failed = false

    init(pins: Set<String>) {
        self.pins = pins
    }

    var pinMismatch: Bool {
        lock.lock()
        defer { lock.unlock() }
        return failed
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard TQPinnedTrust.handle(challenge, pins: pins, completionHandler: completionHandler) == .pinMismatch else { return }
        lock.lock()
        failed = true
        lock.unlock()
    }
}

/// The session's own delegate: the same pins for any task that has no TQPinCheck.
/// Only the task-level challenge, so that a task's own delegate gets it first.
final class TQPinnedSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    private let pins: Set<String>

    init(pins: Set<String>) {
        self.pins = pins
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        TQPinnedTrust.handle(challenge, pins: pins, completionHandler: completionHandler)
    }
}
