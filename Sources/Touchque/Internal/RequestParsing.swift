//
//  RequestParsing.swift
//  Touchque
//
//  The payload of the socket's login_request event. Unknown or missing
//  fields are tolerated: an older server sends fewer.
//

import Foundation

extension TouchqueRequest {
    static let knownRiskReasons: Set<String> = [
        "anonymizer_tor", "device_compromised", "recent_fraud_report", "hosting_provider", "unusual_travel",
        "location_unverified", "new_country", "phishing_site", "call_active",
    ]

    static func parse(_ d: [String: Any]) -> TouchqueRequest? {
        guard let id = d["requestId"] as? String,
              let user = d["externalUsername"] as? String,
              let integrationId = d["integrationId"] as? String else { return nil }
        let integration = d["integration"] as? [String: Any] ?? [:]
        let typeInfo = d["typeInfo"] as? [String: Any] ?? [:]
        let createdAt = date(d["createdAt"]) ?? Date()
        let expiresAt = date(d["expiresAt"]) ?? createdAt.addingTimeInterval(30)
        let device = d["device"] as? [String: Any]
        let details = (d["details"] as? [[String: Any]] ?? []).compactMap { item -> Detail? in
            guard let label = item["label"] as? String, let value = item["value"] as? String else { return nil }
            return Detail(label: label, value: value)
        }
        let digits = (d["challengeDigits"] as? Int) ?? (d["challengeDigits"] as? String).flatMap { Int($0) }
        return TouchqueRequest(
            id: id,
            type: d["type"] as? String ?? "LOGIN",
            title: nonEmpty(typeInfo["name"]) ?? nonEmpty(d["action"]) ?? "Approval",
            summary: typeInfo["description"] as? String ?? "",
            critical: typeInfo["critical"] as? Bool ?? false,
            externalUsername: user,
            integrationId: integrationId,
            companyName: nonEmpty(integration["companyName"]) ?? "",
            brandColor: nonEmpty(integration["color"]) ?? "#007AFF",
            referenceId: nonEmpty(d["referenceId"]),
            createdAt: createdAt,
            expiresAt: expiresAt,
            details: details,
            origin: Origin(
                location: nonEmpty(d["location"]),
                ip: nonEmpty(d["clientIp"]),
                browser: nonEmpty(device?["browser"]),
                os: nonEmpty(device?["os"]),
                deviceType: nonEmpty(device?["deviceType"])
            ),
            numberDigits: (digits ?? 0) > 0 ? digits : nil,
            risk: risk(d["riskContext"]),
            mirror: mirror(d["mirror"]),
            codeReply: codeReply(d["reply"]),
            callAware: isTrue(d["shield"]),
            questions: questions(d["secondThought"]),
            requireBiometric: isTrue(d["requireBiometric"])
        )
    }

    static func risk(_ value: Any?) -> Risk? {
        guard let dict = value as? [String: Any] else { return nil }
        let reasons = (dict["reasons"] as? [Any] ?? []).compactMap { $0 as? String }.filter { knownRiskReasons.contains($0) }
        var level = dict["level"] as? String ?? "none"
        if !["none", "elevated", "high"].contains(level) { level = "none" }
        if level == "none" && !reasons.isEmpty { level = "elevated" }
        return Risk(level: level, reasons: reasons)
    }

    static func mirror(_ value: Any?) -> Mirror? {
        guard let dict = value as? [String: Any], let verdict = dict["verdict"] as? String else { return nil }
        return Mirror(verdict: verdict, host: VishingShield.displayHost(dict["origin"] as? String))
    }

    static func questions(_ value: Any?) -> [Question] {
        let list = (value as? [String: Any])?["questions"] as? [[String: Any]] ?? []
        return list.prefix(2).compactMap { q in
            guard let id = q["id"] as? String, let text = nonEmpty(q["text"]) else { return nil }
            return Question(id: id, text: text)
        }
    }

    static func codeReply(_ value: Any?) -> CodeReply? {
        guard let dict = value as? [String: Any], dict["kind"] as? String == "code",
              let keyText = dict["key"] as? String, let key = Data(base64URLEncoded: keyText), key.count == 65, key.first == 4
        else { return nil }
        return CodeReply(
            channel: dict["channel"] as? String,
            target: (dict["target"] as? String).flatMap { $0.isEmpty ? nil : String($0.prefix(40)) },
            minLength: max(1, dict["minLength"] as? Int ?? 4),
            maxLength: min(32, dict["maxLength"] as? Int ?? 12),
            key: key
        )
    }

    static func isTrue(_ value: Any?) -> Bool {
        if let b = value as? Bool { return b }
        if let n = value as? NSNumber { return n.intValue == 1 }
        if let s = value as? String { return s == "1" || s == "true" }
        return false
    }

    static func nonEmpty(_ value: Any?) -> String? {
        guard let s = value as? String, !s.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return s
    }

    static func date(_ value: Any?) -> Date? {
        guard let s = value as? String else { return nil }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }
}
