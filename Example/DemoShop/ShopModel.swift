//
//  ShopModel.swift
//  The shop's own account state and its backend (Example/backend/server.mjs).
//  The app never holds a Touchque API key: the shop's backend asks Touchque
//  for the enrollment token and the approvals.
//

import SwiftUI
import Touchque
import TouchqueUI

@MainActor
final class ShopModel: ObservableObject {
    static let brand = Color(red: 0.05, green: 0.49, blue: 0.4)
    static let theme = TouchqueTheme(accent: brand, logo: Image(systemName: "bag.fill"), displayName: "Demo Shop")

    @Published var email = UserDefaults.standard.string(forKey: "demo.email") ?? ""
    @Published var session = UserDefaults.standard.string(forKey: "demo.session")
    @Published var address = UserDefaults.standard.string(forKey: "demo.address") ?? "1 Market Street, Springfield"
    @Published var status: String?
    @Published var busy = false
    @Published var askReplace = false
    /// The number of the address change this app asked about, while it waits.
    @Published var addressNumber: String?

    var signedIn: Bool { session != nil }

    /// The approval screens in the shop's brand. The demo's action types are
    /// critical, so Touchque asks for the number shown where the change was
    /// asked. For an address change that place is this app, so the line that
    /// asks for the number shows it. A request started elsewhere (the shop's
    /// website) shows its number there, and this app has none to show.
    var approvalTheme: TouchqueTheme {
        var theme = Self.theme
        if let addressNumber { theme.strings.typeNumber = "Type the number for your new address: \(addressNumber)" }
        return theme
    }

    // MARK: - The shop's own sign-in (demo: e-mail only)

    func signIn(_ email: String) async {
        await run {
            let r = try await self.call("POST", "/demo/session", ["email": email])
            self.email = r["email"] as? String ?? email
            self.session = r["session"] as? String
            self.status = nil
            UserDefaults.standard.set(self.email, forKey: "demo.email")
            UserDefaults.standard.set(self.session, forKey: "demo.session")
        }
    }

    func signOut() async {
        await Touchque.shared.unenroll()
        forgetSession()
        status = nil
    }

    private func forgetSession() {
        session = nil
        UserDefaults.standard.removeObject(forKey: "demo.session")
    }

    // MARK: - In-app approvals

    /// The shop's backend asks Touchque for a one-time token for this customer;
    /// the SDK spends it. `replace`: only after the customer said yes to moving
    /// approvals from their other phone (a real shop also checks the customer
    /// again first: a fresh sign-in or a step-up).
    func enableApprovals(replace: Bool = false) async {
        await run {
            do {
                let r = try await self.call("POST", "/demo/mobile/enroll", replace ? ["replace": true] : [:])
                guard let token = r["enrollmentToken"] as? String else { throw ShopError("No token") }
                try await Touchque.shared.enroll(token: token)
                self.status = "Approvals are on for this phone."
            } catch ShopError.conflict {
                // Another phone approves for this customer: ask before moving approvals here.
                self.askReplace = true
            } catch ShopError.signInAgain {
                // The demo backend moves approvals only right after a sign-in.
                self.forgetSession()
                self.status = "Sign in again to move approvals to this phone."
            } catch ShopError.featureUnavailable, TouchqueError.featureUnavailable {
                // The Mobile SDK is not enabled for the shop's Touchque workspace:
                // the shop keeps its other checks and does not offer this switch.
                self.status = "Approving in this app is not available yet."
            }
        }
    }

    /// A sensitive change: the shop's backend asks Touchque, the approval pops up here.
    func changeAddress(to newAddress: String) async {
        await run {
            let r = try await self.call("POST", "/demo/address", ["address": newAddress])
            guard let id = r["requestId"] as? String else { throw ShopError("No request") }
            self.addressNumber = r["number"] as? String
            defer { self.addressNumber = nil }
            self.status = "Waiting for your approval…"
            let final = try await self.waitForDecision(id)
            if final == "CONFIRMED" {
                self.address = newAddress
                UserDefaults.standard.set(newAddress, forKey: "demo.address")
                self.status = "Delivery address updated."
            } else {
                self.status = "Address not changed (\(final.lowercased()))."
            }
        }
    }

    private func waitForDecision(_ id: String) async throws -> String {
        for _ in 0..<90 {
            let r = try await call("GET", "/demo/requests/\(id)", nil)
            if let s = r["status"] as? String, s != "PENDING" { return s }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
        return "EXPIRED"
    }

    // MARK: - HTTP

    private func run(_ body: @escaping () async throws -> Void) async {
        busy = true
        defer { busy = false }
        do { try await body() } catch { status = error.localizedDescription }
    }

    /// The demo backend's routes: POST /demo/session, POST /demo/mobile/enroll,
    /// POST /demo/address and GET /demo/requests/{requestId}.
    private func call(_ method: String, _ path: String, _ body: [String: Any]?) async throws -> [String: Any] {
        guard let backend = Settings.backendURL else {
            throw ShopError("Set the build setting DEMO_BACKEND_URL to your demo backend's address (see Example/README.md).")
        }
        var request = URLRequest(url: backend.appendingPathComponent(path))
        request.httpMethod = method
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        if let session { request.setValue("Bearer \(session)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await URLSession.shared.data(for: request)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let code = json["code"] as? String
        if status == 409, code == "already_enrolled" { throw ShopError.conflict }
        if status == 403, code == "sign_in_again" { throw ShopError.signInAgain }
        if status == 403, ["feature_off", "feature_not_in_plan", "feature_read_only"].contains(json["error"] as? String ?? "") {
            throw ShopError.featureUnavailable
        }
        if status == 401, code == "not_signed_in" {
            // The demo backend keeps sessions in memory: after a restart, sign in again.
            forgetSession()
        }
        guard (200...299).contains(status) else {
            throw ShopError(json["message"] as? String ?? json["error"] as? String ?? "The shop answered \(status)")
        }
        return json
    }
}

struct ShopError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
    static let conflict = ShopError("already_enrolled")
    static let signInAgain = ShopError("sign_in_again")
    static let featureUnavailable = ShopError("feature_unavailable")

    static func ~= (lhs: ShopError, rhs: Error) -> Bool {
        (rhs as? ShopError)?.message == lhs.message
    }
}
