//
//  RootView.swift
//  Demo Shop screens: sign in, account (approvals on/off), delivery address,
//  offline code.
//

import SwiftUI
import Touchque
import TouchqueUI

struct RootView: View {
    @EnvironmentObject private var shop: ShopModel

    var body: some View {
        NavigationStack {
            if shop.signedIn { AccountView() } else { SignInView() }
        }
        .tint(ShopModel.brand)
        // Every Touchque request and "Was this you?" shows over the app, in the shop's brand.
        .touchqueApprovals(theme: shop.approvalTheme)
    }
}

private struct SignInView: View {
    @EnvironmentObject private var shop: ShopModel
    @State private var email = ""

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Image(systemName: "bag.fill").font(.system(size: 64)).foregroundStyle(ShopModel.brand)
            Text("Demo Shop").font(.largeTitle.bold())
            TextField("E-mail", text: $email)
                .keyboardType(.emailAddress).textInputAutocapitalization(.never).autocorrectionDisabled()
                .padding(14).background(Color(uiColor: .secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                .accessibilityIdentifier("email")
            Button { Task { await shop.signIn(email) } } label: {
                Text("Sign in").font(.headline).frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(.borderedProminent)
            .accessibilityIdentifier("signIn")
            if let status = shop.status { Text(status).font(.footnote).foregroundStyle(.secondary) }
            Spacer()
        }
        .padding(24)
        .disabled(shop.busy)
        // The shop's stored e-mail (kept when an expired session was forgotten), else the demo's.
        .onAppear { if email.isEmpty { email = shop.email.isEmpty ? "ada@demo-shop.example" : shop.email } }
    }
}

private struct AccountView: View {
    @EnvironmentObject private var shop: ShopModel
    @ObservedObject private var touchque = Touchque.shared
    @State private var newAddress = "12 Market Street, Springfield"

    var body: some View {
        List {
            Section {
                LabeledContent("Signed in as", value: shop.email)
            }
            Section {
                if let enrollment = touchque.enrollment {
                    Label("On for this phone", systemImage: "checkmark.shield.fill").foregroundStyle(ShopModel.brand)
                    LabeledContent("Signed by", value: enrollment.hardwareKey ? "Secure Enclave" : "Device secret (simulator)")
                    LabeledContent("Connection", value: touchque.connectionState.rawValue.capitalized)
                    NavigationLink("Offline code") { TouchqueOfflineCodeView(theme: ShopModel.theme) }
                } else {
                    Button("Approve sensitive changes in this app") { Task { await shop.enableApprovals() } }
                        .accessibilityIdentifier("enable")
                }
            } header: {
                Text("Approvals")
            } footer: {
                Text("Changes to your account and payments you start on the website are confirmed here with Face ID.")
            }
            Section("Delivery address") {
                Text(shop.address).accessibilityIdentifier("address")
                TextField("New address", text: $newAddress).accessibilityIdentifier("newAddress")
                Button("Save new address") { Task { await shop.changeAddress(to: newAddress) } }
                    .disabled(touchque.enrollment == nil || newAddress.isEmpty)
                    .accessibilityIdentifier("saveAddress")
            }
            if let status = shop.status {
                Section { Text(status).accessibilityIdentifier("status") }
            }
            Section {
                Button("Sign out", role: .destructive) { Task { await shop.signOut() } }
            }
        }
        .navigationTitle("Account")
        .disabled(shop.busy)
        // Only after the customer says yes does the shop ask Touchque to move approvals (replace).
        .alert("Move approvals", isPresented: $shop.askReplace) {
            Button("Move here") { Task { await shop.enableApprovals(replace: true) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Another phone approves for you. Move approvals to this phone? That phone will stop approving.")
        }
    }
}
