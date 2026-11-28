//
//  Screens.swift
//  TouchqueUI
//
//  "Was this you?" after an approval given during a call (Second Thought),
//  the offline code, and `.touchqueApprovals()`, which presents them all.
//

import SwiftUI
#if !TOUCHQUE_COCOAPODS
import Touchque // CocoaPods builds one Touchque module
#endif

public struct TouchqueReconfirmView: View {
    public let item: TouchqueReconfirmation
    public var theme: TouchqueTheme
    public var onFinished: () -> Void

    @State private var working = false
    @State private var done: Bool?
    @State private var error: String?

    public init(item: TouchqueReconfirmation, theme: TouchqueTheme = TouchqueTheme(), onFinished: @escaping () -> Void = {}) {
        self.item = item
        self.theme = theme
        self.onFinished = onFinished
    }

    private var s: TouchqueStrings { theme.strings }
    private var accent: Color { theme.accent(for: nil) }
    private var name: String { theme.displayName ?? item.companyName }

    public var body: some View {
        VStack(spacing: 18) {
            Image(systemName: done == nil ? "questionmark.circle.fill" : (done == true ? "checkmark.circle.fill" : "hand.raised.fill"))
                .font(.system(size: 56))
                .foregroundStyle(done == false ? theme.danger : (done == true ? theme.success : accent))
            Text(s.reconfirmTitle).font(.title2.weight(.semibold)).foregroundStyle(theme.text)
            Text(done == nil
                 ? format(s.reconfirmBody, item.title, s.reconfirmSituation[item.situation] ?? item.situation)
                 : (done == true ? s.reconfirmDoneYes : format(s.reconfirmDoneNo, name)))
                .multilineTextAlignment(.center).font(.subheadline).foregroundStyle(theme.secondaryText)
            if let error { Text(error).font(.footnote).foregroundStyle(theme.danger).multilineTextAlignment(.center) }
            if done == nil {
                Button { answer(true) } label: { Text(s.reconfirmYes).font(.headline).frame(maxWidth: .infinity, minHeight: 50) }
                    .foregroundStyle(theme.onAccent).background(accent, in: RoundedRectangle(cornerRadius: theme.cornerRadius))
                Button { answer(false) } label: { Text(s.reconfirmNo).font(.headline).frame(maxWidth: .infinity, minHeight: 50) }
                    .foregroundStyle(theme.danger).background(theme.danger.opacity(0.1), in: RoundedRectangle(cornerRadius: theme.cornerRadius))
                Button(s.reconfirmLater) {
                    Touchque.shared.postponeReconfirmation()
                    onFinished()
                }
                .font(.footnote).foregroundStyle(theme.secondaryText)
            } else {
                Button(s.close) { onFinished() }.foregroundStyle(accent)
            }
            TouchqueAttribution(theme: theme).padding(.top, 4)
        }
        .disabled(working)
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(theme.background.ignoresSafeArea())
    }

    private func answer(_ yes: Bool) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                try await Touchque.shared.reconfirm(item, yes: yes)
                done = yes
            } catch TouchqueError.authenticationCancelled {
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

/// The time-based offline code, for when the phone has no connection.
public struct TouchqueOfflineCodeView: View {
    public var theme: TouchqueTheme
    @State private var generator: TouchqueOfflineCodeGenerator?
    @State private var code: TouchqueOfflineCode?
    @State private var error: String?
    @State private var now = Date()
    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(theme: TouchqueTheme = TouchqueTheme()) {
        self.theme = theme
    }

    private var s: TouchqueStrings { theme.strings }

    public var body: some View {
        VStack(spacing: 16) {
            Text(s.offlineTitle).font(.title2.weight(.semibold)).foregroundStyle(theme.text)
            if let code {
                Text(code.formatted).font(.system(size: 40, weight: .bold, design: .monospaced)).foregroundStyle(theme.text)
                    .textSelection(.enabled)
                Text(s.offlineBody).font(.subheadline).foregroundStyle(theme.secondaryText).multilineTextAlignment(.center)
                if let skew = code.clockSkew, abs(skew) > 90 {
                    Text(format(s.offlineClockOff, String(Int(abs(skew) / 60)))).font(.footnote).foregroundStyle(theme.warning)
                        .multilineTextAlignment(.center)
                }
            } else {
                Button { Task { await load() } } label: {
                    Text(s.offlineShow).font(.headline).frame(maxWidth: .infinity, minHeight: 50)
                }
                .foregroundStyle(theme.onAccent).background(theme.accent(for: nil), in: RoundedRectangle(cornerRadius: theme.cornerRadius))
            }
            if let error { Text(error).font(.footnote).foregroundStyle(theme.danger) }
            TouchqueAttribution(theme: theme).padding(.top, 4)
        }
        .padding(28)
        .onReceive(tick) { date in
            now = date
            if let generator, let current = code, date >= current.validUntil { code = generator.code(at: date) }
        }
        .onDisappear { generator = nil }
    }

    private func load() async {
        do {
            let made = try await Touchque.shared.offlineCodeGenerator()
            generator = made
            code = made.code()
            error = nil
        } catch TouchqueError.authenticationCancelled {
        } catch {
            self.error = error.localizedDescription
        }
    }
}

private struct TouchqueApprovalsModifier: ViewModifier {
    let theme: TouchqueTheme
    @ObservedObject private var touchque = Touchque.shared
    @State private var shown: TouchqueRequest?
    @State private var reconfirm: TouchqueReconfirmation?

    func body(content: Content) -> some View {
        content
            .onReceive(touchque.$requests) { list in
                if shown == nil, let next = list.first(where: { !$0.isExpired }) { shown = next }
            }
            .onReceive(touchque.$dueReconfirmation) { item in
                if shown == nil { reconfirm = item }
            }
            .sheet(item: $shown, onDismiss: showNext) { request in
                TouchqueApprovalView(request: request, theme: theme) { _ in shown = nil }
                    .presentationDetents([.large])
                    .interactiveDismissDisabled()
            }
            .sheet(item: Binding(get: { shown == nil ? reconfirm : nil }, set: { reconfirm = $0 })) { item in
                TouchqueReconfirmView(item: item, theme: theme) { reconfirm = nil }
                    .presentationDetents([.medium, .large])
            }
    }

    private func showNext() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
            if shown == nil { shown = touchque.requests.first(where: { !$0.isExpired }) }
        }
    }
}

public extension View {
    /// Presents Touchque requests and "Was this you?" questions over this view,
    /// in your brand. Put it on your root view once.
    func touchqueApprovals(theme: TouchqueTheme = TouchqueTheme()) -> some View {
        modifier(TouchqueApprovalsModifier(theme: theme))
    }
}
