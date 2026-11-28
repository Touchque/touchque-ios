//
//  ApprovalView.swift
//  TouchqueUI
//
//  The drop-in approval screen: who is asking, what (the details as the
//  server rendered them; the approval signs exactly these), from where, the
//  warnings that matter (a fake site, a call or a shared screen going on, risk
//  reasons), number matching, a code to type back, then Face ID / Touch ID.
//

import SwiftUI
#if !TOUCHQUE_COCOAPODS
import Touchque // CocoaPods builds one Touchque module
#endif

public struct TouchqueApprovalView: View {
    public let request: TouchqueRequest
    public var theme: TouchqueTheme
    public var onFinished: (TouchqueOutcome) -> Void

    @ObservedObject private var touchque = Touchque.shared
    @State private var number = ""
    @State private var code = ""
    @State private var answers: [String: Bool] = [:]
    @State private var phase: Phase = .asking
    @State private var lastReject: TouchqueRejectReason?
    @State private var now = Date()
    @FocusState private var focused: Field?

    private enum Field { case number, code }
    private enum Phase: Equatable { case asking, working, error(String), done(TouchqueOutcome) }
    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    public init(request: TouchqueRequest, theme: TouchqueTheme = TouchqueTheme(), onFinished: @escaping (TouchqueOutcome) -> Void = { _ in }) {
        self.request = request
        self.theme = theme
        self.onFinished = onFinished
    }

    /// The latest state of the request (risk and fake-site updates arrive live).
    private var live: TouchqueRequest { touchque.requests.first { $0.id == request.id } ?? request }
    private var s: TouchqueStrings { theme.strings }
    private var accent: Color { theme.accent(for: live) }
    private var name: String { theme.displayName ?? (live.companyName.isEmpty ? "Your app" : live.companyName) }
    private var remaining: Int { max(0, Int(live.expiresAt.timeIntervalSince(now).rounded(.up))) }
    private var phishing: Bool { live.mirror?.isPhishing == true }

    public var body: some View {
        ZStack {
            theme.background.ignoresSafeArea()
            switch phase {
            case .done(let outcome):
                result(outcome)
            default:
                asking
            }
        }
        .onReceive(tick) { date in
            now = date
            // Time is up: say so and close (the server refuses it now anyway).
            if waitingForUser, live.expiresAt <= date { show(.refused(code: "REQUEST_EXPIRED", message: s.expired, retryable: false)) }
        }
        .onAppear { focused = live.asksNumber ? .number : (live.codeReply != nil ? .code : nil) }
    }

    // MARK: - Asking

    private var asking: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                if phishing { banner(s.phishingTitle, format(s.phishingBody, live.mirror?.host ?? "?"), theme.danger, "xmark.shield.fill") }
                if touchque.onCall && live.callAware { banner(s.onCallTitle, s.onCallBody, theme.danger, "phone.fill") }
                if touchque.screenShared { banner(s.screenSharedTitle, s.screenSharedBody, theme.danger, "rectangle.on.rectangle") }
                if let risk = live.risk, risk.isVisible, !phishing { riskBanner(risk) }
                detailsCard
                ForEach(live.questions, id: \.id) { question($0) }
                if live.asksNumber { numberEntry }
                if let reply = live.codeReply { codeEntry(reply) }
                if case .error(let message) = phase {
                    Text(message).font(.footnote).foregroundStyle(theme.danger)
                }
                buttons
                TouchqueAttribution(theme: theme).padding(.top, 4)
            }
            .padding(20)
        }
        .scrollDismissesKeyboard(.interactively)
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 14) {
            logo.frame(width: 48, height: 48).clipShape(RoundedRectangle(cornerRadius: 12))
            VStack(alignment: .leading, spacing: 2) {
                Text(format(s.asking, name)).font(.subheadline).foregroundStyle(theme.secondaryText)
                Text(live.title).font(.title2.weight(.semibold)).foregroundStyle(theme.text)
            }
            Spacer(minLength: 0)
            countdown
        }
    }

    @ViewBuilder private var logo: some View {
        if let logo = theme.logo {
            logo.resizable().scaledToFit().foregroundStyle(accent)
        } else if let image = touchque.serverLogo {
            Image(uiImage: image).resizable().scaledToFit()
        } else {
            ZStack {
                accent
                Text(String(name.prefix(1)).uppercased()).font(.title2.bold()).foregroundStyle(theme.onAccent)
            }
        }
    }

    private var countdown: some View {
        let fraction = max(0, min(1, live.expiresAt.timeIntervalSince(now) / live.lifetime))
        return ZStack {
            Circle().stroke(theme.surface, lineWidth: 4)
            Circle().trim(from: 0, to: fraction).stroke(remaining <= 10 ? theme.danger : accent, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Text("\(remaining)").font(.caption.monospacedDigit().weight(.semibold)).foregroundStyle(theme.text)
        }
        .frame(width: 40, height: 40)
        .accessibilityLabel(format(s.expiresIn, String(remaining)))
    }

    private func banner(_ title: String, _ body: String, _ color: Color, _ symbol: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol).foregroundStyle(color).font(.headline)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(theme.text)
                Text(body).font(.footnote).foregroundStyle(theme.secondaryText).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .background(color.opacity(0.1), in: RoundedRectangle(cornerRadius: theme.cornerRadius))
        .overlay(RoundedRectangle(cornerRadius: theme.cornerRadius).stroke(color.opacity(0.35)))
    }

    private func riskBanner(_ risk: TouchqueRequest.Risk) -> some View {
        let reasons = risk.reasons.compactMap { s.riskReasons[$0] }
        return banner(s.riskTitle, reasons.isEmpty ? "" : reasons.map { "• \($0)" }.joined(separator: "\n"),
                      risk.isHigh ? theme.danger : theme.warning, "exclamationmark.triangle.fill")
    }

    private var detailsCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            if live.critical {
                Label(s.critical, systemImage: "exclamationmark.circle").font(.caption.weight(.semibold)).foregroundStyle(theme.warning)
                    .padding(.horizontal, 14).padding(.top, 12)
            }
            ForEach(Array(live.details.enumerated()), id: \.offset) { index, detail in
                row(detail.label, detail.value)
                if index < live.details.count - 1 { Divider().padding(.leading, 14) }
            }
            let origin = [live.origin.location, live.origin.summary].compactMap { $0 }.joined(separator: " · ")
            if !origin.isEmpty {
                if !live.details.isEmpty { Divider().padding(.leading, 14) }
                row(s.from, origin)
            }
            if live.details.isEmpty && origin.isEmpty && !live.summary.isEmpty {
                Text(live.summary).font(.subheadline).foregroundStyle(theme.secondaryText).padding(14)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.surface, in: RoundedRectangle(cornerRadius: theme.cornerRadius))
    }

    private func row(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption).foregroundStyle(theme.secondaryText)
            Text(value).font(.body.weight(.medium)).foregroundStyle(theme.text).textSelection(.enabled)
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
    }

    private var numberEntry: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(s.typeNumber).font(.subheadline.weight(.medium)).foregroundStyle(theme.text)
            ZStack {
                TextField("", text: $number)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
                    .focused($focused, equals: .number)
                    .opacity(0.02)
                    .onChange(of: number) { value in number = String(value.filter(\.isNumber).prefix(live.numberDigits ?? 2)) }
                HStack(spacing: 10) {
                    ForEach(0..<(live.numberDigits ?? 2), id: \.self) { i in
                        let chars = Array(number)
                        Text(i < chars.count ? String(chars[i]) : "")
                            .font(.title.monospacedDigit().weight(.semibold))
                            .foregroundStyle(theme.text)
                            .frame(width: 52, height: 60)
                            .background(theme.surface, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(i == chars.count && focused == .number ? accent : .clear, lineWidth: 2))
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
                .onTapGesture { focused = .number }
            }
        }
    }

    /// A Second Thought question: two equal answers, none chosen until the user taps one.
    private func question(_ q: TouchqueRequest.Question) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(q.text).font(.subheadline.weight(.medium)).foregroundStyle(theme.text).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                answerButton(q, true, s.yes)
                answerButton(q, false, s.no)
            }
        }
    }

    private func answerButton(_ q: TouchqueRequest.Question, _ value: Bool, _ label: String) -> some View {
        let chosen = answers[q.id] == value
        return Button { answers[q.id] = value } label: {
            Text(label).font(.headline).frame(maxWidth: .infinity, minHeight: 46)
        }
        .foregroundStyle(chosen ? theme.onAccent : theme.text)
        .background(chosen ? accent : theme.surface, in: RoundedRectangle(cornerRadius: theme.cornerRadius))
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }

    private func codeEntry(_ reply: TouchqueRequest.CodeReply) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(s.codeFrom[reply.channel ?? ""] ?? s.typeCode).font(.subheadline.weight(.medium)).foregroundStyle(theme.text)
            if let target = reply.target { Text(target).font(.caption).foregroundStyle(theme.secondaryText) }
            TextField("", text: $code)
                .keyboardType(reply.numeric ? .numberPad : .asciiCapable)
                .textContentType(.oneTimeCode)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .font(.title3.monospaced())
                .focused($focused, equals: .code)
                .padding(12)
                .background(theme.surface, in: RoundedRectangle(cornerRadius: 12))
        }
    }

    /// The request is on screen for the user to answer (also after an attempt that did not go through).
    private var waitingForUser: Bool {
        switch phase {
        case .asking, .error: return true
        case .working, .done: return false
        }
    }

    /// The last approval did not go through (no channel, a timeout, a check to
    /// repeat): the request is still open and Approve reads "Try again".
    private var approvalFailed: Bool {
        if case .error = phase { return lastReject == nil }
        return false
    }

    private var canApprove: Bool {
        // `remaining` follows the once-a-second tick; `isExpired` is the clock now.
        guard !phishing, remaining > 0, !live.isExpired, phase != .working else { return false }
        if live.asksNumber && number.count != (live.numberDigits ?? 0) { return false }
        if let reply = live.codeReply, code.filter({ $0 != " " && $0 != "-" }).count < reply.minLength { return false }
        if live.questions.contains(where: { answers[$0.id] == nil }) { return false }
        return true
    }

    private var buttons: some View {
        VStack(spacing: 10) {
            Button(action: approve) {
                HStack {
                    if phase == .working { ProgressView().tint(theme.onAccent) }
                    Text(approvalFailed ? s.tryAgain : s.approve).font(.headline)
                }
                .frame(maxWidth: .infinity, minHeight: 52)
            }
            .foregroundStyle(theme.onAccent)
            .background(canApprove ? accent : accent.opacity(0.35), in: RoundedRectangle(cornerRadius: theme.cornerRadius))
            .disabled(!canApprove)

            Button { reject(.decline) } label: {
                Text(s.deny).font(.headline).frame(maxWidth: .infinity, minHeight: 50)
            }
            .foregroundStyle(theme.text)
            .background(theme.surface, in: RoundedRectangle(cornerRadius: theme.cornerRadius))
            .disabled(phase == .working)

            HStack {
                Button(s.notMe) { reject(.notMe) }
                Spacer()
                if live.callAware { Button(s.coached) { reject(.coached) }.multilineTextAlignment(.trailing) }
            }
            .font(.footnote.weight(.medium))
            .foregroundStyle(theme.danger)
            .disabled(phase == .working)
            .padding(.top, 4)
        }
    }

    // MARK: - Actions

    private func approve() {
        focused = nil
        // Checked again at the tap, before Face ID / Touch ID starts: an expired request only gets REQUEST_EXPIRED.
        guard !live.isExpired else {
            return show(.refused(code: "REQUEST_EXPIRED", message: s.expired, retryable: false))
        }
        lastReject = nil
        phase = .working
        Task {
            do {
                let outcome = try await touchque.approve(live, number: number, code: code, answers: answers)
                show(outcome)
            } catch TouchqueError.authenticationCancelled {
                phase = .asking
            } catch {
                phase = .error(error.localizedDescription)
            }
        }
    }

    private func reject(_ reason: TouchqueRejectReason) {
        focused = nil
        lastReject = reason
        phase = .working
        Task {
            do {
                show(try await touchque.reject(live, reason: reason))
            } catch {
                phase = .error(error.localizedDescription)
            }
        }
    }

    private func show(_ outcome: TouchqueOutcome) {
        // The request stays (the SDK keeps it for these): the user can try again, nothing was denied.
        // People see the screen's own line, never the server's text for developers.
        if outcome.isRetryable, case .refused(let code, _, _) = outcome {
            phase = .error(s.refused[code ?? ""] ?? s.retry)
            return
        }
        phase = .done(outcome)
        let delay: Double
        switch outcome {
        case .approved(let provisional): delay = provisional ? 3.5 : 1.2
        case .rejected: delay = lastReject == .decline || lastReject == nil ? 1.0 : 3.0
        case .refused: delay = 3.5
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { onFinished(outcome) }
    }

    // MARK: - Result

    private func result(_ outcome: TouchqueOutcome) -> some View {
        let (symbol, color, title, body): (String, Color, String, String?) = {
            switch outcome {
            case .approved(let provisional):
                return ("checkmark.circle.fill", theme.success, s.approved, provisional ? s.approvedProvisional : nil)
            case .rejected:
                let reported = lastReject == .notMe || lastReject == .coached
                return ("xmark.circle.fill", theme.danger, s.denied, reported ? format(s.reported, name) : nil)
            case .refused(let code, let message, _):
                return ("exclamationmark.octagon.fill", theme.danger, s.denied, s.refused[code ?? ""] ?? message)
            }
        }()
        return VStack(spacing: 16) {
            Image(systemName: symbol).font(.system(size: 64)).foregroundStyle(color)
            Text(title).font(.title2.weight(.semibold)).foregroundStyle(theme.text)
            if let body { Text(body).multilineTextAlignment(.center).font(.subheadline).foregroundStyle(theme.secondaryText) }
            Button(s.close) { onFinished(outcome) }.padding(.top, 8).foregroundStyle(accent)
            TouchqueAttribution(theme: theme).padding(.top, 8)
        }
        .padding(32)
    }
}
