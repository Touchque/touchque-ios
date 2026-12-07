//
//  Signals.swift
//  Touchque
//
//  What the phone says about itself with an approval:
//  - Vishing Shield context: is a call going on (or just ended), is the screen
//    shared or recorded ("call=…;capture=…;remote=…"), signed by the same key
//    in the same unlock as the approval (touchque-ctx:v1);
//  - posture: OS and app version, model, screen lock, biometrics, jailbreak /
//    tamper / debugger / simulator (touchque-posture:v1), signed the same way.
//  Byte for byte the same texts as the Touchque app (test vectors:
//  fixtures/vishing-shield-vectors.json).
//

import CallKit
import Foundation
import LocalAuthentication
import MachO
import UIKit

enum VishingShield {
    static let recentCallWindow: TimeInterval = 600

    enum CallState: String { case active, recent, none, na }
    enum Flag: String { case on = "1", off = "0", na }

    struct Context: Equatable {
        var call: CallState
        var capture: Flag
        var remote: Flag
        static let unknown = Context(call: .na, capture: .na, remote: .na)
        var canonical: String { "call=\(call.rawValue);capture=\(capture.rawValue);remote=\(remote.rawValue)" }
        /// A call going on or just ended, the screen shared, or remote control on.
        var isCoaching: Bool { call == .active || call == .recent || capture == .on || remote == .on }
        /// Happening right now: the red warning on the approval screen.
        var isLiveRisk: Bool { call == .active || capture == .on || remote == .on }
    }

    /// What the app remembers about calls. Same rule as the server's `callStateFromLooks`
    /// (shared vectors, "callState"): a suspended app does not see a call end, so when it next
    /// looks and the call is gone, the end is dated to the last look that still saw the call,
    /// never to the wake-up. Otherwise a call from hours ago reads as "recent" right after the
    /// app opens. While a call is on and the app runs, it looks every few seconds.
    struct CallMemory: Equatable {
        var wasActive = false
        /// Last moment a connected call was seen (Unix seconds)
        var lastSeenActiveAt: TimeInterval?
        /// Stored end of the last call (Unix seconds)
        var lastEndedAt: TimeInterval?

        /// One look at the call state. Returns the end it recorded, if this look saw a call gone.
        @discardableResult
        mutating func look(active: Bool, at now: TimeInterval) -> TimeInterval? {
            if active {
                wasActive = true
                lastSeenActiveAt = now
                return nil
            }
            guard wasActive else { return nil }
            wasActive = false
            // A flag left by an older build has no time: when that call ended is unknown, so no end is recorded.
            guard let seen = lastSeenActiveAt else { return nil }
            lastEndedAt = seen
            return seen
        }

        /// The call bucket at `now`
        func callState(active: Bool, at now: TimeInterval, window: TimeInterval = recentCallWindow) -> CallState {
            if active { return .active }
            guard let ended = lastEndedAt else { return .none }
            let since = now - ended
            return since >= 0 && since <= window ? .recent : .none
        }
    }

    static func ctxMessage(requestId: String, ctx: String) -> String {
        ["touchque-ctx:v1", requestId, ctx].joined(separator: "\n")
    }

    static func reconfirmMessage(requestId: String, ctx: String) -> String {
        ["touchque-reconfirm:v1", requestId, ctx].joined(separator: "\n")
    }

    /// reason: "UNDO" or "COACHED"
    static func revokeMessage(requestId: String, reason: String) -> String {
        ["touchque-revoke:v1", requestId, reason].joined(separator: "\n")
    }

    /// Host only, lowercase, non-ASCII labels as punycode: a look-alike address
    /// can't pass for the brand's own name.
    static func displayHost(_ raw: String?) -> String? {
        guard var s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
        if let r = s.range(of: "://") { s = String(s[r.upperBound...]) }
        if let cut = s.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { s = String(s[..<cut]) }
        if let at = s.lastIndex(of: "@") { s = String(s[s.index(after: at)...]) }
        s = s.lowercased()
        let labels = s.split(separator: ".", omittingEmptySubsequences: false).map { label -> String in
            let l = String(label)
            if l.unicodeScalars.allSatisfy({ $0.isASCII }) { return l }
            return punycode(l).map { "xn--" + $0 } ?? ""
        }
        let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789.-:[]")
        let host = String(labels.joined(separator: ".").filter { allowed.contains($0) }.prefix(253))
        return host.isEmpty ? nil : host
    }

    /// RFC 3492 punycode encoder (one label, without "xn--").
    static func punycode(_ input: String) -> String? {
        let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700
        let scalars = input.unicodeScalars.map { Int($0.value) }
        var output: [Character] = scalars.filter { $0 < 0x80 }.map { Character(UnicodeScalar(UInt8($0))) }
        let basicCount = output.count
        var handled = basicCount
        if basicCount > 0 { output.append("-") }
        var n = 128, delta = 0, bias = 72

        func adapt(_ delta: Int, _ numPoints: Int, _ first: Bool) -> Int {
            var d = first ? delta / damp : delta / 2
            d += d / numPoints
            var k = 0
            while d > ((base - tMin) * tMax) / 2 {
                d /= base - tMin
                k += base
            }
            return k + (base - tMin + 1) * d / (d + skew)
        }
        func digit(_ d: Int) -> Character { Character(UnicodeScalar(UInt8(d < 26 ? d + 97 : d + 22))) }

        while handled < scalars.count {
            guard let m = scalars.filter({ $0 >= n }).min() else { return nil }
            let (step, overflow) = (m - n).multipliedReportingOverflow(by: handled + 1)
            if overflow { return nil }
            delta += step
            n = m
            for c in scalars {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                        if q < t { break }
                        output.append(digit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(digit(q))
                    bias = adapt(delta, handled + 1, handled == basicCount)
                    delta = 0
                    handled += 1
                }
            }
            delta += 1
            n += 1
        }
        return String(output)
    }
}

/// Call and screen-share signals at the moment of approval. CallKit's call
/// observer needs no permission and sees neither numbers nor app names; it
/// covers cellular, FaceTime and CallKit VoIP calls (WhatsApp, Teams…).
/// Main thread only: its observer reports on the main queue.
@MainActor
final class TQCoachingSignals: NSObject, CXCallObserverDelegate {
    static let shared = TQCoachingSignals()
    nonisolated static var callEnded: Notification.Name { Notification.Name("TouchqueCallEnded") }

    private let observer = CXCallObserver()
    private let defaults = UserDefaults.standard
    private let lastEndedKey = "com.touchque.sdk.last_call_ended_at"
    private let wasActiveKey = "com.touchque.sdk.call_was_active"
    private let lastSeenActiveKey = "com.touchque.sdk.call_last_seen_active_at"
    private let heartbeatInterval: TimeInterval = 15
    private var heartbeat: Timer?
    private var started = false
    /// Looks come from the main queue and from approval code: one read-modify-write at a time.
    private let lock = NSLock()

    func start() {
        guard !started else { return }
        started = true
        observer.setDelegate(self, queue: nil)
        // The last look before iOS suspends the app, and the first after it resumes.
        for name in [UIApplication.didEnterBackgroundNotification, UIApplication.willEnterForegroundNotification] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                self?.refresh()
            }
        }
        refresh()
    }

    var isCallActive: Bool { observer.calls.contains { !$0.hasEnded && $0.hasConnected } }

    var lastCallEndedAt: Date? { memory.lastEndedAt.map { Date(timeIntervalSince1970: $0) } }

    /// `setDelegate(self, queue: nil)`: called on the main queue.
    nonisolated func callObserver(_ callObserver: CXCallObserver, callChanged call: CXCall) {
        MainActor.assumeIsolated { _ = refresh() }
    }

    private var memory: VishingShield.CallMemory {
        get {
            let seen = defaults.double(forKey: lastSeenActiveKey)
            let ended = defaults.double(forKey: lastEndedKey)
            return VishingShield.CallMemory(
                wasActive: defaults.bool(forKey: wasActiveKey),
                lastSeenActiveAt: seen > 0 ? seen : nil,
                lastEndedAt: ended > 0 ? ended : nil
            )
        }
        set {
            defaults.set(newValue.wasActive, forKey: wasActiveKey)
            if let seen = newValue.lastSeenActiveAt { defaults.set(seen, forKey: lastSeenActiveKey) } else { defaults.removeObject(forKey: lastSeenActiveKey) }
            if let ended = newValue.lastEndedAt { defaults.set(ended, forKey: lastEndedKey) } else { defaults.removeObject(forKey: lastEndedKey) }
        }
    }

    /// iOS does not wake a suspended app when a call ends: the last moment a
    /// call was seen is kept, and its end is dated to that moment the next
    /// time anyone looks (VishingShield.CallMemory).
    @discardableResult
    func refresh(now: Date = Date()) -> Bool {
        let active = isCallActive
        lock.lock()
        var m = memory
        let ended = m.look(active: active, at: now.timeIntervalSince1970)
        memory = m
        lock.unlock()
        setHeartbeat(on: active)
        // An end that falls outside the window is an old call seen gone on wake-up: nothing to ask about.
        if let ended, now.timeIntervalSince1970 - ended <= VishingShield.recentCallWindow {
            NotificationCenter.default.post(name: Self.callEnded, object: nil)
        }
        return active
    }

    /// While a call is on and the app runs, keep its last-seen time fresh; a suspended app's timer stops with it.
    private func setHeartbeat(on: Bool) {
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.setHeartbeat(on: on) }
            return
        }
        if on, heartbeat == nil {
            heartbeat = Timer.scheduledTimer(withTimeInterval: heartbeatInterval, repeats: true) { [weak self] _ in
                self?.refresh()
            }
        } else if !on {
            heartbeat?.invalidate()
            heartbeat = nil
        }
    }

    func snapshot(now: Date = Date()) -> VishingShield.Context {
        #if DEBUG
        // The simulator can't place calls: -touchqueSimulateCall active|recent for end-to-end tests.
        if let i = CommandLine.arguments.firstIndex(of: "-touchqueSimulateCall"), i + 1 < CommandLine.arguments.count,
           let simulated = VishingShield.CallState(rawValue: CommandLine.arguments[i + 1]) {
            return VishingShield.Context(call: simulated, capture: captureState(), remote: .na)
        }
        #endif
        let active = refresh(now: now)
        let call = memory.callState(active: active, at: now.timeIntervalSince1970)
        // iOS has no third-party remote-control API: remote is always "na".
        return VishingShield.Context(call: call, capture: captureState(), remote: .na)
    }

    private func captureState() -> VishingShield.Flag {
        let scenes = UIApplication.shared.connectedScenes
        if scenes.contains(where: { $0.session.role == .windowExternalDisplayNonInteractive }) { return .on }
        let windowScenes = scenes.compactMap { $0 as? UIWindowScene }
        guard !windowScenes.isEmpty else { return .na }
        if #available(iOS 17.0, *) {
            return windowScenes.contains { $0.traitCollection.sceneCaptureState == .active } ? .on : .off
        }
        return UIScreen.main.isCaptured ? .on : .off
    }
}

/// The app's own integrity checks (self-reported; the hardware key and App
/// Attest are the proofs).
enum TQIntegrity {
    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    static func isJailbroken() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        let paths = [
            "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
            "/private/var/lib/apt/", "/usr/bin/ssh", "/private/var/stash", "/usr/libexec/sftp-server",
            "/usr/bin/cycript", "/usr/lib/libcycript.dylib", "/var/lib/cydia",
        ]
        if paths.contains(where: { FileManager.default.fileExists(atPath: $0) }) { return true }
        let probe = "/private/touchque_probe_\(UUID().uuidString)"
        if (try? "x".write(toFile: probe, atomically: true, encoding: .utf8)) != nil {
            try? FileManager.default.removeItem(atPath: probe)
            return true
        }
        let injected = ["fridagadget", "frida-agent", "cynject", "libcycript", "substrateloader", "sslkillswitch",
                        "mobilesubstrate", "tweakinject", "cydiasubstrate", "librevealserver"]
        for i in 0..<_dyld_image_count() {
            guard let raw = _dyld_get_image_name(i) else { continue }
            let name = String(cString: raw).lowercased()
            if injected.contains(where: { name.contains($0) }) { return true }
        }
        return false
        #endif
    }

    static func isProxyConfigured() -> Bool {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return false }
        return ["HTTPProxy", "HTTPSProxy", "SOCKSProxy"].contains { !((settings[$0] as? String) ?? "").isEmpty }
    }

    static func isBeingDebugged() -> Bool {
        #if DEBUG
        return false
        #else
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
        #endif
    }
}

/// Device trust: the phone's state as short sorted-key JSON, signed with the approval.
enum TQPosture {
    @MainActor
    static func snapshot(sdkVersion: String) -> String? {
        let auth = LAContext()
        var error: NSError?
        let screenLock = auth.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
        _ = auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        let biometrics: String
        switch auth.biometryType {
        case .faceID: biometrics = "face"
        case .touchID: biometrics = "touch"
        default: biometrics = "none"
        }
        var fields: [String: Any] = [
            "platform": "ios",
            "osVersion": UIDevice.current.systemVersion,
            "model": modelIdentifier(),
            "screenLock": screenLock,
            "biometrics": biometrics,
            "jailbroken": TQIntegrity.isJailbroken(),
            "tampered": false,
            "debugger": TQIntegrity.isBeingDebugged(),
            "simulator": TQIntegrity.isSimulator,
            "sdk": "touchque-ios/\(sdkVersion)",
        ]
        if let app = appVersion() { fields["appVersion"] = app }
        guard let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8), text.count <= 1024 else { return nil }
        return text
    }

    static func appVersion() -> String? {
        let info = Bundle.main.infoDictionary
        guard let version = info?["CFBundleShortVersionString"] as? String else { return nil }
        if let build = info?["CFBundleVersion"] as? String, !build.isEmpty { return "\(version) (\(build))" }
        return version
    }

    static func modelIdentifier() -> String {
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] { return simulated }
        var info = utsname()
        uname(&info)
        let id = Mirror(reflecting: info.machine).children.reduce(into: "") { result, element in
            if let byte = element.value as? Int8, byte != 0 { result.append(Character(UnicodeScalar(UInt8(byte)))) }
        }
        return id.isEmpty ? "iPhone" : id
    }
}
