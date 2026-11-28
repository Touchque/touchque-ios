# Touchque Mobile SDK for iOS

Your own app approves for your users. A bank, a shop, a telecom operator, a
hospital, a game, an airline loyalty app: the customer confirms a sign-in, a
new delivery address, a payment or an AI agent's request **inside your app**,
in your brand, with Face ID / Touch ID. They never install another app.

Under the hood your app becomes a Touchque device: the same end-to-end
encrypted connection (X25519 + AES-256-GCM), the same Secure Enclave signature
over exactly what was shown, number matching, Vishing Shield (call-aware),
Second Thought, device posture and offline codes as the Touchque app. Your
backend asks for approvals the way it already does, with any Touchque server
SDK or the REST API.

- iOS 16 or later. Xcode 16 or later (tested with Xcode 26). For apps in the
  Swift 5 or the Swift 6 language mode. No third-party dependencies.
- `Touchque`: the headless core. `TouchqueUI`: drop-in SwiftUI screens.
  `TouchqueBridge`: one string-keyed API for the React Native and Flutter wrappers.

Documentation: https://support.touchque.com/docs ·
Source: https://github.com/Touchque/touchque-ios

## Before you start

- **The Mobile SDK must be on for your Touchque workspace.** Until it is, the
  calls your backend makes answer 403 `feature_off`, `feature_not_in_plan` or
  `feature_read_only`, and the SDK's own calls answer 403 `feature_off`: see
  [When the Mobile SDK is not available](#when-the-mobile-sdk-is-not-available).
- Your backend needs an API key of your workspace: in the
  [Touchque dashboard](https://dashboard.touchque.com), **2FA API → API keys**.
  The key never goes into the app.

## Install

### Swift Package Manager

In Xcode: **File → Add Package Dependencies…**, enter
`https://github.com/Touchque/touchque-ios.git`, choose **Up to Next Major
Version** from `1.0.0`, and add the `Touchque` and `TouchqueUI` products to
your app target.

In a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Touchque/touchque-ios.git", from: "1.0.0"),
],
targets: [
    .target(name: "YourApp", dependencies: [
        .product(name: "Touchque", package: "touchque-ios"),
        .product(name: "TouchqueUI", package: "touchque-ios"),
    ]),
]
```

Swift Package Manager records the commit of the version it resolved in
`Package.resolved`; commit that file.

### CocoaPods

```ruby
pod 'Touchque', :git => 'https://github.com/Touchque/touchque-ios.git', :tag => '1.0.0'
```

CocoaPods builds the same code as **one module**, `Touchque`: `import Touchque`
gives you the screens too, and there is no `import TouchqueUI`. The default
subspecs are `Touchque/Core` and `Touchque/UI`; `Touchque/Bridge` is for the
cross-platform wrappers. For a tag source, `Podfile.lock` records only the Git
URL and the tag, not the commit: to install exactly the code you reviewed, use
`:commit => '<the tag's commit>'` instead of `:tag`.

### React Native and Flutter

Use [`@touchque/react-native`](https://github.com/Touchque/touchque-react-native)
(npm) or [`touchque_flutter`](https://github.com/Touchque/touchque-flutter)
(pub.dev). Both run on this SDK's `TouchqueBridge`. Flutter's Swift Package
Manager integration and the Expo config plugin add it for you; with CocoaPods
(React Native without Expo, or Flutter with CocoaPods) add the `pod 'Touchque'`
line above to your Podfile.

### Your app

- `NSFaceIDUsageDescription` in Info.plist.
- The Keychain (any signed build has it).
- Optional: the **App Attest** capability, to prove your genuine app at enrollment.
- Optional: the **Push Notifications** capability, to reach the app when it is closed.

The SDK ships a privacy manifest (`PrivacyInfo.xcprivacy`). It declares
UserDefaults (CA92.1) and the boot-session clock behind offline codes
(35F9.1), and the data the SDK sends to Touchque, all linked to the user, none
used for tracking, only for the app's function (sign-in approval and fraud
prevention):

- **Device ID:** the push token and the Secure Enclave public key;
- **User ID:** the enrollment ties this device to your user;
- **Other diagnostic data:** device posture (model, OS version, screen lock,
  biometrics type, jailbreak, debugger, proxy, simulator) and, during an
  approval, whether a call or screen recording is active.

Xcode merges it into your app's privacy report; your App Store privacy answers
should include these three types.

## 1. Configure once

```swift
import Touchque

do {
    try Touchque.shared.configure(TouchqueConfiguration())   // https://api.touchque.com, TLS-pinned
} catch {
    assertionFailure("\(error)")   // only a baseURL that is not https throws
}
```

Call it at launch (for example in `application(_:didFinishLaunchingWithOptions:)`),
before anything else. `configure` throws `TouchqueError.insecureBaseURL` (code
`insecure_base_url`) for a `baseURL` that is not https. Plain http works only in
a debug build, and only for `localhost`, `127.0.0.1`, `::1` and `10.0.2.2`. The
scheme and the host are used in lowercase.

## 2. Enrol a signed-in user

Your **backend** asks Touchque for a one-time token for the user it just signed
in:

```http
POST /mobile/enrollments
{ "externalUsername": "user-1842" }
→ 201 { "enrollmentToken": "tqe_…", "expiresAt": "…", … }
```

Every Touchque server SDK has this call: `createEnrollment` in Node.js, PHP and
Java (for example `tq.mobile.createEnrollment({ externalUsername })` in
`@touchque/node`), `create_enrollment` in Python and Ruby,
`Mobile.CreateEnrollment` in Go and `Mobile.CreateEnrollmentAsync` in .NET.
`externalUsername` is your own stable id for the user. The token works once and
expires after 10 minutes by default (`ttlSeconds`, 60–86400, or the
workspace's `enrollTtlSeconds`).

Your app hands it to the SDK:

```swift
try await Touchque.shared.enroll(token: tokenFromYourBackend)
```

The SDK creates its Secure Enclave key, proves your app with App Attest when it
can, and becomes the user's approver in one call. Your backend gets a
`DEVICE_LINKED` webhook with `"via": "mobile_sdk"`.

A user who already approves from another phone (409 `already_enrolled`), or
whose approvals are frozen because they reported a request as not theirs (409
`account_frozen`), needs `"replace": true` on the backend call. Whoever spends
that token becomes the user's approver, and the old phone stops: ask the user
first ("Another phone approves for you. Move approvals to this phone?"), and
check them again (a fresh sign-in or a step-up) before your backend sends
`replace`.

When the user signs out of your app: `await Touchque.shared.unenroll()`.

## 3. Ask for approvals (backend)

```http
POST /login/request
{ "externalUsername": "user-1842", "type": "CHANGE_ADDRESS",
  "details": [{ "label": "New delivery address", "value": "12 Market Street, Springfield" }] }
```

Any action type works; nothing assumes payments. The request reaches your app
instead of the Touchque app. A critical action type asks for number matching:
your app or page that started the action shows the number (`challengeCode` in
the answer), and the user types it on the approval screen.

## 4. Push

While your app is in the foreground the SDK is connected, and requests arrive
without a push. To reach a closed or backgrounded app, a push wakes it. There
are two ways, chosen per workspace:

- **Touchque sends the push** with your APNs key. Add the key (.p8) in the
  dashboard (**Customer products → Mobile SDK**) or with `PUT /mobile/settings`:

  ```http
  PUT /mobile/settings
  { "apns": { "keyId": "<key id>", "teamId": "<team id>", "topic": "com.example.shop",
              "key": "<contents of the .p8 file>", "production": true } }
  ```

  Touchque stores the key encrypted and never returns it.

- **Your backend sends the push.** Without an APNs key, Touchque sends your
  backend a signed `MOBILE_PUSH` webhook for every request:

  ```json
  { "event": "MOBILE_PUSH", "deviceId": "…", "platform": "ios", "pushToken": "…",
    "alert": { "title": "🔐 Change delivery address", "body": "Demo Shop is waiting for your approval." },
    "data": { "touchque": "{\"v\":1,\"k\":\"approval\",\"did\":\"…\",\"rid\":\"…\",\"exp\":\"…\"}" } }
  ```

  Verify its signature like any Touchque webhook. Then send a notification with
  your own APNs key, with `data.touchque` unchanged as the custom key
  `touchque`. `alert` is only a suggested English text: send your own (in the
  user's language) or that one. The server SDKs turn the webhook into the push
  for you: `mobilePushFromWebhook` in Node.js, `mobile_push_from_webhook` in
  Python, `MobilePushFromWebhook` in Go, `Mobile::pushFromWebhook` in PHP,
  `Mobile.pushFromWebhook` in Java, `Mobile.push_from_webhook` in Ruby and
  `MobileResource.PushFromWebhook` in .NET.

Either way the push carries no secret, no details and no number: it only wakes
the SDK, which reads the request over its encrypted connection.
`POST /mobile/devices/{deviceId}/test-push` sends a harmless test push and tells
you which way it went.

In the app:

```swift
// AppDelegate
func application(_ app: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
    Task { @MainActor in Touchque.shared.setPushToken(token) }
}

// UNUserNotificationCenterDelegate
func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions {
    let info = n.request.content.userInfo
    if Touchque.isTouchquePush(info) { _ = await MainActor.run { Touchque.shared.handlePush(info) }; return [] }
    return [.banner]
}
func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse) async {
    _ = await MainActor.run { Touchque.shared.handlePush(r.notification.request.content.userInfo) }
}
```

In the Swift 6 language mode, declare the conformance as
`@preconcurrency UNUserNotificationCenterDelegate` on your main-actor delegate
(for example `class AppDelegate: NSObject, UIApplicationDelegate,
@preconcurrency UNUserNotificationCenterDelegate`).

## 5. Show requests

Drop-in, in your brand:

```swift
import TouchqueUI   // with CocoaPods: import Touchque

RootView()
    .touchqueApprovals(theme: TouchqueTheme(
        accent: .brand, logo: Image("Logo"), displayName: "Demo Shop"))
```

It shows who asks and what (the details exactly as signed), where from, a fake
site warning (approve disabled), a call / screen-share warning, risk reasons,
number matching, a code to type back, then Face ID. After an approval given
during a call it asks "Was this you?" once the call ends (Second Thought).
Every text is in `TouchqueTheme.strings` (English by default). When an
approval does not go through but nothing was decided, the screen keeps the
request, shows a line for people (`strings.refused[code]`, or `strings.retry`
for a code without one, never the server's text for developers) and the
Approve button reads "Try again". Every screen ends with a small "Secured by
Touchque" line in your theme's colours. You may translate it (`securedBy`), but
it always names Touchque: a text without the name shows the English default.

`TouchqueOfflineCodeView` shows the time-based offline code.

Headless, with your own UI:

```swift
Touchque.shared.$requests                 // waiting requests, newest first
try await Touchque.shared.approve(request, number: "42")      // Face ID + signature
try await Touchque.shared.reject(request, reason: .notMe)     // .decline / .notMe / .coached
Touchque.shared.$dueReconfirmation        // "Was this you?"
try await Touchque.shared.reconfirm(item, yes: true)
let codes = try await Touchque.shared.offlineCodeGenerator()  // codes.code().formatted
let challenge = try Touchque.shared.openOfflineQR(scannedText) // a Touchque offline QR
let code = try await Touchque.shared.offlineQRCode(for: challenge, pick: number)
```

`approve` and `reject` return a `TouchqueOutcome`: `.approved(provisional:)`,
`.rejected` or `.refused(code:message:retryable:)`. When
`outcome.isRetryable`, nothing was decided: the request stays in `requests`
and the user can try again. These codes are retryable
(`TouchqueOutcome.retryableCodes`, the same set on Android): `NOT_CONNECTED`
(no secure connection yet) and `TIMEOUT` (no answer within 25 seconds), which
the SDK sets itself, and `APPROVAL_TOKEN_REQUIRED`, `APPROVE_FAILED`,
`BIOMETRIC_ATTESTATION_EXPIRED`, `BIOMETRIC_ATTESTATION_REQUIRED`,
`CHALLENGE_REQUIRED`, `DEVICE_SECRET_UNAVAILABLE`,
`HARDWARE_SIGNATURE_REQUIRED`, `NOT_AUTHENTICATED` and
`RISK_ENGINE_UNAVAILABLE` from Touchque. A refusal Touchque marks
`terminal: false` is retryable too, whatever its code. Any other refusal ends
the request; translate the lines for these codes in `strings.refused` as well.

## When the Mobile SDK is not available

Until the Mobile SDK is on for your workspace, Touchque answers with 403 and
`{ "error": "feature_off" | "feature_not_in_plan" | "feature_read_only", "feature": "mobile_sdk", "message": "…" }`:

- **Your backend's calls** (`POST /mobile/enrollments`, `PUT /mobile/settings`,
  `DELETE /mobile/devices/{deviceId}`…) can get any of the three:
  `feature_off` while the Mobile SDK is not available on Touchque,
  `feature_not_in_plan` when it is not in your organization's plan (an owner or
  admin adds it in the Touchque dashboard), and `feature_read_only` for changes
  while it is being turned off (reads still work for 14 days).
- **The SDK's own calls** (`enroll`, the enrollment check, `unenroll`) get only
  `feature_off`, while the Mobile SDK is switched off on Touchque. They throw
  `TouchqueError.featureUnavailable(feature:reason:message:)`.

The enrollment already on the phone is kept. Keep your current sign-in checks
for those users and don't offer approvals in the app:

```swift
do {
    try await Touchque.shared.enroll(token: token)
} catch TouchqueError.featureUnavailable {
    // Not available for this workspace: hide the "approve in this app" option.
}
```

For `feature_off`, ask Touchque at https://support.touchque.com.

## Reference

### `Touchque.shared`

| | |
|---|---|
| `configure(_:)` | Once at launch; throws `insecureBaseURL` for a `baseURL` that is not https. Calling it again closes the previous connection. |
| `enroll(token:)` / `unenroll()` | Become / stop being the user's approver. |
| `enrollment`, `isEnrolled` | The enrolled user (`deviceId`, `externalUsername`, `companyName`, `brandColor`, `hardwareKey`, `attestation`). |
| `refreshEnrollment()` | Asks Touchque whether this phone still approves (runs at launch and on each return to the foreground). |
| `requests` | Waiting requests, newest first (`@Published`). |
| `approve(_:number:code:answers:)`, `reject(_:reason:)` | Decide a request. |
| `dueReconfirmation`, `pendingReconfirmations`, `reconfirm(_:yes:)`, `postponeReconfirmation()` | "Was this you?" after an approval given during a call. |
| `offlineCode()`, `offlineCodeGenerator()`, `openOfflineQR(_:)`, `offlineQRCode(for:pick:)` | Offline codes. |
| `setPushToken(_:)`, `handlePush(_:)`, `Touchque.isTouchquePush(_:)` | Push. |
| `connect()`, `disconnect()`, `connectionState` | The encrypted connection (managed for you in the foreground). |
| `onCall`, `screenShared` | The phone's call / screen-share state when the last request arrived. |
| `keysLost` | The Secure Enclave key is gone (the passcode was turned off): enrol again. |
| `onRequest`, `onOutcome`, `onUnenrolled` | Callbacks: a new request; a request ended or an answer did not go through; the enrollment ended (replaced, removed, signed out). |
| `serverLogo` | The workspace logo Touchque sent at enrollment. |

`TouchqueConfiguration`: `baseURL` (default `https://api.touchque.com`),
`keychainService`, `keychainAccessGroup` (share the enrollment with your app
extensions), `authenticationReason` (the Face ID prompt for a request; a
`@MainActor` closure, so it may read your main-actor state),
`connectInForeground` (default `true`).

### Errors

`TouchqueError`:

| Case | Meaning |
|---|---|
| `notConfigured` | `configure(_:)` was not called. |
| `insecureBaseURL` | `configure(_:)` refused the `baseURL` (code `insecure_base_url`): https only; plain http only for `localhost`, `127.0.0.1`, `::1` and `10.0.2.2` in a debug build. |
| `notEnrolled` / `alreadyEnrolled` | No enrollment on this phone / one already exists (`unenroll()` first). |
| `enrollment(code:message:)` | The token was refused: `enrollment_expired`, `enrollment_used`, `enrollment_not_found`, `already_enrolled`, `account_frozen`, `app_not_allowed`, `attestation_required`, `attestation_invalid` (the App Attest evidence did not verify), `invalid_request` (a malformed token or app id), `keychain_unavailable` (an unsigned build). |
| `featureUnavailable(feature:reason:message:)` | The Mobile SDK is not available for the workspace (see above). |
| `server(status:code:message:)` | Any other refusal from Touchque. |
| `network(_:)` | The call did not reach Touchque. |
| `tlsPinMismatch` | The connection presented a certificate that does not chain to a pinned root key (code `tls_pin_mismatch`): a proxy or a network that inspects TLS. Nothing was sent. |
| `authenticationCancelled` | The user cancelled Face ID / Touch ID / the passcode. |
| `hardwareKeyUnavailable` | The Secure Enclave key could not sign. |
| `invalidNumber`, `invalidCode`, `unansweredQuestions` | The number, the code or the Second Thought answers are missing or wrong. |
| `phishingSite` | The request came from a fake site and cannot be approved. |
| `offline(_:)` | An offline code or QR could not be made or opened; its `TouchqueOfflineFailure` is one of the codes below. |

`TouchqueOfflineFailure` (the same codes on Android and in the wrappers):

| Code | When |
|---|---|
| `offline_not_ready` | This phone has no usable offline key: it has not reached Touchque since it enrolled, or the key can't be used (no Secure Enclave, or the key was invalidated). |
| `not_for_this_phone` | The QR was made for another phone or account. It may be fake. |
| `offline_qr_invalid` | Not a Touchque offline QR, damaged, or a version this SDK does not read. |
| `offline_keys_renewed` | The QR was made for offline keys this phone has renewed since: open the app once with an internet connection. |

`NOT_CONNECTED` and `TIMEOUT` are not errors: `approve` and `reject` return
them as `.refused(code:message:retryable:)` (see
[Show requests](#5-show-requests)).

`TouchqueBridge` (React Native, Flutter): a refused outcome is
`{ "status": "refused", "code", "message", "retryable" }`, and a failed call
rejects with the codes above (`insecure_base_url`, `tls_pin_mismatch`,
`offline_not_ready`, `not_for_this_phone`, `offline_qr_invalid`,
`offline_keys_renewed`, `feature_off`…).

### Workspace settings

```http
PUT /mobile/settings
{ "iosAppIds": ["TEAMID.com.example.shop"], "attestation": "required" }
```

With app ids set (your Team ID and bundle id), only your apps may enrol;
`attestation: "required"` refuses an app that can't prove itself with App
Attest. `GET /mobile/devices`, `GET /mobile/devices/{deviceId}` and
`DELETE /mobile/devices/{deviceId}` list, show and remove devices; a removed
device signs itself out on its next check.

## Security

- The enrollment token works once, for one user, until it expires; only its
  hash is stored, and only the user's newest token works.
- Approvals are signed in the Secure Enclave over the request, its type, the
  typed number and the details shown; the server refuses anything else.
- Call / screen-share context and posture are signed by the same key in the same unlock.
- The socket accepts only a server key signed over the whole handshake, and
  after that only events encrypted with the session's key. A request, its
  update or an approval that arrives in plain text is dropped, before the key
  exchange and after it; only `joined`, the signed key exchange answer and the
  server's `error` refusals are read in plain text.
- TLS pinning: connections to `touchque.com` and its subdomains must chain to
  one of the pinned root keys (Let's Encrypt's ISRG Root X1, X2, YE, YR and
  Google Trust Services' GTS Root R1, R4), on top of the system's own checks,
  so a user-installed or corporate CA can't read or change them; a failure is
  `tlsPinMismatch`. A `baseURL` outside touchque.com (your own proxy) gets the
  system's trust only. The pins change only with an SDK release: keep the SDK
  up to date. See `SECURITY.md`.
- A release build accepts only an https `baseURL`; a debug build also plain
  http to `localhost`, `127.0.0.1`, `::1` and `10.0.2.2`.
- Secrets live in the Keychain (this device only) and the Secure Enclave; a
  reinstalled app starts fresh. With a shared `keychainAccessGroup`, only the
  app that enrolled does: an app extension or a sibling app never erases its
  enrollment.
- The enrollment ends on this phone only when Touchque says the device is gone;
  a phone clock set wrong does not end it (signatures use Touchque's clock once
  a response has set it).
- `enrollment.hardwareKey` says whether approvals are signed by the Secure
  Enclave. It is false on the simulator, and on a phone where the key could
  not be made at enrollment (no passcode set then, or a Secure Enclave error).
  Such an enrollment stays on the device-secret proof (the request id and the
  time, not the details) for its whole life, even after the user sets a
  passcode. If your app needs signed details, check it after `enroll`: ask the
  user to set a passcode, then `unenroll()` and enrol again.

Report a vulnerability to security@touchque.com, not in a public issue: see
`SECURITY.md`.

## Example app

`Example/DemoShop.xcodeproj` is a small store app that approves a new delivery
address and a web checkout in the app. It comes with its backend
(`Example/backend/server.mjs`, Node.js 22 or later, no dependencies), which
needs an API key of a separate test workspace and listens on 127.0.0.1 unless
you set `HOST`. `Example/README.md` explains how to run them.

## Tests

```sh
xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=iPhone 17' CODE_SIGNING_ALLOWED=NO
```

`VectorTests` check the protocol texts and codes against the shared test
vectors in `fixtures/`, and each offline failure's code. `TLSPinTests` check
that the pinned keys are exactly those in `fixtures/mobile-tls-pins.json` and
that a chain without a pinned key is told apart. `SocketE2ETests` check that
only end-to-end encrypted events reach the app. `ResilienceTests` cover what
must not end an enrollment or lose an answer (a phone clock set wrong, a
proxy's own refusal, an approval confirmed after the timeout, a refusal the
user can try again, an app extension sharing the Keychain, a second
`configure`) and the `baseURL` rules. `TouchqueBridgeTests` cover what the
wrappers receive: plain values, milliseconds, `retryable`, stable error codes,
and themes from plain values.

## Support and license

Questions and problems: https://support.touchque.com. Contributions: see
`CONTRIBUTING.md`. MIT licensed: see `LICENSE`.
