# Security Policy

Touchque is a 2FA/authentication product, and this SDK holds your users'
approval keys. We take reports about it seriously and will respond quickly.

## Reporting a vulnerability

**Do not open a public GitHub issue for a security report.**

Email **security@touchque.com** with:

- A description of the issue and its impact.
- Steps to reproduce (a minimal example is ideal).
- The version affected.

We aim to acknowledge reports within 2 business days and to ship a fix or
mitigation within 90 days of a confirmed report, whichever the severity
warrants sooner. We'll credit you in the release notes unless you ask us not to.

## Scope

In scope: this package (the `Touchque`, `TouchqueUI` and `TouchqueBridge`
products and the `Touchque` pod) and its released versions. Enrollment, key
handling (Keychain, Secure Enclave), the signed approval messages, the
encrypted connection, TLS pinning, offline codes and the drop-in screens are
all fair game.

Out of scope: the Touchque backend/API itself, the dashboard, and the Touchque
Authenticator app. Report those to the same address; they're a separate
codebase with their own release cycle. The example app's backend
(`Example/backend`) is demo code, not meant for production: its sign-in takes
any e-mail address, so run it only with a separate test workspace and keep it
on 127.0.0.1 (its default).

## Supported versions

We support the latest major version. Fixes for older majors are made at our
discretion, prioritizing severity.

## Design notes for reviewers

- Your API key never goes into the app. Your backend asks Touchque for a
  one-time enrollment token (`POST /mobile/enrollments`) for a user it has
  signed in, and the app spends it. The token works once, for one user, until
  it expires.
- The approval key is a P-256 key in the Secure Enclave that signs only after
  Face ID / Touch ID / the passcode, over
  `touchque-approve:v2\n{requestId}\n{type}\n{number}\n{sha256 of the details shown}`.
  The call / screen-share context, the Second Thought answers and the device
  posture are signed by the same key in the same unlock.
- Device calls are HMAC-SHA256-signed with the device secret over
  `{deviceId}.{timestamp}.{nonce}.{sha256(body)}`. The secret lives in the
  Keychain (this device only, available after first unlock).
- Socket events are AES-256-GCM encrypted with a key from an X25519 exchange
  that the server signs over the whole handshake; the additional data binds the
  direction, the event, the session and a sequence number. The SDK reads only
  `joined`, the signed `key_exchange_ack` and the server's `error` refusals in
  plain text. A request, its update, or an approval or rejection the server
  confirms counts only when it is encrypted with the current session's key;
  anything else is dropped (a debug-level log names the event, nothing else).
  A plain-text `error` can still end a request on the screen, never approve one.
- `configure(_:)` refuses a `baseURL` that is not https (`insecure_base_url`).
  Only a debug build accepts plain http, and only to `localhost`, `127.0.0.1`,
  `::1` and `10.0.2.2`: the enrollment's answer carries the device secret, and
  any app on a phone can listen on localhost. The scheme and the host are
  lowercased once, and the socket follows the API: https gives wss, the
  debug-only http gives ws, anything else no connection.
- Approvals are hardware-signed only when the Secure Enclave key could be made
  at enrollment. On a phone without a passcode at that moment (or after a
  Secure Enclave error) the enrollment goes on without the key and
  `enrollment.hardwareKey` is false; it then stays on the device-secret proof
  (HMAC over the request id and the time, not the details) for its whole life,
  even after a passcode is set. Approving still needs the passcode or Face ID /
  Touch ID. An app that needs signed details checks `hardwareKey` after
  `enroll` and enrols again once the user has set a passcode.

## TLS pinning

- Connections to `touchque.com` and to its subdomains at any depth must pass
  the system's own trust evaluation for the host, and at least one certificate
  in the chain must carry one of these root keys (SPKI SHA-256, base64):

  | Root | Key | Pin |
  |---|---|---|
  | ISRG Root X1 | RSA-4096 | `C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=` |
  | ISRG Root X2 | EC P-384 | `diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=` |
  | ISRG Root YE | EC P-384 | `sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=` |
  | ISRG Root YR | RSA-4096 | `fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=` |
  | GTS Root R1 | RSA-4096 | `hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=` |
  | GTS Root R4 | EC P-384 | `mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=` |

- These are the roots of Let's Encrypt (ISRG) and Google Trust Services.
  Touchque gets its certificates from these two CAs only and moves only between
  them, so Let's Encrypt's own changes (new intermediates, a move between its
  roots) and a move to Google Trust Services need no SDK update. Pins are root
  keys, never the leaf or an intermediate.
- A chain the system trusts but that carries none of these keys (a proxy or a
  network that inspects TLS, a user-installed or corporate CA) fails closed:
  the call throws `TouchqueError.tlsPinMismatch` (`tls_pin_mismatch` through
  `TouchqueBridge`) and nothing is sent; the encrypted connection stays down
  and keeps retrying.
- A `baseURL` outside touchque.com (your own proxy, a local development
  server) uses the system's trust only.
- The pins change only with an SDK release: a root has to be pinned in a
  released SDK before Touchque can move to it, so keep the SDK up to date. The
  Android SDK pins the same keys. This repository's CI checks every week that
  the live chain of api.touchque.com carries one of them. The pins have no
  expiry, and there is no switch to turn pinning off.
