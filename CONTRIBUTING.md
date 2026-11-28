# Contributing

Thanks for considering a contribution to the Touchque Mobile SDK for iOS.

## Setup

You need Xcode 16 or later (CI uses Xcode 26) and an iOS simulator. The
package has no dependencies; open `Package.swift` in Xcode, or use
`xcodebuild`.

## Running tests

```bash
xcodebuild test -scheme Touchque-Package -destination 'platform=iOS Simulator,name=<an iPhone simulator>' CODE_SIGNING_ALLOWED=NO
```

The tests read shared files in `fixtures/`: the protocol vectors
(`offline-sign-vectors.json`, `vishing-shield-vectors.json`) and the TLS pins
(`mobile-tls-pins.json`). The same files check Touchque's server and its other
SDKs: never change one to make a test pass.

Also check the strict-concurrency build, the CocoaPods build and the example app:

```bash
xcodebuild build -scheme Touchque-Package -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO 'OTHER_SWIFT_FLAGS=$(inherited) -strict-concurrency=complete'
pod lib lint Touchque.podspec
xcodebuild build -project Example/DemoShop.xcodeproj -scheme DemoShop -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO
```

## Making a change

1. If it touches the protocol (what is signed, encrypted or sent), it must match
   Touchque's server byte for byte: cover it with a test against `fixtures/`.
2. Add tests. A behavior change without a test won't be merged.
3. Update `CHANGELOG.md` (Keep a Changelog format) under the version being
   prepared (`## [x.y.z] — Unreleased`).
4. Keep code, comments, docs and error messages in English.
5. Add no third-party dependency, and keep the CocoaPods build working (one
   `Touchque` module; the `TOUCHQUE_COCOAPODS` condition guards the imports).
6. `Example/backend/server.mjs` is the same file in every Touchque mobile
   example. Describe a change to it in your pull request; the maintainers keep
   the copies identical.

## Releasing

Touchque maintainers publish releases. A release is a tag: plain semver
without a `v` (`1.0.0`), which Swift Package Manager and the podspec's
`:tag => s.version.to_s` use as they are. Before the tag is created, these must
name the same version and the CI checks must pass on that commit: `s.version`
in `Touchque.podspec`, `Touchque.version` in `Sources/Touchque/Touchque.swift`,
and a dated `## [x.y.z] — YYYY-MM-DD` heading in `CHANGELOG.md`. The CI's tag
check runs only after a tag is pushed: it reports a wrong tag, it cannot stop
anyone from installing it, because Swift Package Manager and CocoaPods resolve
a tag as soon as it exists. A published tag is never moved or deleted.

## Pull requests

- Describe what changed and why, not just what. If it's a breaking change,
  say so explicitly and explain the migration.
- CI must pass.

## Reporting a security issue

Please don't open a public issue: see `SECURITY.md`.
