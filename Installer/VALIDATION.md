# Update feature validation — 2026-09-28

Initial local candidate: **2.5.8 / Android versionCode 158**. These original test packages predate the follow-up
change to manually versioned release events; publish a new tag to obtain that updated implementation.
No GitHub release has been published by this implementation task.

| Check | Result |
| --- | --- |
| .NET SDK | 9.0.308, installed in a separate local build directory; no framework migration |
| Update/core automated tests | 49 passed, 0 failed, 0 skipped |
| Release orchestration tests | 14 passed, covering manual versions, retry safety, duplicate events, withdrawal and final-signature publication |
| APK certificate regression tests | 18 passed; old/new apksigner output, wrong keys, multiple signers and malformed or missing certificate information |
| Manual-version platform builds | Windows and Android Release builds passed with version 2.6.0 and internal build 2006000; Android manifest values inspected |
| Windows Release publish | Passed, win-x64, .NET and Windows App SDK self-contained |
| Velopack packaging | Passed with 1.2.158; Setup EXE and full NUPKG produced |
| Android Release publish | Passed with JDK 17 and Android SDK 35 |
| APK inspection | Package ID, version name/code, non-debuggable configuration and permanent signing certificate verified using aapt/apksigner |
| Complete manifest | P-256/SHA-256 signature verified; all three final package sizes and SHA-256 hashes verified |
| Release workflow | actionlint passed |
| Repository checks | git diff --check passed; no private key or keystore files included |

The local distributable files are in `artifacts/ready-release-2.5.8/` (ignored by Git). That directory contains only
Setup, the full update package, the signed APK, the manifest and its detached signature. It contains no portable ZIP.

APK-verification follow-up: the failed GitHub build used a runner with Android Build Tools 37.0.0 installed.
Its `apksigner` prints `V3.0 Signer:` where versions 35/36 print `Signer #1`; the original parser incorrectly
rejected the new format. The corrected verifier was exercised with real Build Tools 35.0.0, 36.0.0, 36.1.0 and
37.0.0. A full signed Android Release publish of version **2.6.0 / versionCode 2006000** and all four package
verification runs passed. The APK is in `artifacts/apk-signature-fix-2.6.0/`; this is a local verification artifact,
not a published GitHub release. Both an actual development-key APK and a modified release APK were rejected.
The permanent signing keys and pinned certificate fingerprint were not changed. The 18 regression tests run in
both the pull-request and release workflows; actionlint and the 14 release orchestration tests also passed.

The automated suite covers signature/platform/version rejection, interrupted or tampered downloads, low storage,
metered network changes, six-hour throttling, concurrent calls, cached/offline installs, cancellation, post-restart
installation confirmation and the data-operation barrier. It includes nested-operation failures and expired async
contexts. It also runs the production app-lock/file encryption with a simulated secure store across replacement
service instances and checks unchanged data fixtures across consecutive and skipped versions.

The release-event revision additionally tests an incomplete newer release alongside an older complete release,
upload states, missing metadata/package assets, metadata CDN 404s, pagination, numeric release ordering and invalid
signatures. The publication tests use a simulated GitHub API and verify that remote package validation happens
before the signature upload. No test release was created in the real repository.

These tests do not prove OS-keystore, biometric or native installer persistence. The Windows 10/11 installation,
repair and two-update scenarios, Android API 21/26/current-device scenarios and a physical Android device remain
required before production acceptance. Follow the checklist in [UPDATES.md](UPDATES.md#validation).

An isolated Android API 37 / 16 KB AVD was created without using the existing personal AVD. The installed emulator
36.5.11 did not reach an online/boot-completed state during the smoke-test attempt, so no runtime result is claimed.
The original build with SkiaSharp.NativeAssets.Android 2.88.8 emitted XA0141 for 16 KB page alignment.

### Android alignment check on 2026-12-16

The Debug APK built with SkiaSharp 3.119.4 passed `zipalign -c -P 16 -v 4`. All 13 native libraries per
architecture (arm64-v8a and x86_64) passed the ELF load segment alignment check. The Android build no longer
emits XA0141. Repeat the checks on the final release package and verify QR image imports on a 16 KB device.

Permanent signing secrets are configured in GitHub. Encrypted local recovery material is outside the repository
at `%LOCALAPPDATA%\PasswordPhraseProducerSigning`; protect an independent offline backup and retain recovery
passwords as described in [UPDATES.md](UPDATES.md#release-inputs).
