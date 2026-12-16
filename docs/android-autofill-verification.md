# Android Autofill verification

The initial checks used synthetic accounts and a separate native test app with no network permission. It presents username and password fields, then creates a one-time code field in the same activity. The emulators used the Pixel 6 profile on x86-64. Fingerprint tests used the emulator's simulated sensor.

| Environment | Check | Result |
| --- | --- | --- |
| Android 15, API 35 | Install and query Android for available Autofill services | The app installed and its provider stayed unavailable. |
| Android 16, API 36 | Select the provider and manually associate the test app with one entry | A neutral suggestion appeared. After password authentication the login fields filled without an account picker. |
| Android 16, API 36 | Set up biometrics and approve the login with its linked Authenticator | One fingerprint authorized the login and the next code. Tapping the suggestion inserted the current code, verified against an independent TOTP calculation. |
| Android 16, API 36 | Wait 61 seconds before requesting the code, then repeat after entering a login manually | Each case required fresh authentication. The code could be filled independently. |
| Android 16, API 36 | Cancel the biometric prompt | The login fields stayed empty. |
| Android 16, API 36 | Associate two entries and select the account without an Authenticator link | The picker appeared after authentication. The other account's code was unavailable through the login grant. |
| Android 16, API 36 | Reinstall the test app with the same package name and a different signing key | After authentication the provider reported no matching account. |
| API 37 emulator, Chrome 145 | Select the third-party provider option and restart Chrome | Setup completed. Website form filling remains unverified. |

## Automated coverage

Run `dotnet test PasswordPhraseProducer.Updates.Tests/PasswordPhraseProducer.Updates.Tests.csproj -c Release` from the repository root. The full .NET 9 suite passed 423 tests with no skips. Android x64 and ARM64 plus Windows x64 Debug builds completed with warnings.

The Autofill tests cover exact HTTPS hosts, signer sets, ambiguous fields, consent and Digital Asset Links responses with a simulated HTTP handler, all eight biometric policy combinations, cancellation, revocation, expiry at 60 seconds and competing requests for a single grant. Storage tests cover encrypted snapshots, synchronization, deletion history, backup and transfer.

## Remaining release checks

- On a physical Android 16 or newer device, repeat the login and code flow with the hardware biometric sensor. Lock the screen between steps and verify that the grant expires.
- In Chrome, use a controlled HTTPS form with synthetic credentials. Verify the saved host, a different port on that host, an unassigned subdomain and a cross-origin frame. Only the exact host should receive credentials. A new Autofill session must require fresh approval for the code.
- With a controlled app and website, decline online verification and confirm the server receives no request. Then approve verification and check both valid and mismatched Digital Asset Links statements.
- Sync, restore and transfer between two updated devices. Check that removing an app binding persists and that biometric enrollment and active grants remain local.
