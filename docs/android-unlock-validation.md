# Android unlock regression checks

Use an isolated Android emulator with a screen lock, one test fingerprint and synthetic vault data.
Select its serial explicitly for every ADB command. Keep the existing installation and use APKs
signed with the same certificate for both sides of the test.

## Biometric recovery

1. Enable biometric unlock for the app, both vaults and the Authenticator. Leave each area and
   check that a fresh biometric confirmation opens it again.
2. Register a second test fingerprint in Android settings. Reopen the app. When Android retires
   the original key, verify that the login screen explains the invalid enrollment and that the
   password attempt count is unchanged.
3. Select re-enrollment, enter the existing app password and confirm the system prompt. Lock the
   app and verify that the next fingerprint opens it.
4. Open each protected area separately. After an obsolete enrollment is detected, check that
   the repair switch starts off. Enable it and provide that area's password. Confirm that the
   system prompt appears even over the Authenticator modal. Leave and re-enter each area.
5. Repeat with a cancelled prompt. Password access must remain available, the attempt counter
   must stay unchanged, and the optional setup must never grant access on its own.

## Reopening the app

Use the launcher component returned by
`adb -s <emulator> shell cmd package resolve-activity --brief com.companyname.passwordphraseproducer`.

- From an unlocked session, press Home and immediately launch the app again. Repeat after short
  delays and with an open biometric prompt. Expect a locked session and a usable login screen.
- To destroy just the current activity, start a fresh test session with
  `adb -s <emulator> shell am start -W --activity-no-history -n <component>`. Unlock, press Home,
  wait for Android to finish the activity and launch normally. Check that the process ID stays
  the same and that the loading indicator gives way to login.
- To exercise overlapping activity lifetimes, press Home and then run
  `adb -s <emulator> shell am start -W -f 0x10008000 -n <component>` on the test emulator.
  The new activity must have its own window, request authentication and open only after approval.
