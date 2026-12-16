# Password Phrase Producer

A cross-platform .NET MAUI application that helps you **create strong passwords and passphrases**, manage secure vaults, and run a built-in authenticator. It blends multiple deterministic and random generation techniques with an entropy analyzer, while keeping sensitive data encrypted at rest and optionally protected by biometrics.

---

## ✨ Highlights

- **Multi-mode password & passphrase generator** with an entropy analyzer and guided suggestions.
- **Password Vault** for login credentials (encrypted at rest, optional biometrics).
- **Data Vault** for additional secure entries (separate encrypted store).
- **Authenticator (TOTP)** with manual entry or QR scanning.
- **Encrypted sync file** for merging vault/authenticator data across devices.
- **Cross-platform UI** built with .NET MAUI for Android, iOS, macOS (Catalyst), and Windows.

---

## 🔐 Password generation modes

The app ships with a catalog of generation techniques. Each mode has a dedicated UI and runs through the same entropy analysis pipeline.

- **1 Word Password** – deterministic hash for a single word.
- **Alternate Words** – alternating word concatenation.
- **TBV1 / TBV1 With Errors / TBV2 / TBV3** – triple verification patterns with different safety levels.
- **Mirror Lock** – mirrored phrase with a checksum.
- **Segment Rotation** – rotate text segments for structural variation.
- **Diceware Seeded** – diceware phrases with optional deterministic seed.
- **Symbol Mixer** – inject symbols and tune capitalization.
- **Pattern Cascade** – repeatable word/number cascades.
- **Caesar Cipher** – classic Caesar shift ciphering.
- **Random Password** – configurable random characters and length.
- **Base64 Encoder** – Base64 encoding for passwords.
- **Word Substitution** – leet-style and smart substitutions.

---

## 🧠 Entropy analysis

Every generated password/phrase is evaluated with an entropy analyzer that considers length, character set size, and variety. The analyzer returns:

- **Entropy and score**
- **Strength label**
- **Suggested improvements**

---

## 🗃️ Vaults & security

The app offers two separate encrypted vaults:

- **Password Vault** – store credentials with category filtering, search, and biometric unlock.
- **Data Vault** – store other secure items in a separate encrypted store.

Password Vault entries can use any generation method directly from the editor. Generated results can also be applied to a new or existing entry using **Im Tresor verwenden**. When saving an existing entry with a new password, choose **Ja, übernehmen** if the password has already been changed at the service. This saves the editor changes and makes the new password current in one operation. Choose **Nur vormerken** to keep the current password until **Wechsel bestätigen** is selected in the detail view. The last previous password is available only in the detail view and can be removed there.

Each Password Vault entry can optionally hold recovery codes issued by the account provider. Expand **Backup-Codes** while adding or editing an entry. Type a code or use **Liste einfügen** with one code per line. The editor keeps codes hidden and lets you remove them by number. If your provider issues a fresh set, choose **Liste ersetzen**, enter the new codes and confirm the replacement when saving. The new list starts with all codes available.

Open the entry details to see how many codes remain. A warning appears when fewer than three are available. Tap the eye to reveal one code at a time or copy a masked code directly. Copying leaves the code available. After redeeming it, confirm **Als verwendet markieren** in the prompt or use the check mark to open that prompt later. Used codes are hidden by default. **Verwendete anzeigen** shows their numbers and redemption dates. **Rückgängig** makes a code available again if it was marked by mistake.

Usage and undo actions sync per code. If two devices mark different codes while offline, both changes survive the next merge. Replacing the list retires the previous set and its usage history across devices.

### Linked Authenticator codes

Select **Verknüpfen** in the password editor and authenticate with the Authenticator password or its configured biometrics. Search existing accounts by issuer, account or category and save the entry. The password stores only the Authenticator entry ID. Selecting an account does not reveal or copy its code.

Use **Freigeben und kopieren** below the password to approve and copy the current code. Tap the digits to copy again. The tile and details share the same live code and countdown. Refreshing the display leaves the clipboard unchanged. The app attempts to remove its unchanged copy after 30 seconds or at code expiry, whichever comes first. Background restrictions can delay cleanup until the app resumes.

Each linked password requires separate approval. Use the lock beside a code to revoke it individually. Leaving or locking the Password Vault or putting the app to sleep ends all approvals. Anyone with access to the open vault can see approved codes. Reading the encrypted Authenticator snapshot briefly decrypts the full set inside the service. Only approved keys remain in session memory, and the Authenticator stays locked for normal access.

Links travel with the password through sync, backups and local transfer. Each device requires its own approval. If the Authenticator account arrives later, its link remains pending. A confirmed deletion removes the link automatically when the password vault can safely save the change. Accounts with matching names are never substituted.

Update every device before sharing files that contain backup codes or links. The app reads older snapshots and sync files. It uses password snapshot and sync format 5 for code usage, undo and list replacement, version 4 for links, version 3 for backup codes alone and version 2 for entries without these features. This prevents older clients from silently losing new fields. Full backups and local transfer retain the encrypted v3 backup envelope.

A small amber exclamation mark in the Password Vault overview highlights active passwords unchanged for at least 180 days. It opens the entry details and has no popup or notification. Password change dates are encrypted with the entry and preserved by sync and backups. Editing metadata or staging a password does not reset the reminder; confirming a different active password does. For older entries without a password change date, the last recorded entry edit is used as a conservative lower bound and preserved on subsequent edits.

Security highlights:

- **PBKDF2** with a high iteration count for master keys.
- **AES-GCM encryption** for vault files, TOTP secrets, and sync content.
- Optional **biometric unlock** on Android and Windows (per vault or at the app-lock layer).
  iOS and Mac Catalyst require the password until biometric key protection is implemented there.

---

## 🔑 Authenticator (TOTP)

The authenticator module supports:

- **Time-based one-time passwords (TOTP)**
- **Manual entry** (issuer, account, secret) and optional categories for manual entries and imports
- **Editing** via the pencil button for issuer, account and category. The secret and code settings stay fixed.
- **Grouped entries** with a category filter and search across category, issuer and account. Entries without a category appear under **Allgemein**.
- **QR scanning** via the camera: codes are detected continuously and imported automatically
- **Google Authenticator export** (`otpauth-migration://`), including exports split over several QR codes
- **Import from a screenshot/photo** or by pasting an `otpauth://` link

---

## Local device transfer

On Windows and Android, open **Einstellungen → Daten → Lokaler Transfer** on both devices in the same private network. Choose **Senden** on the source device and **Empfangen** on the other. Scan the QR code or enter the address, port and six session words, then approve the connection on the sender.

Each device asks you to unlock the required local vaults individually. Use the vault password or, if enabled for that vault, Windows Hello or Android biometrics. A typo keeps you on the same step and preserves the downloaded backup. The usual attempt limits still apply. The receiver only creates missing vaults after you confirm the import. Local transfer does not start a sync with the configured file.

---

## 🔄 Encrypted sync file

Synchronization is built around a single encrypted file that contains:

- Password Vault entries
- Data Vault entries
- Authenticator entries

The file is encrypted with an AES-GCM key derived from a sync password, allowing you to place it in a cloud-synced folder and merge changes across devices safely.

---

## 🧰 Tech stack

- **.NET MAUI** single-project app
- **Otp.NET** for TOTP
- **ZXing + Camera.MAUI** for QR scanning
- **CommunityToolkit.Maui** for UI helpers

---

## 🏗️ Build & run

> Note: You need the **.NET 9 SDK** and the **MAUI workload** for your target platform(s).

```bash
# Restore and build the MAUI app
DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet build "Password Phrase Producer/PasswordPhraseProducer.csproj"
```

### Platform examples

```bash
# Android
DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet build "Password Phrase Producer/PasswordPhraseProducer.csproj" -f net9.0-android -p:PppTargetFramework=net9.0-android

# Windows (only on Windows hosts)
DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet build "Password Phrase Producer/PasswordPhraseProducer.csproj" -f net9.0-windows10.0.19041.0 -p:PppTargetFramework=net9.0-windows10.0.19041.0
```

---

## 📦 Installation and updates

Download the Windows `*-Setup.exe` or Android `*_android_signed.apk` from
[GitHub Releases](https://github.com/timbornemann/Password-Phrase-Producer/releases).
Windows Setup includes the required runtimes and installs for the current user.

In **Einstellungen → App-Updates**, the app checks for stable releases and downloads updates on unmetered
connections. Installation starts only after clicking the update button; Android also asks for system confirmation.
Vaults, passwords, authenticator entries, settings and sync connections stay in place.

The first switch from the old Android signing key can require one uninstall and restore from an export.
Windows portable/Schnellinstaller users install Setup once and keep their existing data.
Historical MSIX users need a one-time export/import. Subsequent updates do not require exports or reinstallation.

- [Windows installation and repair](Installer/Windows/README.md)
- [Signing, release pipeline, key recovery and acceptance tests](Installer/UPDATES.md)

Every push to `main` runs **Verify Windows and Android builds**. It runs the automated tests and Release builds
for Windows (self-contained, including the Velopack package) and Android. Those outputs stay on the runner:
the check does not sign with the release keys and does not attach files to a release.

To publish a new version, create a **normal GitHub release** with your chosen
tag, for example `v2.6.0`. The release workflow uses app version `2.6.0`,
builds and verifies both platforms, then attaches their files to that release. The signed update manifest is
completed last, so apps ignore the release while its files are still being prepared. Drafts and prereleases are
excluded. See the [step-by-step release procedure](Installer/UPDATES.md#publication).

---

## 📁 Project structure

```
Password Phrase Producer/
├── PasswordGenerationTechniques/  # Generators + techniques
├── Services/                      # Vaults, security, sync, entropy
├── ViewModels/                    # MVVM logic
├── Views/                         # XAML UI
├── Models/                        # Data models and DTOs
└── Resources/                     # App icons, fonts, images
```

---

## 📝 License

This project is licensed under the terms of the repository's license file.
