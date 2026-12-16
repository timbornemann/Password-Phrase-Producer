namespace Password_Phrase_Producer.Services.Autofill;

internal enum AutofillFieldKind { Unknown, Username, Email, Password, NewPassword, Authenticator }

/// <summary>Classify only hints and field metadata. Never inspect a user's input.</summary>
internal static class AutofillFields
{
    internal static AutofillFieldKind Classify(string[] hints, string description, string type,
        bool passwordInput, bool emailInput, bool numeric, int maximumLength)
    {
        var tokens = hints.SelectMany(h => h.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Select(h => h.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var text = description.ToLowerInvariant();
        var metadata = text + " " + string.Join(" ", tokens);
        var words = text.Split([' ', '-', '_', '.', ':', '[', ']', '(', ')', '/'], StringSplitOptions.RemoveEmptyEntries);

        if (tokens.Overlaps(["new-password", "newpassword", "newusername"]) ||
            Contains(metadata, "newpassword", "new_password", "new-password", "new password", "neues passwort",
                "password_confirmation", "confirm-password", "confirm_password", "confirmpassword", "confirm password",
                "passwort bestätigen", "signup", "sign-up", "sign_up", "register", "registrier"))
            return AutofillFieldKind.NewPassword;

        if (Contains(metadata, "sms", "backup", "recovery", "wiederherstell", "ersatzcode", "transaction",
            "transaktion", "securecode", "pincode", "pin_code", "passcode", "creditcard", "credit-card",
            "cc-", "captcha", "einmalpasswort per", "code per", "passwordreset", "password_reset", "reset-password") ||
            words.Any(w => w is "pin" or "tan" or "cvv" or "cvc" or "reset" or "mtan" or "pushtan" ||
               w.EndsWith("pin", StringComparison.Ordinal) || w.StartsWith("pin", StringComparison.Ordinal)) ||
            tokens.Overlaps(["pin", "tan", "off", "cc-number", "cc-csc"]))
            return AutofillFieldKind.Unknown;

        bool password = passwordInput || type == "password" || tokens.Overlaps(["password", "current-password"]);
        bool username = tokens.Contains("username") || words.Any(w => w is "username" or "benutzername");
        bool email = emailInput || type == "email" || tokens.Overlaps(["email", "emailaddress"]) ||
            words.Any(w => w is "email" or "mail");
        bool otp = tokens.Overlaps(["2faappotpcode", "one-time-code", "totp", "otp"]) ||
            words.Any(w => w is "totp" or "otp" or "authenticator" or "2fa") ||
            Contains(text, "authenticatorcode", "totpcode", "einmalcode", "one time code");

        if (otp)
        {
            if (username || email || password || maximumLength is > 0 and < 6 ||
                Contains(metadata, "mail", "phone", "mobile", "telefon", "handy", "nachricht", "text message",
                    "whatsapp", "push", "textcode", "devicecode", "device_code"))
                return AutofillFieldKind.Unknown;
            return AutofillFieldKind.Authenticator;
        }
        if (numeric || type is "tel" or "number" or "search" or "url" ||
            Contains(metadata, "otp", "verification code", "verification_code", "security code",
                "sicherheitscode", "one time", "one-time", "einmal", "2fa"))
            return AutofillFieldKind.Unknown;
        if (password) return username || email ? AutofillFieldKind.Unknown : AutofillFieldKind.Password;
        if (username || words.Any(w => w is "user" or "login")) return AutofillFieldKind.Username;
        return email ? AutofillFieldKind.Email : AutofillFieldKind.Unknown;
    }

    // A standalone email field may be a mailing list or a reset form. Support
    // username-first logins only with a positive username/login indication.
    internal static bool CanFillLogin(int usernameCount, int passwordCount, bool usernameOnlyIsEmail,
        bool isRegistration) =>
        !isRegistration && usernameCount <= 1 && passwordCount <= 1 &&
        (passwordCount == 1 || usernameCount == 1 && !usernameOnlyIsEmail);

    private static bool Contains(string value, params string[] terms) =>
        terms.Any(term => value.Contains(term, StringComparison.Ordinal));
}
