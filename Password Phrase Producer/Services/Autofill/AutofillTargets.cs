using System.Globalization;
using System.Net;
using System.Text;
using Password_Phrase_Producer.Models;

namespace Password_Phrase_Producer.Services.Autofill;

public static class AutofillTargets
{
    // The browser reports only scheme and host. Keep explicit non-default ports for
    // native app verification, where the statement MUST come from that exact origin.
    public static bool TryNormalizeWebsite(string? input, out string origin)
    {
        origin = string.Empty;
        if (input is null || input.Length > 8192) return false;
        string value = input.Trim();
        if (value.Length == 0 || value.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\' ||
                char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            return false;

        const string prefix = "https://";
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) value = prefix + value;
        var remainder = value[prefix.Length..];
        if (remainder.Split(['?', '#'], 2)[0].Contains("://", StringComparison.Ordinal)) return false;
        var authority = remainder.Split(['/', '?', '#'], 2)[0];
        if (authority.Length == 0 || authority.IndexOfAny(['@', '%']) >= 0 ||
            !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.UserInfo.Length != 0 || uri.Port <= 0) return false;

        string host = authority;
        int separator = authority.LastIndexOf(':');
        if (separator > authority.LastIndexOf(']'))
        {
            host = authority[..separator];
            string port = authority[(separator + 1)..];
            if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int number) ||
                number != uri.Port || !port.All(char.IsAsciiDigit)) return false;
        }

        if (!TryNormalizeHost(host, out string canonical)) return false;
        origin = prefix + canonical +
                 (uri.IsDefaultPort ? "" : ":" + uri.Port.ToString(CultureInfo.InvariantCulture));
        return true;
    }

    internal static bool TryNormalizeHost(string? host, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrEmpty(host) || host.Length > 253 ||
            host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format))
            return false;
        if (IPAddress.TryParse(host, out var ip))
        {
            // No abbreviated, octal, scoped or integer literal aliases.
            string literal = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{ip}]" : ip.ToString();
            if (host.Contains('%') || !host.Equals(literal, StringComparison.OrdinalIgnoreCase)) return false;
            canonical = literal;
            return true;
        }
        try
        {
            var idn = new IdnMapping { UseStd3AsciiRules = true };
            string normalized = host.Normalize(NormalizationForm.FormC).ToLowerInvariant();
            string ascii = idn.GetAscii(normalized);
            if (ascii.Length > 253 || ascii.EndsWith('.') || !ascii.Contains('.') ||
                ascii.Split('.').Any(part => part.Length == 0 || part.StartsWith('-') || part.EndsWith('-') ||
                    !part.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) ||
                ascii[(ascii.LastIndexOf('.') + 1)..].All(char.IsAsciiDigit))
                return false;
            // Do not accept compatibility mappings that silently turn a different
            // spelling into a trusted DNS name, including nonstandard dot characters.
            string unicode = idn.GetUnicode(ascii);
            if (normalized != ascii && normalized != unicode) return false;
            canonical = ascii;
            return true;
        }
        catch (ArgumentException) { return false; }
    }

    internal static string HostOf(string origin)
    {
        int port = origin.LastIndexOf(':');
        return port >= "https://".Length && port > origin.LastIndexOf(']') ? origin["https://".Length..port] : origin["https://".Length..];
    }

    internal static IEnumerable<string> Origins(PasswordVaultEntry entry)
    {
        if (TryNormalizeWebsite(entry.Url, out var primary)) yield return primary;
        foreach (var address in entry.AdditionalWebsites)
            if (TryNormalizeWebsite(address, out var extra)) yield return extra;
    }

    public static bool SameApp(AndroidAppBinding? a, AndroidAppBinding? b) =>
        a?.CertificateSha256 is { Length: > 0 } certificates && b?.CertificateSha256 is not null &&
        !string.IsNullOrWhiteSpace(a.PackageName) && a.PackageName == b.PackageName &&
        certificates.All(c => c is { Length: 64 } && c.All(char.IsAsciiHexDigit)) &&
        certificates.SequenceEqual(b.CertificateSha256, StringComparer.Ordinal);

    // Release certificates only. Source: https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
    // No browser identification by display name, Android defaults, or package name alone.
    internal static string? BrowserCertificate(string package) => package switch
    {
        "com.android.chrome" => "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
        "org.mozilla.firefox" => "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04",
        "com.microsoft.emmx" => "01E1999710A82C2749B4D50C445DC85D670B6136089D0A766A73827C82A1EAC9",
        _ => null
    };

    internal static bool IsTrustedBrowser(AndroidAppBinding app) =>
        app.CertificateSha256 is [var signer] && BrowserCertificate(app.PackageName) is { } expected &&
        signer == expected;
}
