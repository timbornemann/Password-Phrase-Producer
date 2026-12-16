using System.Security.Cryptography;
using Android.App.Assist;
using Android.Content;
using Android.Content.PM;
using Android.Content.PM.Verify.Domain;
using Android.Service.Autofill;
using Android.Text;
using Android.Views;
using Android.Views.Autofill;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.Services.Autofill;

namespace Password_Phrase_Producer.Platforms.Android.Autofill;

/// <summary>Bind the authentication activity to one framework request, without retaining its view tree.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("android36.0")]
internal sealed class AutofillRequest
{
    private readonly AndroidAppBinding _app;
    private readonly long _installed;
    private readonly AutofillDestination _destination;

    public string PackageName => _app.PackageName;
    public string ActivityName { get; }
    public string TargetLabel { get; }
    public string TargetKey { get; }
    public AutofillId FocusedId { get; }
    public AutofillId? UsernameId { get; }
    public AutofillId? PasswordId { get; }
    public AutofillId? OtpId { get; }
    public bool IsOtp => OtpId is not null;

    private AutofillRequest(AndroidAppBinding app, long installed, string activityName, string? webHost,
        IEnumerable<string> declaredHosts, AutofillId focused, AutofillId? username, AutofillId? password, AutofillId? otp)
    {
        _app = app;
        _installed = installed;
        ActivityName = activityName;
        TargetLabel = webHost == null ? app.PackageName : "https://" + webHost;
        TargetKey = $"{app.PackageName}|{string.Join(",", app.CertificateSha256)}|{installed}|{webHost}";
        FocusedId = focused;
        UsernameId = username;
        PasswordId = password;
        OtpId = otp;
        _destination = new AutofillDestination(app, webHost, declaredHosts);
    }

    // The authentication Intent parcels the identifiers again. Compare their
    // Android values rather than the identity of their managed wrappers.
    private static bool SameField(AutofillId? a, AutofillId? b) => a == null ? b == null : a.Equals(b);

    public bool SameForm(AutofillRequest other) => TargetKey == other.TargetKey && ActivityName == other.ActivityName &&
        SameField(UsernameId, other.UsernameId) && SameField(PasswordId, other.PasswordId) && SameField(OtpId, other.OtpId);

    public Task<IReadOnlyList<PasswordVaultEntry>> MatchAsync(IEnumerable<PasswordVaultEntry> entries,
        Func<string, Task<bool>> confirmWebsite, CancellationToken ct) =>
        _destination.MatchAsync(entries, confirmWebsite, ct);

    public bool IsMatch(PasswordVaultEntry entry) => _destination.IsMatch(entry);

    public bool IsCurrent(Context context) =>
        Inspect(context, PackageName, out long installed) is { } current &&
        installed == _installed && AutofillTargets.SameApp(current, _app);

    // The editor never offers a browser as a package-wide assignment.
    public static AndroidAppBinding? GetBinding(Context context, string packageName) =>
        Inspect(context, packageName, out _) is { } app && !AutofillTargets.IsTrustedBrowser(app) ? app : null;

    private static AndroidAppBinding? Inspect(Context context, string package, out long installed)
    {
        installed = 0;
        if (!OperatingSystem.IsAndroidVersionAtLeast(36) || string.IsNullOrEmpty(package) ||
            package == context.PackageName || context.PackageManager is not { } pm) return null;
        try
        {
            using var flags = PackageManager.PackageInfoFlags.Of(PackageInfoFlagsLong.GetSigningCertificates);
            using var info = pm.GetPackageInfo(package, flags!);
            if (info?.PackageName != package || info.SigningInfo?.GetApkContentsSigners() is not { Length: > 0 } signers)
                return null;
            var hashes = signers.Select(s => Convert.ToHexString(SHA256.HashData(s.ToByteArray()!)))
                .Order(StringComparer.Ordinal).ToArray();
            installed = info.LastUpdateTime;
            var app = new AndroidAppBinding(package, hashes);
            if (AutofillTargets.BrowserCertificate(package) != null)
                return AutofillTargets.IsTrustedBrowser(app) ? app : null;

            // Only a local PackageManager query, never open the URL. An unknown
            // general-purpose browser must not fall through to a native app binding.
            using var probe = new Intent(Intent.ActionView, global::Android.Net.Uri.Parse("https://autofill.invalid/"));
            probe.AddCategory(Intent.CategoryBrowsable);
            probe.SetPackage(package);
            using var options = PackageManager.ResolveInfoFlags.Of(0);
            return pm.QueryIntentActivities(probe, options!) is { Count: 0 } ? app : null;
        }
        catch (Exception ex) when (ex is Java.Lang.Exception or ArgumentException)
        {
            return null;
        }
    }

    private static IEnumerable<string> CandidateHosts(Context context, string package)
    {
        try
        {
            using var serviceType = Java.Lang.Class.FromType(typeof(DomainVerificationManager));
            if (context.GetSystemService(serviceType) is DomainVerificationManager manager &&
                manager.GetDomainVerificationUserState(package) is { } state && state.PackageName == package)
                return state.HostToStateMap.Keys.ToArray();
        }
        catch (Java.Lang.Exception) { /* A manual, certificate-bound link still works offline. */ }
        return [];
    }

    public static AutofillRequest? Parse(Context context, FillRequest request) =>
        request.FillContexts.LastOrDefault() is { } latest
            ? Parse(context, latest.Structure, latest.FocusedId) : null;

    public static AutofillRequest? Parse(Context context, AssistStructure structure, AutofillId? focusedId = null)
    {
        if (structure.ActivityComponent is not { } component ||
            Inspect(context, component.PackageName, out long installed) is not { } app ||
            structure.WindowNodeCount is < 1 or > 16) return null;
        bool browser = AutofillTargets.IsTrustedBrowser(app);
        var scanner = new Scanner(browser);
        for (int i = 0; i < structure.WindowNodeCount; i++)
        {
            var window = structure.GetWindowNodeAt(i);
            if (window?.RootViewNode is not { } root || !scanner.Scan(root)) return null;
        }

        var focused = scanner.Fields.Where(f => f.Focused).ToArray();
        if (focused.Length > 1) return null;
        var field = focused.FirstOrDefault() ?? scanner.Fields.FirstOrDefault(f => f.Id.Equals(focusedId));
        if (field is null || field.Kind is AutofillFieldKind.Unknown or AutofillFieldKind.NewPassword)
            return null;
        var group = scanner.Fields.Where(f => f.Group == field.Group).ToList();
        var requested = group.FirstOrDefault(f => f.Id.Equals(focusedId));
        if (focusedId != null && (requested == null || requested.Kind is AutofillFieldKind.Unknown or AutofillFieldKind.NewPassword ||
            (requested.Kind == AutofillFieldKind.Authenticator) != (field.Kind == AutofillFieldKind.Authenticator)))
            return null;

        AutofillId? username = null, password = null, otp = null;
        if (field.Kind == AutofillFieldKind.Authenticator)
        {
            if (group.Count(f => f.Kind == AutofillFieldKind.Authenticator) != 1) return null;
            otp = field.Id;
        }
        else
        {
            var names = group.Where(f => f.Kind is AutofillFieldKind.Username or AutofillFieldKind.Email).ToArray();
            var passwords = group.Where(f => f.Kind == AutofillFieldKind.Password).ToArray();
            if (!AutofillFields.CanFillLogin(names.Length, passwords.Length,
                names.FirstOrDefault()?.Kind == AutofillFieldKind.Email,
                group.Any(f => f.Kind == AutofillFieldKind.NewPassword))) return null;
            username = names.SingleOrDefault()?.Id;
            password = passwords.SingleOrDefault()?.Id;
        }
        return new AutofillRequest(app, installed, component.ClassName, scanner.WebHost,
            browser ? [] : CandidateHosts(context, app.PackageName), field.Id, username, password, otp);
    }

    private sealed record Field(AutofillId Id, int Group, bool Focused, AutofillFieldKind Kind);

    private sealed class Scanner(bool browser)
    {
        public readonly List<Field> Fields = [];
        public string? WebHost { get; private set; }
        private int _nodes;

        // Bound both the traversal and the number of fields from an untrusted client.
        public bool Scan(AssistStructure.ViewNode node, int group = 0, bool inDocument = false, int depth = 0)
        {
            if (++_nodes > 2048 || depth > 48 || node.ChildCount > 2048) return false;
            if (node.Visibility != ViewStates.Visible || node.Alpha <= 0 || !node.IsEnabled) return true;
            var html = node.HtmlInfo;
            string? tag = html?.Tag?.ToLowerInvariant();
            if (tag is "iframe" or "frame") return false;
            if (!browser && (html != null || node.WebDomain != null || node.WebScheme != null ||
                node.ClassName?.Contains("WebView", StringComparison.OrdinalIgnoreCase) == true)) return false;
            if (browser && (node.WebDomain != null || node.WebScheme != null))
            {
                // A field's own origin can refine a document, never replace a missing
                // parent origin. Chromium exposes both the form and each input.
                if (tag == "input" && !inDocument ||
                    !string.Equals(node.WebScheme, "https", StringComparison.OrdinalIgnoreCase) ||
                    !AutofillTargets.TryNormalizeHost(node.WebDomain, out string host) ||
                    WebHost != null && WebHost != host) return false;
                WebHost = host;
                inDocument = true;
            }
            if (depth == 0 || tag == "form") group = _nodes;
            if (node.AutofillType == AutofillType.Text && node.AutofillId is { } id &&
                (!browser || inDocument && tag == "input"))
            {
                // Require a field origin as well as a verified enclosing form.
                // A browser that omits it cannot rule out a cross-origin frame.
                if (browser && (node.WebDomain == null || node.WebScheme == null)) return false;
                if (Fields.Count >= 128 || Fields.Any(f => f.Id.Equals(id))) return false;
                var kind = Classify(node);
                Fields.Add(new Field(id, group, node.IsFocused, kind));
            }
            for (int i = 0; i < node.ChildCount; i++)
                if (node.GetChildAt(i) is not { } child || !Scan(child, group, inDocument, depth + 1)) return false;
            return true;
        }

        private static AutofillFieldKind Classify(AssistStructure.ViewNode node)
        {
            var hints = (node.GetAutofillHints() ?? []).ToList();
            var descriptions = new List<string?> { node.IdEntry, node.Hint, node.HintIdEntry, node.ContentDescription };
            string type = string.Empty;
            int maximum = node.MaxTextLength;
            if (node.HtmlInfo?.Attributes is { } attrs)
            {
                if (attrs.Count > 64) return AutofillFieldKind.Unknown;
                foreach (var attribute in attrs)
                {
                    var value = attribute.Second?.ToString() ?? string.Empty;
                    switch (attribute.First?.ToString()?.ToLowerInvariant())
                    {
                        case "autocomplete": hints.Add(value); break;
                        case "name" or "id" or "placeholder" or "label" or "aria-label":
                            descriptions.Add(value); break;
                        case "type": type = value.ToLowerInvariant(); break;
                        case "maxlength" when int.TryParse(value, out int limit): maximum = limit; break;
                        case "visibility" when value == "invisible":
                        case "disabled" or "readonly" or "hidden": return AutofillFieldKind.Unknown;
                    }
                }
                if (type is not ("" or "text" or "password" or "email" or "tel" or "number"))
                    return AutofillFieldKind.Unknown;
            }
            if (hints.Count > 32 || hints.Any(h => h is null || h.Length > 256) ||
                descriptions.Any(d => d?.Length > 1024)) return AutofillFieldKind.Unknown;
            var input = node.InputType & InputTypes.MaskClass;
            var variation = node.InputType & InputTypes.MaskVariation;
            return AutofillFields.Classify(hints.ToArray(), string.Join(" ", descriptions), type,
                input == InputTypes.ClassText && variation is InputTypes.TextVariationPassword or
                    InputTypes.TextVariationVisiblePassword or InputTypes.TextVariationWebPassword,
                input == InputTypes.ClassText && variation is InputTypes.TextVariationEmailAddress or InputTypes.TextVariationWebEmailAddress,
                input is InputTypes.ClassNumber or InputTypes.ClassPhone, maximum);
        }
    }
}
