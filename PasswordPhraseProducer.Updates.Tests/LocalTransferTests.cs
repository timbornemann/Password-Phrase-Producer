using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Password_Phrase_Producer.Models;
using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;
using Password_Phrase_Producer.Services.DeviceSync;
using Password_Phrase_Producer.Services.LocalTransfer;
using Password_Phrase_Producer.Services.Qr;
using Password_Phrase_Producer.Services.Storage;
using Xunit;
using ZXing;
using ZXing.QrCode;

namespace PasswordPhraseProducer.Updates.Tests;

public sealed class LocalTransferTests
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    [Fact]
    public void SessionPhraseUsesExactlySixWordlistWords()
    {
        var seen = new HashSet<string>();
        for (var index = 0; index < 32; index++)
        {
            var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
            Assert.True(AdaptiveDicewareTechnique.TryNormalizeSessionPhrase(phrase, out var normalized));
            Assert.Equal(phrase, normalized);
            Assert.Equal(6, phrase.Split(' ').Length);
            Assert.DoesNotContain('!', phrase);
            foreach (var word in phrase.Split(' ')) seen.Add(word);
        }
        Assert.True(seen.Count > 100);
    }

    [Fact]
    public void TlsTargetHostIsAValidDnsNameForAndroidSni()
    {
        Assert.Equal(UriHostNameType.Dns, Uri.CheckHostName(LocalTransferProtocol.TlsHostName));
    }

    [Fact]
    public void QrCodeRoundTripsAndRejectsNonPrivateAddresses()
    {
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        var ticket = new LocalTransferTicket(IPAddress.Parse("192.168.1.15"), 43129, phrase, Guid.NewGuid());
        Assert.Equal(ticket, LocalTransferTicket.ParseQrText(ticket.ToQrText()));
        Assert.Throws<InvalidDataException>(() => LocalTransferTicket.ParseQrText("otpauth://totp/test"));
        Assert.Throws<InvalidDataException>(() => LocalTransferTicket.ParseManual("8.8.8.8", "443", phrase));
        Assert.Throws<InvalidDataException>(() => LocalTransferTicket.ParseManual("192.168.1.2", "0", phrase));
        Assert.Throws<InvalidDataException>(() => LocalTransferTicket.ParseManual("192.168.1.2", "443", "one two"));

        Assert.StartsWith("ppp-transfer:v2:", ticket.ToQrText());
        var old = ticket.ToQrText().Replace(":v2:", ":v1:");
        Assert.Contains("aktualisiere", Assert.Throws<InvalidDataException>(() =>
            LocalTransferTicket.ParseQrText(old)).Message);
        Assert.Throws<InvalidDataException>(() => (ticket with { SessionId = Guid.Empty }).ToQrText());
        Assert.Throws<InvalidDataException>(() => LocalTransferTicket.ParseManual("10.1", "443", phrase));

        var encoded = new QRCodeWriter().encode(ticket.ToQrText(), BarcodeFormat.QR_CODE, 0, 0);
        const int scale = 3;
        var side = (encoded.Width + 8) * scale;
        var gray = Enumerable.Repeat((byte)255, side * side).ToArray();
        for (var y = 0; y < encoded.Height; y++)
            for (var x = 0; x < encoded.Width; x++)
                if (encoded[x, y])
                    for (var dy = 0; dy < scale; dy++)
                        for (var dx = 0; dx < scale; dx++)
                            gray[((y + 4) * scale + dy) * side + (x + 4) * scale + dx] = 0;
        var scanned = new QrCodeDecoder().DecodeImage(new GrayImage(gray, side, side));
        Assert.Contains(ticket.ToQrText(), scanned);
    }

    [Fact]
    public void V3PreflightRejectsTamperingAndLegacyFormat()
    {
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        var bytes = CreateEmptyBackup(phrase);
        var contents = LocalBackupVerifier.Verify(bytes, phrase);
        Assert.True(contents.PasswordVault);
        Assert.False(contents.DataVault);
        Assert.Throws<InvalidDataException>(() => LocalBackupVerifier.Verify(bytes, "wrong password"));

        var backup = JsonSerializer.Deserialize<FullBackupDto>(bytes, Options)!;
        backup.Version = 2;
        Assert.Throws<InvalidDataException>(() => LocalBackupVerifier.Verify(JsonSerializer.SerializeToUtf8Bytes(backup, Options), phrase));
        backup.Version = 3;
        backup.PasswordVault!.CipherText = "changed";
        Assert.Throws<InvalidDataException>(() => LocalBackupVerifier.Verify(JsonSerializer.SerializeToUtf8Bytes(backup, Options), phrase));
        FullBackupIntegrity.Seal(backup, phrase, Options);
        Assert.Throws<InvalidDataException>(() => LocalBackupVerifier.Verify(JsonSerializer.SerializeToUtf8Bytes(backup, Options), phrase));
        Assert.Throws<InvalidDataException>(() => LocalBackupVerifier.Verify(new byte[BackupInput.MaxBytes + 1], phrase));
    }

    [Fact]
    public async Task TlsRoundTripRejectsWrongWordsAndSessionSubstitution()
    {
        var address = LocalTransferAddresses.Find().FirstOrDefault();
        Assert.NotNull(address);
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        await using var host = LocalTransferProtocol.Host(address, phrase);
        var accept = host.AcceptAsync();
        var wrongSession = host.Ticket with { SessionId = Guid.NewGuid() };
        await Assert.ThrowsAsync<AuthenticationException>(() => LocalTransferProtocol.JoinAsync(wrongSession));
        var wrongWords = host.Ticket with { Phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase() };
        await Assert.ThrowsAsync<AuthenticationException>(() => LocalTransferProtocol.JoinAsync(wrongWords));
        Assert.False(accept.IsCompleted);
        await using var peer = await LocalTransferProtocol.JoinAsync(host.Ticket);
        await using var server = await accept;
        Assert.Equal(server.SessionId, peer.SessionId);
        Assert.True(server.IsHost);
        Assert.False(peer.IsHost);
        Assert.Equal(server.Proof("test"u8), peer.Proof("test"u8));
        Assert.NotEqual(server.Proof("host"u8), peer.Proof("peer"u8));
        Assert.DoesNotContain(new IPEndPoint(address, host.Ticket.Port),
            System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners());

        foreach (var step in Enum.GetValues<DeviceStep>())
        {
            if (step == DeviceStep.Index)
            {
                var operation = Guid.NewGuid();
                server.BindOperation(operation);
                peer.BindOperation(operation);
            }
            if (step == DeviceStep.Permission)
            {
                var permission = server.ExchangeAsync(step, true, default);
                Assert.True(await peer.ExchangeAsync(step, true, default));
                Assert.True(await permission);
                continue;
            }

            var content = new string('a', step == DeviceStep.Delta ? 500_000 : 128);
            var exchanged = server.ExchangeAsync(step, content, default);
            Assert.Equal(content, await peer.ExchangeAsync(step, "peer", default));
            Assert.Equal("peer", await exchanged);
        }

    }

    [Fact]
    public async Task ThreeBadConnectionsEndSessionAndCancellationClosesListener()
    {
        var address = LocalTransferAddresses.Find().First();
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        await using var host = LocalTransferProtocol.Host(address, phrase);
        var accept = host.AcceptAsync();
        for (var index = 0; index < 3; index++)
            await Assert.ThrowsAsync<AuthenticationException>(() => LocalTransferProtocol.JoinAsync(
                host.Ticket with { SessionId = Guid.NewGuid() }));
        await Assert.ThrowsAsync<AuthenticationException>(() => accept);

        using var cts = new CancellationTokenSource();
        await using var canceled = LocalTransferProtocol.Host(address, phrase, cts.Token);
        var waiting = canceled.AcceptAsync();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        using var probe = new TcpListener(address, canceled.Ticket.Port);
        probe.Start();

        await using var expired = LocalTransferProtocol.Host(address, phrase, lifetime: TimeSpan.FromMilliseconds(80));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(expired.AcceptAsync);
    }

    [Fact]
    public async Task BrokenTlsHandshakesDoNotUseUpPasswordAttempts()
    {
        var address = LocalTransferAddresses.Find().First();
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        await using var host = LocalTransferProtocol.Host(address, phrase);
        var accept = host.AcceptAsync();

        for (var index = 0; index < 4; index++)
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(address, host.Ticket.Port);
            var stream = client.GetStream();
            await stream.WriteAsync("not tls"u8.ToArray());
            client.Client.Shutdown(SocketShutdown.Send);
            var buffer = new byte[256];
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                while (await stream.ReadAsync(buffer, timeout.Token) > 0) { }
            }
            catch (IOException) { /* A TLS alert may reset the plaintext socket. */ }
        }

        var manual = LocalTransferTicket.ParseManual(address.ToString(), host.Ticket.Port.ToString(), phrase);
        Assert.Null(manual.SessionId);
        await using var peer = await LocalTransferProtocol.JoinAsync(manual);
        await using var server = await accept;
        Assert.Equal(server.SessionId, peer.SessionId);

        server.WatchForDisconnect();
        await peer.DisposeAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Task.Delay(Timeout.Infinite, server.Closed).WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Theory]
    [InlineData("certificate")]
    [InlineData("version")]
    [InlineData("finish")]
    public async Task RejectsForgedCertificateInvalidFinishAndOldVersion(string fault)
    {
        var address = LocalTransferAddresses.Find().First();
        var phrase = AdaptiveDicewareTechnique.GenerateSessionPhrase();
        var sessionId = Guid.NewGuid();
        using var listener = new TcpListener(address, 0);
        listener.Start();
        var ticket = new LocalTransferTicket(address, ((IPEndPoint)listener.LocalEndpoint).Port, phrase, sessionId);
        var fake = RunFakeServerAsync(listener, phrase, sessionId, fault);
        var error = await Record.ExceptionAsync(() => LocalTransferProtocol.JoinAsync(ticket));
        await fake;
        if (fault == "version")
            Assert.Equal(LocalTransferTicket.UnsupportedVersion, Assert.IsType<InvalidDataException>(error).Message);
        else Assert.IsType<AuthenticationException>(error);
    }

    [Theory]
    [InlineData("order")]
    [InlineData("oversize")]
    [InlineData("negative")]
    [InlineData("truncated")]
    [InlineData("duplicate")]
    [InlineData("session")]
    [InlineData("operation")]
    [InlineData("role")]
    [InlineData("denied")]
    public async Task InvalidFramesAndMissingAuthorizationNeverReleaseVaultData(string fault)
    {
        var session = Guid.NewGuid();
        var header = Frame(session, DeviceStep.Identity);
        if (fault == "session") header[0] ^= 1;
        if (fault == "operation") header[16] ^= 1;
        if (fault == "order") header[32] = (byte)DeviceStep.Delta;
        if (fault == "role") header[33] = 0;
        if (fault == "oversize") BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(34), 65537);
        if (fault == "negative") BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(34), -1);
        if (fault == "truncated") header = header[..^1];
        if (fault == "duplicate") header = [.. header, .. header];
        if (fault == "denied") header = [.. header, .. Frame(session, DeviceStep.Permission, false)];

        var wire = new ScriptedWire(header);
        var key = RandomNumberGenerator.GetBytes(32);
        await using var channel = new DeviceChannel(wire, null, false, session, key, default);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            channel.ExchangeAsync(DeviceStep.Index, "vault-data", default));
        Assert.Equal(0, wire.Output.Length);

        var error = await Record.ExceptionAsync(async () =>
        {
            await channel.ExchangeAsync(DeviceStep.Identity, true, default);
            await channel.ExchangeAsync(DeviceStep.Permission, true, default);
            await channel.ExchangeAsync(DeviceStep.Vaults, "vault-data", default);
        });
        if (fault == "denied") Assert.IsType<OperationCanceledException>(error);
        else if (fault == "truncated") Assert.IsType<EndOfStreamException>(error);
        else Assert.IsType<InvalidDataException>(error);
        Assert.DoesNotContain("vault-data", Encoding.UTF8.GetString(wire.Output.ToArray()));
        Assert.True(channel.Closed.IsCancellationRequested);
        await channel.DisposeAsync();
        Assert.All(key, value => Assert.Equal(0, value));
    }

    private static byte[] Frame(Guid session, DeviceStep step, bool value = true)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(value);
        return [.. session.ToByteArray(), .. session.ToByteArray(), (byte)step, 1,
            0, 0, 0, (byte)data.Length, .. data, 0, 0, 0, 0];
    }

    private sealed class ScriptedWire(byte[] data) : MemoryStream(data)
    {
        internal MemoryStream Output { get; } = new();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) =>
            Output.WriteAsync(buffer, token);
    }

    [Fact]
    public async Task IndexOmitsUnchangedItemsAndReportsAndChecksReconstructedSnapshot()
    {
        await using var channel = new DeviceChannel(new MemoryStream(), null, true,
            Guid.NewGuid(), RandomNumberGenerator.GetBytes(32), default);
        var known = new SyncItem
        {
            Id = Guid.NewGuid(), Revision = Guid.NewGuid(), ModifiedAt = DateTimeOffset.UtcNow, IsDeleted = true
        };
        var changed = new SyncItem
        {
            Id = Guid.NewGuid(), Revision = Guid.NewGuid(), ModifiedAt = DateTimeOffset.UtcNow, IsDeleted = true
        };
        var state = new VaultState { Kind = VaultKind.Password };
        state.Items.Add(known.Id, known);
        var report = new SyncReport
        {
            OperationId = Guid.NewGuid(), HostDevice = Guid.NewGuid(), PeerDevice = Guid.NewGuid(),
            HostName = "PC", PeerName = "Telefon", Started = DateTimeOffset.UtcNow, Completed = true
        };
        var old = new DeviceSnapshot { Vaults = [state] };
        old.History.Reports.Add(report.OperationId, report);
        var current = SnapshotJson.Copy(old);
        current.Vaults[0].Items.Add(changed.Id, changed);
        var newer = DeviceIndex.Create(current, channel, default);
        var older = DeviceIndex.Create(old, channel, default);
        var delta = newer.Delta(current, older);
        Assert.Equal(changed.Id, Assert.Single(delta.Vaults[0].Items).Key);
        Assert.Empty(delta.History.Reports);
        Assert.Equal(current.Fingerprint(), newer.Reconstruct(delta, old, older, channel).Fingerprint());
        var omitted = newer.Delta(current, older);
        omitted.Vaults[0].Items.Clear();
        Assert.Throws<InvalidDataException>(() => newer.Reconstruct(omitted, old, older, channel));
        var altered = newer.Delta(current, older);
        altered.Vaults[0].Purged = [Guid.NewGuid()];
        Assert.Throws<InvalidDataException>(() => newer.Reconstruct(altered, old, older, channel));
    }

    [Fact]
    public void MergePreservesExistingDataAndNewerDeletionMarkers()
    {
        var now = DateTimeOffset.UtcNow;
        var conflictId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var incoming = new[]
        {
            new PasswordVaultEntryDto { Id = conflictId, Label = "sender", ModifiedAt = now },
            new PasswordVaultEntryDto { Id = deletedId, Label = "deleted", IsDeleted = true, ModifiedAt = now },
            new PasswordVaultEntryDto { Id = Guid.NewGuid(), Label = "new", ModifiedAt = now }
        }.Select(entry => entry.ToModel()).ToList();
        var existing = new[]
        {
            new PasswordVaultEntryDto { Id = conflictId, Label = "old", ModifiedAt = now.AddDays(-1) },
            new PasswordVaultEntryDto { Id = deletedId, Label = "live", ModifiedAt = now.AddDays(-1) },
            new PasswordVaultEntryDto { Id = Guid.NewGuid(), Label = "local only", ModifiedAt = now }
        }.Select(entry => entry.ToModel()).ToList();

        var merged = new Password_Phrase_Producer.Services.Vault.VaultMergeService().MergeEntries(existing, incoming);
        Assert.Equal(4, merged.MergedEntries.Count);
        Assert.Equal("sender", merged.MergedEntries.Single(entry => entry.Id == conflictId).Label);
        Assert.True(merged.MergedEntries.Single(entry => entry.Id == deletedId).IsDeleted);
        Assert.Contains(merged.MergedEntries, entry => entry.Label == "local only");
        Assert.Equal(3, new Password_Phrase_Producer.Services.Vault.VaultMergeService()
            .MergeEntries(Array.Empty<PasswordVaultEntry>(), incoming).MergedEntries.Count);
    }

    private static async Task RunFakeServerAsync(TcpListener listener, string phrase, Guid sessionId, string fault)
    {
        using var client = await listener.AcceptTcpClientAsync();
        using var tls = new SslStream(client.GetStream(), false);
        using var keyPair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Local Vault Transfer", keyPair, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(5));
        using var usableCertificate = X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
        await tls.AuthenticateAsServerAsync(usableCertificate);

        var salt = RandomNumberGenerator.GetBytes(16);
        var serverNonce = RandomNumberGenerator.GetBytes(32);
        var secret = Rfc2898DeriveBytes.Pbkdf2(phrase, salt, 600_000, HashAlgorithmName.SHA256, 32);
        var certHash = fault == "certificate" ? RandomNumberGenerator.GetBytes(32) :
            SHA256.HashData(certificate.RawData);
        var proofData = Encoding.ASCII.GetBytes("PPP-LAN-2/host")
            .Concat(sessionId.ToByteArray()).Concat(serverNonce).Concat(certHash).ToArray();
        var proof = HMACSHA256.HashData(secret, proofData);
        var header = Encoding.ASCII.GetBytes(fault == "version" ? "PPP-LAN-1" : "PPP-LAN-2").Concat(sessionId.ToByteArray())
            .Concat(salt).Concat(serverNonce).Concat(proof).ToArray();
        await tls.WriteAsync(header);
        await tls.FlushAsync();
        if (fault != "finish") return;
        var reply = new byte[64];
        await tls.ReadExactlyAsync(reply);
        await tls.WriteAsync(new byte[32]);
    }

    private static byte[] CreateEmptyBackup(string phrase)
    {
        var plaintext = Encoding.UTF8.GetBytes("{\"entries\":[]}");
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(phrase, salt, 200_000, HashAlgorithmName.SHA256, 32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, plaintext, ciphertext, tag);
        var section = new PortableBackupDto
        {
            Salt = Convert.ToBase64String(salt),
            Verifier = Convert.ToBase64String(SHA256.HashData(key)),
            Iterations = 200_000,
            CipherText = Convert.ToBase64String(nonce.Concat(ciphertext).Concat(tag).ToArray())
        };
        CryptographicOperations.ZeroMemory(key);
        var backup = new FullBackupDto { PasswordVault = section };
        FullBackupIntegrity.Seal(backup, phrase, Options);
        return JsonSerializer.SerializeToUtf8Bytes(backup, Options);
    }
}
