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
using Password_Phrase_Producer.Services.Security;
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

    [Theory]
    [InlineData("before-save")]
    [InlineData("one-save")]
    [InlineData("both-saved")]
    public async Task InterruptedDecisionsSurviveNewTlsSessionAndHostChange(string interruption)
    {
        var id = Guid.NewGuid();
        var pc = new SessionFixture("PC", id);
        var phone = new SessionFixture("Telefon", id);
        if (interruption == "before-save") pc.FailBeforeSave = phone.FailBeforeSave = Task.CompletedTask;
        if (interruption == "one-save") phone.FailBeforeSave = pc.Saved.Task;
        if (interruption == "both-saved") phone.FailAfterSave = pc.Saved.Task;
        var error = await Record.ExceptionAsync(() => SyncAsync(pc, phone));
        Assert.NotNull(error);
        Assert.Equal(0, pc.Completed);
        Assert.Equal(0, phone.Completed);
        Assert.NotNull(pc.Pending);
        Assert.NotNull(phone.Pending);
        Assert.Equal(pc.Pending.OperationId, phone.Pending.OperationId);
        Assert.Equal(MergeChoice.Host, Assert.Single(pc.Pending.Decisions).Value);
        Assert.Equal(MergeChoice.Peer, Assert.Single(phone.Pending.Decisions).Value);
        var operation = pc.Pending.OperationId;
        if (interruption == "one-save")
        {
            Assert.NotNull(pc.Pending.SavedFingerprint);
            Assert.Null(phone.Pending.SavedFingerprint);
        }

        pc.FailBeforeSave = phone.FailBeforeSave = phone.FailAfterSave = null;
        await SyncAsync(phone, pc);
        Assert.True(phone.Resuming);
        Assert.Equal(1, pc.Completed);
        Assert.Equal(1, phone.Completed);
        Assert.Null(pc.Pending);
        Assert.Null(phone.Pending);
        Assert.Equal(pc.State.Fingerprint(), phone.State.Fingerprint());
        Assert.Equal(operation, Assert.Single(pc.State.History.Reports).Key);
        Assert.Equal("PC", pc.State.Vaults.Single().Items[id].Password!.Label);
        Assert.Single(pc.State.Vaults.Single().Trash);
    }

    [Fact]
    public async Task RepeatedSyncRetainsLinksUsageAndHistoryAcrossAllVaults()
    {
        var pc = new SessionFixture("PC", Guid.NewGuid());
        var phone = new SessionFixture("Telefon", Guid.NewGuid());
        var now = DateTimeOffset.UtcNow;
        var authenticatorId = Guid.NewGuid();
        var passwordId = Guid.NewGuid();
        var password = new PasswordVaultEntryDto
        {
            Id = passwordId, Label = "Mail", Username = "demo", Password = "example", ModifiedAt = now,
            PreviousPassword = "previous-example", AuthenticatorEntryId = authenticatorId,
            BackupCodes = ["test-code"], BackupCodeUses = [new BackupCodeUse(now, now)]
        };
        pc.State.Vaults =
        [
            VaultState.FromPasswords(VaultKind.Password, [password]),
            VaultState.FromTotp([new TotpEntryDto
            {
                Id = authenticatorId, ModifiedAt = now, Issuer = "Mail", AccountName = "demo", Secret = [1]
            }])
        ];
        phone.State.Vaults =
        [
            VaultState.FromPasswords(VaultKind.Data, [new PasswordVaultEntryDto
            {
                Id = Guid.NewGuid(), Label = "Notiz", FreeText = "Beispiel", ModifiedAt = now
            }])
        ];
        await SyncAsync(pc, phone);
        Assert.Equal(pc.State.Fingerprint(), phone.State.Fingerprint());
        var original = Assert.Single(pc.State.Vaults.Single(v => v.Kind == VaultKind.Password).Trash).Value;
        await SyncAsync(phone, pc);
        Assert.Equal(pc.State.Fingerprint(), phone.State.Fingerprint());
        Assert.Equal(2, phone.State.History.Reports.Count);
        Assert.Equal(3, phone.State.Vaults.Count);
        var passwords = phone.State.Vaults.Single(v => v.Kind == VaultKind.Password);
        Assert.Equal(original.Fingerprint(), Assert.Single(passwords.Trash).Value.Fingerprint());
        var entry = passwords.Items[passwordId].Password!;
        Assert.Equal(authenticatorId, entry.AuthenticatorEntryId);
        Assert.Equal(now, Assert.Single(entry.BackupCodeUses)!.UsedAt);
        Assert.Equal("Beispiel", Assert.Single(pc.State.Vaults.Single(v => v.Kind == VaultKind.Data).Passwords()).FreeText);
        Assert.Contains(authenticatorId, phone.State.Vaults.Single(v => v.Kind == VaultKind.Authenticator).Items.Keys);
    }

    [Fact]
    public async Task NewHostCanReviewSelectionSavedOnOnlyOneDeviceBeforeDisconnect()
    {
        var id = Guid.NewGuid();
        var originalHost = new SessionFixture("PC", id) { FailWhenRemembering = true };
        var phone = new SessionFixture("Telefon", id);
        Assert.NotNull(await Record.ExceptionAsync(() => SyncAsync(originalHost, phone)));
        Assert.NotNull(originalHost.Pending);
        Assert.Null(phone.Pending);
        Assert.False(originalHost.Saved.Task.IsCompleted);
        var operation = originalHost.Pending.OperationId;
        originalHost.FailWhenRemembering = false;
        await SyncAsync(phone, originalHost);
        Assert.True(phone.Offered);
        Assert.True(phone.Resuming);
        Assert.Equal(operation, Assert.Single(phone.State.History.Reports).Key);
        Assert.Equal("PC", phone.State.Vaults.Single().Items[id].Password!.Label);
        Assert.Equal(originalHost.State.Fingerprint(), phone.State.Fingerprint());
    }

    [Fact]
    public async Task DeniedPairingAndCanceledReviewCannotSaveOrCreateVaults()
    {
        var pc = new SessionFixture("PC", Guid.NewGuid());
        var phone = new SessionFixture("Telefon", Guid.NewGuid()) { DenyPairing = true };
        phone.State.Vaults.Clear();
        Assert.NotNull(await Record.ExceptionAsync(() => SyncAsync(pc, phone)));
        Assert.False(pc.Prepared);
        Assert.False(phone.Prepared);
        phone.DenyPairing = false;
        pc.CancelReview = true;
        Assert.NotNull(await Record.ExceptionAsync(() => SyncAsync(pc, phone)));
        Assert.True(pc.Prepared);
        Assert.True(phone.Prepared);
        Assert.False(pc.Saved.Task.IsCompleted);
        Assert.False(phone.Saved.Task.IsCompleted);
        Assert.False(phone.Created);
        Assert.Null(pc.Pending);
        Assert.Null(phone.Pending);
        pc.CancelReview = false;
        await SyncAsync(pc, phone);
        Assert.True(phone.Created);
        Assert.Equal(pc.State.Fingerprint(), phone.State.Fingerprint());
    }

    [Theory]
    [InlineData("allow")]
    [InlineData("unlock")]
    [InlineData("review")]
    public async Task RemoteLockCancelsTheOutstandingPromptBeforeEitherWorkspaceCanSave(string step)
    {
        var host = new SessionFixture("PC", Guid.NewGuid());
        var peer = new SessionFixture("Telefon", Guid.NewGuid());
        var waiting = step == "review" ? host : peer;
        var activity = new LocalTransferActivity();
        var stop = activity.Begin();
        waiting.PauseAt = step;
        try
        {
            var sync = SyncAsync(host, peer, step == "review" ? default : stop.Token,
                step == "review" ? stop.Token : default);
            await waiting.Paused.Task.WaitAsync(TimeSpan.FromSeconds(10));
            activity.CancelAll();
            var failure = await Record.ExceptionAsync(() => sync.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.NotNull(failure);
            Assert.IsNotType<TimeoutException>(failure);
            Assert.True(waiting.Dismissed);
            Assert.False(host.Saved.Task.IsCompleted);
            Assert.False(peer.Saved.Task.IsCompleted);
            Assert.Null(host.Pending);
            Assert.Null(peer.Pending);
        }
        finally { activity.End(stop); }
    }

    [Fact]
    public async Task DisconnectAfterEarlyHostApprovalStillClosesTheWaitingPeer()
    {
        var id = Guid.NewGuid();
        var stream = new ScriptedWire([.. Frame(id, DeviceStep.Identity), .. Frame(id, DeviceStep.Permission)]);
        await using var channel = new DeviceChannel(stream, null, false, id, new byte[32], default);
        Assert.True(await channel.ExchangeAsync(DeviceStep.Identity, true, default));
        channel.WatchForDisconnect();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Task.Delay(Timeout.Infinite, channel.Closed).WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal(Frame(id, DeviceStep.Identity).Length, stream.Output.Length);
    }

    private static async Task SyncAsync(SessionFixture first, SessionFixture second,
        CancellationToken stopHost = default, CancellationToken stopPeer = default)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var hostStop = CancellationTokenSource.CreateLinkedTokenSource(limit.Token, stopHost);
        using var peerStop = CancellationTokenSource.CreateLinkedTokenSource(limit.Token, stopPeer);
        await using var host = LocalTransferProtocol.Host(LocalTransferAddresses.Find().First(),
            AdaptiveDicewareTechnique.GenerateSessionPhrase(), hostStop.Token);
        var accepting = host.AcceptAsync();
        var peer = await LocalTransferProtocol.JoinAsync(host.Ticket, peerStop.Token);
        var server = await accepting;
        await Task.WhenAll(RunAsync(server, first), RunAsync(peer, second));

        async Task RunAsync(DeviceChannel channel, SessionFixture fixture)
        {
            await using (channel) await new DeviceSession(fixture, fixture).RunAsync(channel, limit.Token);
        }
    }

    private sealed class SessionFixture : ISyncWorkspace, IDeviceSessionView
    {
        private readonly byte[] _identity;
        private readonly string _name;
        internal TaskCompletionSource Saved { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal DeviceSnapshot State { get; private set; } = new();
        internal SyncResume? Pending { get; private set; }
        internal Task? FailBeforeSave { get; set; }
        internal Task? FailAfterSave { get; set; }
        internal bool DenyPairing { get; set; }
        internal bool CancelReview { get; set; }
        internal bool Created { get; private set; }
        internal bool Prepared { get; private set; }
        internal bool Resuming { get; private set; }
        internal bool Offered { get; private set; }
        internal bool FailWhenRemembering { get; set; }
        internal int Completed { get; private set; }
        internal string? PauseAt { get; set; }
        internal TaskCompletionSource Paused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Dismissed { get; private set; }

        private async Task PromptAsync(string step, CancellationToken token)
        {
            if (PauseAt != step) return;
            Paused.TrySetResult();
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { Dismissed = true; }
        }

        internal SessionFixture(string name, Guid id)
        {
            _name = name;
            using var identity = SyncIdentity.Create(name);
            _identity = identity.Export();
            var state = new VaultState { Kind = VaultKind.Password };
            var now = DateTimeOffset.UtcNow;
            state.Items.Add(id, new SyncItem
            {
                Id = id, Revision = Guid.NewGuid(), ModifiedAt = now, Origin = identity.Id,
                Password = new PasswordVaultEntryDto { Id = id, Label = name, ModifiedAt = now }
            });
            State.Vaults.Add(state);
        }

        public Task<SyncIdentity> IdentityAsync(CancellationToken token) =>
            Task.FromResult(SyncIdentity.Import(_name, _identity));
        public Task<DeviceSnapshot> ReadAsync(CancellationToken token) => Task.FromResult(SnapshotJson.Copy(State));
        public Task<SyncResume?> ResumeAsync(Guid partner, CancellationToken token) => Task.FromResult(Pending);
        public Task RememberAsync(Guid partner, SyncResume resume, CancellationToken token)
        {
            Pending = resume;
            if (FailWhenRemembering) throw new IOException("Interrupt before sending the selection");
            return Task.CompletedTask;
        }

        public async Task ApplyAsync(DeviceSnapshot original, SyncResult result, CancellationToken token,
            Func<CancellationToken, Task>? createMissing = null)
        {
            Assert.Equal(original.Fingerprint(), State.Fingerprint());
            if (FailBeforeSave != null)
            {
                await FailBeforeSave.WaitAsync(token);
                throw new IOException("Interrupt before save");
            }
            if (createMissing != null) await createMissing(token);
            State = SnapshotJson.Copy(result.Target);
            Saved.TrySetResult();
            if (FailAfterSave != null)
            {
                await FailAfterSave.WaitAsync(token);
                throw new IOException("Interrupt before receipt");
            }
        }

        public Task CompleteAsync(SyncResult result, CancellationToken token)
        {
            Assert.NotNull(Pending?.SavedFingerprint);
            Completed++;
            Pending = null;
            State.History.Reports[result.OperationId].Completed = true;
            return Task.CompletedTask;
        }

        public void Status(string message, bool waiting, bool saving) { }
        public async Task<bool> AllowAsync(string peer, string verification, CancellationToken token)
        {
            await PromptAsync("allow", token);
            return !DenyPairing;
        }
        public Task<LocalBackupContents> ConfiguredAsync(CancellationToken token) =>
            Task.FromResult(new LocalBackupContents(State.Vaults.Any(v => v.Kind == VaultKind.Password),
                State.Vaults.Any(v => v.Kind == VaultKind.Data), State.Vaults.Any(v => v.Kind == VaultKind.Authenticator)));
        public async Task PrepareAsync(LocalBackupContents required, CancellationToken token)
        {
            await PromptAsync("unlock", token);
            Prepared = true;
        }

        public Task CreateMissingAsync(CancellationToken token)
        {
            if (State.Vaults.Count == 0) Created = true;
            return Task.CompletedTask;
        }

        public Task<bool> UsePeerChoicesAsync(string peer, int count, CancellationToken token)
        {
            Offered = true;
            return Task.FromResult(true);
        }

        public async Task<Dictionary<string, MergeChoice>?> ReviewAsync(MergePreview preview, string host,
            string peer, bool resuming, CancellationToken token)
        {
            await PromptAsync("review", token);
            Resuming = resuming;
            return CancelReview ? null :
                preview.Conflicts.ToDictionary(c => c.Key, c => c.Decision ?? MergeChoice.Host);
        }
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
