using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Password_Phrase_Producer.PasswordGenerationTechniques.DicewareTechnique;

namespace Password_Phrase_Producer.Services.LocalTransfer;

internal static class LocalTransferProtocol
{
    // Android also uses TargetHost for SNI. No DNS lookup is performed.
    internal const string TlsHostName = "local-vault-transfer.invalid";
    private static readonly byte[] Magic = "PPP-LAN-2"u8.ToArray();
    private const int ProofLength = 32;
    private const int NonceLength = 32;
    private const int SaltLength = 16;
    private const SslProtocols Protocols = SslProtocols.Tls12 | SslProtocols.Tls13;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ConnectionTimeout = TimeSpan.FromSeconds(20);

    internal static LocalHost Host(IPAddress address, string phrase, CancellationToken token = default,
        TimeSpan? lifetime = null)
    {
        token.ThrowIfCancellationRequested();
        if (!LocalTransferAddresses.IsPrivate(address))
            throw new InvalidOperationException("Es ist keine private LAN-Adresse ausgewählt.");
        if (!AdaptiveDicewareTechnique.TryNormalizeSessionPhrase(phrase, out var normalized))
            throw new InvalidDataException("Ungültiger Sitzungscode.");
        if (lifetime is { } duration && duration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={TlsHostName}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(TlsHostName);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(10));
        var listener = new TcpListener(address, 0);
        listener.Start(1);
        try { return new LocalHost(listener, normalized, certificate, token, lifetime ?? Lifetime); }
        catch
        {
            listener.Stop();
            throw;
        }
    }

    internal static async Task<DeviceChannel> JoinAsync(LocalTransferTicket ticket,
        CancellationToken token = default)
    {
        ticket = LocalTransferTicket.ParseManual(ticket.Address.ToString(), ticket.Port.ToString(),
            ticket.Phrase, ticket.SessionId);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(ConnectionTimeout);
        var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        SslStream? tls = null;
        try
        {
            await client.ConnectAsync(ticket.Address, ticket.Port, timeout.Token).ConfigureAwait(false);
            byte[]? certificateHash = null;
            tls = new SslStream(client.GetStream(), false, (_, certificate, _, _) =>
            {
                if (certificate is null) return false;
                certificateHash = SHA256.HashData(certificate.GetRawCertData());
                // Temporary self-signed certificate. No application data may be sent
                // until both transcript proofs authenticate this exact certificate.
                return true;
            });
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = TlsHostName,
                EnabledSslProtocols = Protocols,
                AllowRenegotiation = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeout.Token).ConfigureAwait(false);
            if (certificateHash is null) throw new AuthenticationException("TLS-Zertifikat fehlt.");
            var header = new byte[Magic.Length + 16 + SaltLength + NonceLength + ProofLength];
            await tls.ReadExactlyAsync(header, timeout.Token).ConfigureAwait(false);
            if (!header.AsSpan(0, Magic.Length).SequenceEqual(Magic))
                throw new InvalidDataException(LocalTransferTicket.UnsupportedVersion);
            var offset = Magic.Length;
            var id = new Guid(header.AsSpan(offset, 16)); offset += 16;
            if (id == Guid.Empty || ticket.SessionId is { } expectedId && expectedId != id)
                throw new AuthenticationException("Die Sitzung stimmt nicht mit dem QR-Code überein.");
            var salt = header.AsSpan(offset, SaltLength).ToArray(); offset += SaltLength;
            var nonce = header.AsSpan(offset, NonceLength).ToArray(); offset += NonceLength;
            var key = Derive(ticket.Phrase, salt);
            try
            {
                Check(Proof(key, "host", id, nonce, [], certificateHash), header.AsSpan(offset));
                var peerNonce = RandomNumberGenerator.GetBytes(NonceLength);
                var proof = Proof(key, "peer", id, nonce, peerNonce, certificateHash);
                await tls.WriteAsync(peerNonce, timeout.Token).ConfigureAwait(false);
                await tls.WriteAsync(proof, timeout.Token).ConfigureAwait(false);
                var finish = new byte[ProofLength];
                await tls.ReadExactlyAsync(finish, timeout.Token).ConfigureAwait(false);
                Check(Proof(key, "accepted", id, nonce, peerNonce, certificateHash), finish);
                return new DeviceChannel(tls, client, false, id,
                    Proof(key, "comparison", id, nonce, peerNonce, certificateHash), token);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        catch
        {
            tls?.Dispose();
            client.Dispose();
            throw;
        }
    }

    private static void Check(byte[] expected, ReadOnlySpan<byte> received)
    {
        if (!CryptographicOperations.FixedTimeEquals(expected, received))
            throw new AuthenticationException("Sitzungswörter oder TLS-Identität stimmen nicht überein.");
    }

    private static byte[] Derive(string phrase, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(phrase, salt, 600_000, HashAlgorithmName.SHA256, ProofLength);

    private static byte[] Proof(byte[] key, string role, Guid id, byte[] nonce,
        byte[] peerNonce, byte[] certificateHash) =>
        HMACSHA256.HashData(key.AsSpan(), [.. Magic, .. Encoding.ASCII.GetBytes("/" + role),
            .. id.ToByteArray(), .. nonce, .. peerNonce, .. certificateHash]);

    internal sealed class LocalHost : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly X509Certificate2 _certificate;
        private readonly CancellationTokenSource _lifetime;
        private readonly CancellationToken _token;
        private Task<DeviceChannel>? _accept;
        private bool _disposed;

        internal LocalHost(TcpListener listener, string phrase, X509Certificate2 certificate,
            CancellationToken token, TimeSpan lifetime)
        {
            _listener = listener;
            var endpoint = (IPEndPoint)listener.LocalEndpoint;
            Ticket = new LocalTransferTicket(endpoint.Address, endpoint.Port, phrase, Guid.NewGuid());
            ExpiresAt = DateTimeOffset.UtcNow.Add(lifetime);
            var pfx = certificate.Export(X509ContentType.Pfx);
            try { _certificate = X509CertificateLoader.LoadPkcs12(pfx, null); }
            finally { CryptographicOperations.ZeroMemory(pfx); }
            _token = token;
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
            _lifetime.CancelAfter(lifetime);
            _lifetime.Token.Register(_listener.Stop);
        }

        internal LocalTransferTicket Ticket { get; }
        internal DateTimeOffset ExpiresAt { get; }

        internal Task<DeviceChannel> AcceptAsync()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_accept is not null) throw new InvalidOperationException("Die Einladung ist bereits in Gebrauch.");
            return _accept = ListenAsync();
        }

        private async Task<DeviceChannel> ListenAsync()
        {
            var token = _lifetime.Token;
            try
            {
                var failures = 0;
                while (failures < 3)
                {
                    token.ThrowIfCancellationRequested();
                    TcpClient? client;
                    try { client = await _listener.AcceptTcpClientAsync(token).ConfigureAwait(false); }
                    catch (Exception) when (token.IsCancellationRequested)
                    {
                        throw new OperationCanceledException(token);
                    }
                    using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                    attempt.CancelAfter(ConnectionTimeout);
                    var challenged = false;
                    SslStream? tls = null;
                    try
                    {
                        if (client.Client.RemoteEndPoint is not IPEndPoint remote ||
                            !LocalTransferAddresses.IsPrivate(remote.Address))
                            continue;
                        client.NoDelay = true;
                        tls = new SslStream(client.GetStream(), false);
                        var key = await AuthenticateAsync(tls, () => challenged = true, attempt.Token)
                            .ConfigureAwait(false);
                        var channel = new DeviceChannel(tls, client, true, Ticket.SessionId!.Value, key, _token);
                        // Ownership of the connection moves to the caller. The QR expiry
                        // only limits pairing, not the subsequent interactive review.
                        tls = null;
                        client = null;
                        return channel;
                    }
                    catch (Exception ex) when (ex is IOException or AuthenticationException
                        or OperationCanceledException or SocketException)
                    {
                        token.ThrowIfCancellationRequested();
                        if (challenged) failures++;
                    }
                    finally
                    {
                        tls?.Dispose();
                        client?.Dispose();
                    }
                }
                throw new AuthenticationException("Drei fehlgeschlagene Anmeldungen. Erstelle eine neue Verbindung.");
            }
            finally { _listener.Stop(); }
        }

        private async Task<byte[]> AuthenticateAsync(SslStream tls, Action challengeSent, CancellationToken token)
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _certificate,
                ClientCertificateRequired = false,
                EnabledSslProtocols = Protocols,
                AllowRenegotiation = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, token).ConfigureAwait(false);
            var certificateHash = SHA256.HashData(_certificate.RawData);
            var id = Ticket.SessionId!.Value;
            var salt = RandomNumberGenerator.GetBytes(SaltLength);
            var nonce = RandomNumberGenerator.GetBytes(NonceLength);
            var key = Derive(Ticket.Phrase, salt);
            try
            {
                var proof = Proof(key, "host", id, nonce, [], certificateHash);
                byte[] header = [.. Magic, .. id.ToByteArray(), .. salt, .. nonce, .. proof];
                await tls.WriteAsync(header, token).ConfigureAwait(false);
                challengeSent();
                var reply = new byte[NonceLength + ProofLength];
                await tls.ReadExactlyAsync(reply, token).ConfigureAwait(false);
                var peerNonce = reply.AsSpan(0, NonceLength).ToArray();
                Check(Proof(key, "peer", id, nonce, peerNonce, certificateHash), reply.AsSpan(NonceLength));
                await tls.WriteAsync(Proof(key, "accepted", id, nonce, peerNonce, certificateHash), token)
                    .ConfigureAwait(false);
                return Proof(key, "comparison", id, nonce, peerNonce, certificateHash);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed) return;
            _disposed = true;
            _lifetime.Cancel();
            if (_accept is not null)
            {
                try { await _accept.ConfigureAwait(false); }
                catch { /* The caller observes errors via AcceptAsync. */ }
            }
            _certificate.Dispose();
            _lifetime.Dispose();
        }
    }
}
