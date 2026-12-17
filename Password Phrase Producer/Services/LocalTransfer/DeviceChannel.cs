using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Password_Phrase_Producer.Services.LocalTransfer;

// Every step is exchanged exactly once, in this order, over the authenticated stream.
internal enum DeviceStep : byte
{
    Identity = 1, Permission, Vaults, Context, Index, Delta, Resume, Choices, Ready, Stored, Receipt
}

internal sealed class DeviceChannel : IAsyncDisposable
{
    private static readonly JsonSerializerOptions Json = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 32
    };
    private readonly Stream _stream;
    private readonly TcpClient? _client;
    private readonly byte[] _key;
    private readonly CancellationTokenSource _lifetime;
    private Task<byte[]>? _pending;
    private Task<byte[]>? _earlyControl;
    private DeviceStep _next = DeviceStep.Identity;
    private Guid? _operation;
    private int _busy;
    private bool _disposed;

    internal DeviceChannel(Stream stream, TcpClient? client, bool host, Guid session, byte[] key,
        CancellationToken token)
    {
        _stream = stream;
        _client = client;
        IsHost = host;
        SessionId = session;
        _key = key;
        _lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (client is not null) _lifetime.Token.Register(client.Dispose);
    }

    internal bool IsHost { get; }
    internal Guid SessionId { get; }
    internal CancellationToken Closed => _lifetime.Token;

    internal byte[] Proof(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return HMACSHA256.HashData(_key, data);
    }

    internal void BindOperation(Guid operation)
    {
        if (_next != DeviceStep.Index || _operation.HasValue || operation == Guid.Empty)
            throw InvalidFrame();
        _operation = operation;
    }

    // EOF must dismiss the local prompt even when the host already confirmed
    // or unlocked and is now waiting for us. Buffer only these small control
    // messages. An index or entry is never accepted ahead of local approval.
    internal void WatchForDisconnect()
    {
        _pending ??= ReadHeaderAsync();
        if (!IsHost && _next is DeviceStep.Permission or DeviceStep.Context)
            _earlyControl ??= ReadControlAsync(_pending, _next);
    }

    private async Task<byte[]> ReadControlAsync(Task<byte[]> first, DeviceStep step)
    {
        try
        {
            var header = await first.ConfigureAwait(false);
            if (!header.AsSpan().SequenceEqual(Header(step, true))) throw InvalidFrame();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Closed);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            using var source = new BlockStream(_stream, false, 16 << 10);
            using var body = new MemoryStream();
            await source.CopyToAsync(body, 4096, timeout.Token).ConfigureAwait(false);
            _pending = ReadHeaderAsync();
            return body.ToArray();
        }
        catch
        {
            _lifetime.Cancel();
            throw;
        }
    }

    private byte[] Header(DeviceStep step, bool host)
    {
        var header = new byte[34];
        SessionId.TryWriteBytes(header.AsSpan(0, 16));
        (_operation ?? SessionId).TryWriteBytes(header.AsSpan(16, 16));
        header[32] = (byte)step;
        header[33] = host ? (byte)1 : (byte)0;
        return header;
    }

    private async Task<byte[]> ReadHeaderAsync()
    {
        var header = new byte[34];
        try
        {
            await _stream.ReadExactlyAsync(header, Closed).ConfigureAwait(false);
            return header;
        }
        catch
        {
            _lifetime.Cancel();
            throw;
        }
    }

    internal async Task<T> ExchangeAsync<T>(DeviceStep step, T local, CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (step != _next || !Enum.IsDefined(step) || step >= DeviceStep.Index && !_operation.HasValue ||
            Interlocked.Exchange(ref _busy, 1) != 0) throw InvalidFrame();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, Closed);
            // The caller supplies the interactive deadline. Once a body begins, it has
            // a separate short deadline and a hard limit on total decoded bytes.
            var limit = step switch
            {
                DeviceStep.Delta => 128 << 20,
                DeviceStep.Index or DeviceStep.Resume or DeviceStep.Choices => 32 << 20,
                _ => 16 << 10
            };
            if (IsHost) await SendAsync().ConfigureAwait(false);
            T? value;
            if (_earlyControl != null)
            {
                var buffered = await _earlyControl.WaitAsync(timeout.Token).ConfigureAwait(false);
                _earlyControl = null;
                value = JsonSerializer.Deserialize<T>(buffered, Json);
            }
            else
            {
                var received = await (_pending ?? ReadHeaderAsync()).WaitAsync(timeout.Token).ConfigureAwait(false);
                _pending = null;
                if (!received.AsSpan().SequenceEqual(Header(step, !IsHost))) throw InvalidFrame();
                timeout.CancelAfter(TimeSpan.FromMinutes(2));
                using var incoming = new BlockStream(_stream, false, limit);
                value = await JsonSerializer.DeserializeAsync<T>(incoming, Json, timeout.Token).ConfigureAwait(false);
                if (!incoming.Ended) throw InvalidFrame();
            }
            if (value is null) throw InvalidFrame();
            if (!IsHost) await SendAsync().ConfigureAwait(false);
            if (step == DeviceStep.Permission && (value is not true || local is not true))
                throw new OperationCanceledException("Die Verbindung wurde abgelehnt.");
            _next++;
            return value;

            async Task SendAsync()
            {
                timeout.CancelAfter(TimeSpan.FromMinutes(2));
                await _stream.WriteAsync(Header(step, IsHost), timeout.Token).ConfigureAwait(false);
                using var outgoing = new BlockStream(_stream, true, limit);
                await JsonSerializer.SerializeAsync(outgoing, local, Json, timeout.Token).ConfigureAwait(false);
                await _stream.WriteAsync(new byte[4], timeout.Token).ConfigureAwait(false);
                await _stream.FlushAsync(timeout.Token).ConfigureAwait(false);
                timeout.CancelAfter(Timeout.InfiniteTimeSpan);
            }
        }
        catch
        {
            _lifetime.Cancel();
            throw;
        }
        finally { Volatile.Write(ref _busy, 0); }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_key);
        _lifetime.Cancel();
        if (_earlyControl is not null)
        {
            try { await _earlyControl.ConfigureAwait(false); }
            catch { /* The prompt may have been canceled before receiving the control message. */ }
        }
        if (_pending is not null)
        {
            try { await _pending.ConfigureAwait(false); }
            catch { /* Closing an idle connection interrupts its pending read. */ }
        }
        _stream.Dispose();
        _client?.Dispose();
        _lifetime.Dispose();
    }

    private static InvalidDataException InvalidFrame() =>
        new("Ungültige, unvollständige oder unerwartete Nachricht beim Geräteabgleich.");

    // JSON is streamed directly through TLS. No full-size serialized vault copy.
    // An explicit zero terminator distinguishes a complete frame from a broken link.
    private sealed class BlockStream(Stream stream, bool writing, int limit) : Stream
    {
        private const int BlockLimit = 64 * 1024;
        private readonly byte[] _length = new byte[4];
        private int _remaining;
        private int _total;
        internal bool Ended { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (Ended || buffer.IsEmpty) return 0;
            if (_remaining == 0)
            {
                await stream.ReadExactlyAsync(_length, token).ConfigureAwait(false);
                _remaining = BinaryPrimitives.ReadInt32BigEndian(_length);
                if (_remaining == 0)
                {
                    Ended = true;
                    return 0;
                }
                if (_remaining is < 0 or > BlockLimit || _remaining > limit - _total) throw InvalidFrame();
                _total += _remaining;
            }
            var count = Math.Min(buffer.Length, _remaining);
            await stream.ReadExactlyAsync(buffer[..count], token).ConfigureAwait(false);
            _remaining -= count;
            return count;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            if (buffer.Length > limit - _total) throw InvalidFrame();
            _total += buffer.Length;
            while (!buffer.IsEmpty)
            {
                var count = Math.Min(buffer.Length, BlockLimit);
                BinaryPrimitives.WriteInt32BigEndian(_length, count);
                await stream.WriteAsync(_length, token).ConfigureAwait(false);
                await stream.WriteAsync(buffer[..count], token).ConfigureAwait(false);
                buffer = buffer[count..];
            }
        }

        public override bool CanRead => !writing;
        public override bool CanWrite => writing;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
