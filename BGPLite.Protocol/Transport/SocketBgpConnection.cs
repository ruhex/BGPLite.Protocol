using System.Net.Sockets;

namespace BGPLite.Protocol.Transport;

/// <summary>
/// Production <see cref="IBgpConnection"/> over a connected <see cref="Socket"/> wrapped in a
/// <see cref="NetworkStream"/> (owns the socket).
/// <para>
/// Enforces a per-send async write budget so a peer that stops reading (TCP zero window) cannot
/// pin the send lock until the OS TCP retransmission timeout. Once any write is aborted or
/// cancelled, the connection latches a send fault and fails all subsequent writes fast so no new
/// frame can ever be appended behind a truncated frame.
/// </para>
/// </summary>
public sealed class SocketBgpConnection : IBgpConnection
{
    /// <summary>Default per-send budget (60 s): how long a single <see cref="WriteAsync"/> may block on a non-reading peer.</summary>
    public const int DefaultSendTimeoutMs = 60_000;

    private readonly int _sendTimeoutMs;
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private int _disposed;
    private int _sendFaulted;

    /// <summary>Wraps a connected <paramref name="socket"/> with the default 60-second per-send budget.</summary>
    public SocketBgpConnection(Socket socket) : this(socket, DefaultSendTimeoutMs) { }

    /// <summary>Wraps a connected <paramref name="socket"/> with a custom per-send timeout in milliseconds.</summary>
    public SocketBgpConnection(Socket socket, int sendTimeoutMs)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (sendTimeoutMs <= 0)
            throw new ArgumentOutOfRangeException(nameof(sendTimeoutMs), sendTimeoutMs, "Send timeout must be positive.");

        _socket = socket;
        _sendTimeoutMs = sendTimeoutMs;
        _stream = new NetworkStream(_socket, ownsSocket: true);
    }

    /// <inheritdoc />
    public async ValueTask ReadExactAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var totalRead = 0;
        while (totalRead < buffer.Length)
        {
            var read = await _stream.ReadAsync(buffer[totalRead..], cancellationToken);
            if (read == 0)
                throw new IOException("Connection closed by peer");
            totalRead += read;
        }
    }

    /// <inheritdoc />
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _sendFaulted) == 1)
            throw new IOException("Connection is unusable — a previous send was aborted mid-frame");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_sendTimeoutMs);
        try
        {
            await _stream.WriteAsync(buffer, timeoutCts.Token);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Volatile.Write(ref _sendFaulted, 1);
            throw;
        }
        catch (OperationCanceledException)
        {
            Volatile.Write(ref _sendFaulted, 1);
            throw new IOException($"Send timed out after {_sendTimeoutMs} ms — peer is not reading (TCP zero window)");
        }
    }

    /// <inheritdoc />
    public bool IsPeerClosed
    {
        get
        {
            if (Volatile.Read(ref _disposed) == 1) return true;
            try
            {
                return _socket.Poll(0, SelectMode.SelectRead) && _socket.Available == 0;
            }
            catch (SocketException)
            {
                return true;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
        }
    }

    /// <summary>Idempotently closes the underlying stream and socket.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        _stream.Dispose();
        _socket.Dispose();
    }
}
