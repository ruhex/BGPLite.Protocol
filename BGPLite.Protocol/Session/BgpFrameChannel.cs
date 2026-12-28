using System.Buffers;
using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>
/// Thread-safe BGP message framing channel over an <see cref="IBgpConnection"/>. Owns
/// length-prefixed frame reads, outbound write serialization (RFC 4271 requires a contiguous
/// message stream on a non-thread-safe duplex byte channel), dispose-safe wakeups for parked
/// writers, and the hard RFC 4271 §4.5 / §8.1 terminal-NOTIFICATION barrier guaranteeing that no
/// frame (UPDATE, KEEPALIVE, or a second NOTIFICATION) is ever written once a NOTIFICATION has
/// been emitted.
/// </summary>
public sealed class BgpFrameChannel : IDisposable
{
    private readonly IBgpConnection _connection;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    // Single-reader receive buffer (4096 bytes = BGP max frame size): eliminates two ArrayPool
    // rent/return cycles and a 19-byte header copy on every inbound BGP message.
    private readonly byte[] _receiveBuffer = new byte[BgpConstants.MaxMessageSize];

    // Set before _sendLock.Dispose() — SemaphoreSlim.Dispose never wakes queued waiters, so sends
    // parked on _sendLock race their wait against this signal and unwind as "not sent" instead of
    // hanging teardown forever.
    private readonly TaskCompletionSource _sendLockDisposed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // 0 = normal, 1 = a terminal NOTIFICATION has been sent (or attempted) under _sendLock; all
    // subsequent sends return false without touching the wire (RFC 4271 §4.5 / §8.1).
    private int _terminalNotificationSent;
    private int _disposed;

    /// <summary>Creates a framing channel wrapping <paramref name="connection"/>.</summary>
    public BgpFrameChannel(IBgpConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        _connection = connection;
    }

    /// <inheritdoc cref="IBgpConnection.IsPeerClosed" />
    public bool IsPeerClosed => _connection.IsPeerClosed;

    /// <summary>True once a terminal NOTIFICATION has been written (or attempted) on this channel.</summary>
    public bool HasSentTerminalNotification => Volatile.Read(ref _terminalNotificationSent) != 0;

    /// <summary>
    /// Reads one complete BGP frame from the underlying connection and decodes it via
    /// <see cref="BgpMessageReader.ReadMessage"/>. Throws <see cref="BgpParseException"/> with
    /// <c>ErrorCode == null</c> on fixed-header length errors (RFC 4271 §6.1), and
    /// <see cref="IOException"/> on peer EOF.
    /// </summary>
    public async Task<BgpMessage> ReceiveMessageAsync(CancellationToken cancellationToken)
    {
        await _connection.ReadExactAsync(_receiveBuffer.AsMemory(0, BgpConstants.MessageHeaderSize), cancellationToken);

        // RFC 4271 §6.1: validate the 16-byte Marker BEFORE inspecting Length — on a
        // desynchronized stream, bytes 16..17 are garbage and checking Length first either
        // misreports Bad Message Length (1/2) instead of Connection Not Synchronized (1/1) or
        // blocks waiting for a bogus payload length.
        if (!_receiveBuffer.AsSpan(0, BgpConstants.MarkerSize).SequenceEqual(BgpConstants.Marker))
            throw new BgpParseException("Invalid BGP marker",
                subErrorCode: BgpConstants.SubError.ConnectionNotSynchronized);

        var length = BgpMessageReader.GetMessageLength(_receiveBuffer);
        if (length is < BgpConstants.MinMessageSize or > BgpConstants.MaxMessageSize)
            // RFC 4271 §6.1: Bad Message Length, with the erroneous Length in the Data field.
            // ErrorCode stays null so this remains a fixed-header failure: callers must not
            // treat it as withdraw-able because the payload has not been read yet.
            throw new BgpParseException($"Invalid message length: {length}",
                subErrorCode: BgpConstants.SubError.BadMessageLength,
                notificationData: [(byte)(length >> 8), (byte)length]);

        var payloadSize = length - BgpConstants.MessageHeaderSize;
        if (payloadSize > 0)
            await _connection.ReadExactAsync(_receiveBuffer.AsMemory(BgpConstants.MessageHeaderSize, payloadSize), cancellationToken);

        return BgpMessageReader.ReadMessage(_receiveBuffer.AsSpan(0, length));
    }

    /// <summary>
    /// Serializes and writes one BGP message under the channel's send lock. Returns <c>true</c>
    /// once the frame is completely written; <c>false</c> when the send was cancelled, the channel
    /// is disposing/disposed, or a terminal NOTIFICATION was already emitted. Propagates
    /// <see cref="IOException"/> from transport failures so callers can tear down a dead or
    /// poisoned stream.
    /// </summary>
    public Task<bool> SendMessageAsync(BgpMessage message, CancellationToken ct = default) =>
        SendMessageCoreAsync(message, precomputedBufferSize: null, ct);

    internal Task<bool> SendMessageAsync(BgpMessage message, int precomputedBufferSize, CancellationToken ct = default) =>
        SendMessageCoreAsync(message, precomputedBufferSize, ct);

    private async Task<bool> SendMessageCoreAsync(BgpMessage message, int? precomputedBufferSize, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(message);

        if (_sendLockDisposed.Task.IsCompleted || Volatile.Read(ref _disposed) != 0)
            return false;

        Task waitTask;
        try
        {
            waitTask = _sendLock.WaitAsync(ct);
            if (!waitTask.IsCompletedSuccessfully)
            {
                var winner = await Task.WhenAny(waitTask, _sendLockDisposed.Task);
                if (winner != waitTask)
                {
                    // If waitTask raced and acquired the semaphore right as dispose fired, release
                    // it and observe any exception so nothing leaks or triggers UnobservedTaskException.
                    _ = waitTask.ContinueWith(
                        static (t, state) =>
                        {
                            if (t.IsCompletedSuccessfully)
                            {
                                try { ((SemaphoreSlim)state!).Release(); }
                                catch (ObjectDisposedException) { }
                                catch (SemaphoreFullException) { }
                            }
                            else
                            {
                                _ = t.Exception;
                            }
                        },
                        _sendLock,
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                    return false; // channel disposing while queued — abandon the wait
                }
                await waitTask; // propagate OCE (caught below) / complete acquisition
            }
        }
        catch (OperationCanceledException)
        {
            return false; // caller cancelled while queued on _sendLock
        }
        catch (ObjectDisposedException)
        {
            return false; // semaphore already disposed — nothing to send
        }

        try
        {
            if (_sendLockDisposed.Task.IsCompleted || Volatile.Read(ref _disposed) != 0)
                return false;

            // Hard RFC 4271 §4.5 / §8.1 barrier: once a NOTIFICATION enters the wire path, no
            // subsequent UPDATE, KEEPALIVE, or second NOTIFICATION may be written.
            if (Volatile.Read(ref _terminalNotificationSent) != 0)
                return false;

            if (message is BgpNotificationMessage)
                Volatile.Write(ref _terminalNotificationSent, 1);

            var bufferSize = precomputedBufferSize ?? BgpMessageWriter.GetBufferSize(message);
            var buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                var written = BgpMessageWriter.WriteMessage(message, buffer);
                await _connection.WriteAsync(buffer.AsMemory(0, written), ct);
                return true;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        finally
        {
            try { _sendLock.Release(); }
            catch (ObjectDisposedException) { }
        }
    }

    /// <summary>
    /// Fences all future outbound writes without waiting on the send lock (used when a terminal
    /// NOTIFICATION times out waiting on a stuck write so no subsequent frames can slip onto the wire).
    /// </summary>
    internal void FenceOutboundWrites() => Volatile.Write(ref _terminalNotificationSent, 1);

    /// <summary>
    /// Signals any writers currently queued on the send lock to unwind before cancelling session
    /// tokens and closing the underlying connection.
    /// </summary>
    public void BeginDispose() => _sendLockDisposed.TrySetResult();

    /// <summary>Idempotently wakes queued writers, disposes the underlying connection, and releases the send lock.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;

        _sendLockDisposed.TrySetResult();
        _connection.Dispose();
        _sendLock.Dispose();
    }
}
