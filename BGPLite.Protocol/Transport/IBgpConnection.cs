namespace BGPLite.Protocol.Transport;

/// <summary>
/// The transport seam for <see cref="Session.BgpProtocolSession"/>: a minimal duplex byte-channel
/// that the framing channel reads from and writes to, decoupled from the concrete
/// <c>Socket</c>/<c>NetworkStream</c>. The production implementation is
/// <see cref="SocketBgpConnection"/>; tests substitute a fake that scripts inbound messages and
/// captures outbound bytes, making the FSM unit-testable without real TCP sockets.
/// <para>
/// <b>Locking.</b> Implementations must be lock-free — BGP framing serialization lives in
/// <see cref="Session.BgpFrameChannel"/>, not in the transport. A <c>WriteAsync</c> may run
/// concurrently with <c>ReadExactAsync</c>; preventing concurrent <c>WriteAsync</c> calls is the
/// caller's responsibility.
/// </para>
/// <para>
/// <b>EOF semantics.</b> <c>ReadExactAsync</c> fills the buffer completely or throws — a
/// zero-byte read (peer closed) surfaces as <c>IOException("Connection closed by peer")</c>.
/// </para>
/// </summary>
public interface IBgpConnection : IDisposable
{
    /// <summary>
    /// Reads exactly <paramref name="buffer"/>.Length bytes. Returns when the buffer is full, or
    /// throws <see cref="IOException"/> on a zero-byte read (peer closed the connection). Honors
    /// <paramref name="cancellationToken"/> for cooperative cancellation.
    /// </summary>
    ValueTask ReadExactAsync(Memory<byte> buffer, CancellationToken cancellationToken);

    /// <summary>
    /// Writes <paramref name="buffer"/> to the peer. The caller is responsible for write
    /// serialization; this method performs no locking of its own. Honors
    /// <paramref name="cancellationToken"/>.
    /// </summary>
    ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken);

    /// <summary>
    /// Non-blocking peek that reports whether the peer has closed the connection (graceful FIN or
    /// RST received) without attempting a read. Used to disambiguate an
    /// <see cref="OperationCanceledException"/> that masks an EOF under the EOF↔cancel race.
    /// May return <c>true</c> after <see cref="IDisposable.Dispose"/>.
    /// </summary>
    bool IsPeerClosed { get; }
}
