using BGPLite.Protocol;
using BGPLite.Protocol.Session;
using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Direct unit tests for <see cref="BgpFrameChannel"/>: framing roundtrips, fixed-header length
/// rejection (RFC 4271 §6.1), RFC 4271 §4.5 terminal-NOTIFICATION barrier, concurrent send
/// serialization, and dispose wakeup of parked writers.
/// </summary>
public class BgpFrameChannelTests
{
    [Fact]
    public async Task Roundtrip_KeepaliveAndOpen_ReadsAndWritesWholeFrames()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        var open = OpenNegotiator.BuildLocalOpen(65001, 0x0A000001, 180);
        conn.EnqueueMessage(open);
        conn.EnqueueMessage(BgpKeepaliveMessage.Instance);

        var rxOpen = Assert.IsType<BgpOpenMessage>(await channel.ReceiveMessageAsync(CancellationToken.None));
        Assert.Equal((ushort)65001, rxOpen.Asn);
        Assert.IsType<BgpKeepaliveMessage>(await channel.ReceiveMessageAsync(CancellationToken.None));

        Assert.True(await channel.SendMessageAsync(BgpKeepaliveMessage.Instance));
        var sentFrame = Assert.Single(conn.Sent);
        Assert.IsType<BgpKeepaliveMessage>(BgpMessageReader.ReadMessage(sentFrame));
    }

    [Theory]
    [InlineData(18)]
    [InlineData(4097)]
    public async Task ReceiveMessage_InvalidHeaderLength_ThrowsFixedHeaderBadMessageLength(int badLength)
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        var header = new byte[BgpConstants.MessageHeaderSize];
        BgpConstants.Marker.CopyTo(header);
        header[16] = (byte)(badLength >> 8);
        header[17] = (byte)badLength;
        header[18] = (byte)BgpMessageType.Keepalive;
        conn.EnqueueFrame(header);

        var ex = await Assert.ThrowsAsync<BgpParseException>(() => channel.ReceiveMessageAsync(CancellationToken.None));
        Assert.Null(ex.ErrorCode); // fixed-header error → mandatory teardown
        Assert.Equal(BgpConstants.SubError.BadMessageLength, ex.SubErrorCode);
        Assert.Equal([(byte)(badLength >> 8), (byte)badLength], ex.NotificationData!);
    }

    [Fact]
    public async Task ReceiveMessage_InvalidMarkerWithBadLength_ThrowsConnectionNotSynchronized()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        // All-zero header: both marker (non-0xFF) and length (0) are invalid. RFC 4271 §6.1
        // requires Connection Not Synchronized (1/1) rather than Bad Message Length (1/2).
        conn.EnqueueFrame(new byte[BgpConstants.MessageHeaderSize]);

        var ex = await Assert.ThrowsAsync<BgpParseException>(() => channel.ReceiveMessageAsync(CancellationToken.None));
        Assert.Null(ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.ConnectionNotSynchronized, ex.SubErrorCode);
    }

    [Fact]
    public async Task ReceiveMessage_InvalidMarkerWithMaxLengthAndNoPayload_RejectsImmediatelyWithoutBlocking()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        var header = new byte[BgpConstants.MessageHeaderSize]; // invalid all-zero marker
        header[16] = 0x10;
        header[17] = 0x00; // bogus length 4096, with NO payload bytes enqueued
        header[18] = (byte)BgpMessageType.Update;
        conn.EnqueueFrame(header);

        var ex = await Assert.ThrowsAsync<BgpParseException>(
            () => channel.ReceiveMessageAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Null(ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.ConnectionNotSynchronized, ex.SubErrorCode);
    }

    [Fact]
    public async Task SendMessage_CancelledWhileQueuedOnSendLock_ReturnsFalseWithoutThrowing()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredFirstWrite = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var conn = new BlockingWriteConnection(enteredFirstWrite, gate.Task);
        using var channel = new BgpFrameChannel(conn);

        var firstSend = channel.SendMessageAsync(BgpKeepaliveMessage.Instance);
        await enteredFirstWrite.Task.WaitAsync(TimeSpan.FromSeconds(5));

        using var cts = new CancellationTokenSource();
        var queuedSend = channel.SendMessageAsync(new BgpUpdateMessage(), cts.Token);
        cts.Cancel();

        Assert.False(await queuedSend.WaitAsync(TimeSpan.FromSeconds(5)));

        gate.TrySetResult();
        Assert.True(await firstSend.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task TerminalNotificationBarrier_SuppressesAllSubsequentFrames()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        Assert.False(channel.HasSentTerminalNotification);
        Assert.True(await channel.SendMessageAsync(BgpKeepaliveMessage.Instance));

        var notif = new BgpNotificationMessage
        {
            ErrorCode = BgpConstants.Error.Cease,
            SubErrorCode = BgpConstants.SubError.CeaseAdministrativeReset
        };
        Assert.True(await channel.SendMessageAsync(notif));
        Assert.True(channel.HasSentTerminalNotification);

        // RFC 4271 §4.5 / §8.1: neither an UPDATE, a KEEPALIVE, nor a second NOTIFICATION may follow.
        Assert.False(await channel.SendMessageAsync(new BgpUpdateMessage()));
        Assert.False(await channel.SendMessageAsync(BgpKeepaliveMessage.Instance));
        Assert.False(await channel.SendMessageAsync(notif));

        Assert.Equal(2, conn.Sent.Count);
        Assert.IsType<BgpKeepaliveMessage>(BgpMessageReader.ReadMessage(conn.Sent[0]));
        Assert.IsType<BgpNotificationMessage>(BgpMessageReader.ReadMessage(conn.Sent[1]));
    }

    [Fact]
    public async Task Dispose_WakesQueuedWriterWithoutHanging()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredFirstWrite = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var conn = new BlockingWriteConnection(enteredFirstWrite, gate.Task);
        var channel = new BgpFrameChannel(conn);

        var firstSend = channel.SendMessageAsync(BgpKeepaliveMessage.Instance);
        await enteredFirstWrite.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // Second writer parks on _sendLock with CancellationToken.None.
        var parkedSend = channel.SendMessageAsync(new BgpUpdateMessage());

        channel.Dispose();
        gate.TrySetResult();

        Assert.False(await parkedSend.WaitAsync(TimeSpan.FromSeconds(5)));
        await firstSend.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(await channel.SendMessageAsync(BgpKeepaliveMessage.Instance));
    }

    [Fact]
    public async Task Dispose_IsIdempotent()
    {
        using var conn = new ScriptedConnection();
        var channel = new BgpFrameChannel(conn);
        channel.Dispose();
        channel.Dispose();
        Assert.False(await channel.SendMessageAsync(BgpKeepaliveMessage.Instance));
    }

    private sealed class BlockingWriteConnection(TaskCompletionSource enteredWrite, Task release) : IBgpConnection
    {
        public bool IsPeerClosed => false;

        public ValueTask ReadExactAsync(Memory<byte> buffer, CancellationToken cancellationToken) =>
            ValueTask.FromException(new IOException("not used"));

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
        {
            enteredWrite.TrySetResult();
            await release;
        }

        public void Dispose() { }
    }
}
