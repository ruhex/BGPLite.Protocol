using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>Snapshot of negotiated protocol state exposed to <see cref="IBgpSessionHandler"/> callbacks.</summary>
public readonly record struct BgpSessionContext(
    OpenNegotiation Negotiation,
    bool MpIpv6InboundDisabled);

/// <summary>
/// Validated inbound UPDATE payload delivered to <see cref="IBgpSessionHandler.OnUpdateReceivedAsync"/>.
/// Attributes have already passed RFC 4271/6793/7606 validation; non-global IPv6 MP_REACH next hops
/// and disabled AFI/SAFI families have already been filtered out by the protocol session. Any
/// prefixes excluded by protocol-level next-hop filtering are surfaced in
/// <see cref="ExcludedPrefixes"/> so the consumer can implicitly withdraw previously learned routes
/// for those prefixes (RFC 4271 §3.2/§9).
/// </summary>
public sealed record BgpInboundUpdate(
    BgpUpdateMessage RawMessage,
    UpdateCodec.RouteAttributes? Attributes,
    IReadOnlyList<IpPrefix> ClassicWithdrawn,
    IReadOnlyList<IpPrefix> ClassicNlri,
    MpReachCodec.MpReachV4? MpReachV4,
    IReadOnlyList<IpPrefix>? MpUnreachV4,
    MpReachCodec.MpReachV6? MpReachV6,
    IReadOnlyList<IpPrefix>? MpUnreachV6,
    IReadOnlyList<IpPrefix>? ExcludedPrefixes = null);

/// <summary>Action returned by <see cref="IBgpSessionHandler.OnUpdateReceivedAsync"/>.</summary>
public readonly record struct InboundUpdateAction(
    bool ShouldResetSession,
    byte ErrorCode,
    byte SubErrorCode,
    string? Reason)
{
    /// <summary>Continue the session normally.</summary>
    public static InboundUpdateAction Continue => default;

    /// <summary>Terminate the session with a NOTIFICATION carrying <paramref name="errorCode"/>/<paramref name="subErrorCode"/>.</summary>
    public static InboundUpdateAction Reset(byte errorCode, byte subErrorCode, string reason) =>
        new(true, errorCode, subErrorCode, reason);
}

/// <summary>Summary passed to <see cref="IBgpSessionHandler.OnClosedAsync"/> after transitioning to Idle.</summary>
public readonly record struct BgpTeardownSummary(bool WasEstablished);

/// <summary>
/// Application callback seam implemented by consumers of <see cref="BgpProtocolSession"/>.
/// Default interface implementations allow minimal consumers to override only the events they need.
/// </summary>
public interface IBgpSessionHandler
{
    /// <summary>
    /// Invoked synchronously immediately BEFORE the session transitions to
    /// <see cref="BgpFsmState.Established"/>, allowing callers to reserve per-session slots before
    /// external callers observe <c>IsEstablished == true</c>.
    /// </summary>
    void OnBeforeEstablished(BgpSessionContext context) { }

    /// <summary>Invoked immediately after transitioning to <see cref="BgpFsmState.Established"/>.</summary>
    Task OnEstablishedAsync(BgpSessionContext context, CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>
    /// Starts the optional initial outbound advertisement concurrently with the Established read
    /// and keepalive loops. Return <see cref="Task.CompletedTask"/> if no initial dump is needed.
    /// </summary>
    Task StartInitialAdvertisementAsync(BgpSessionContext context, CancellationToken sessionCancellationToken) => Task.CompletedTask;

    /// <summary>
    /// Invoked before <c>ReadLoopAsync</c> begins (while <c>HoldTimerLoopAsync</c> is already
    /// running so keepalives are never starved), e.g. to load per-peer limits before accepting UPDATEs.
    /// </summary>
    Task OnBeforeReadLoopStartAsync(BgpSessionContext context, CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Processes a validated inbound UPDATE (announcements and/or withdrawals).</summary>
    ValueTask<InboundUpdateAction> OnUpdateReceivedAsync(
        BgpSessionContext context, BgpInboundUpdate update, CancellationToken cancellationToken) =>
        ValueTask.FromResult(InboundUpdateAction.Continue);

    /// <summary>
    /// Applies RFC 7606 treat-as-withdraw: withdraws <paramref name="treatAsWithdrawnPrefixes"/>
    /// plus any sibling explicit withdrawals (<paramref name="explicitWithdrawals"/>) carried in
    /// the same UPDATE frame.
    /// </summary>
    ValueTask OnTreatAsWithdrawAsync(
        BgpSessionContext context,
        IReadOnlyList<IpPrefix> treatAsWithdrawnPrefixes,
        IReadOnlyList<IpPrefix> explicitWithdrawals,
        BgpNotificationException error,
        CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>Invoked when RFC 7606 §3(j) disables an inbound AFI/SAFI family (e.g. IPv6/Unicast).</summary>
    ValueTask OnAfiSafiDisabledAsync(
        BgpSessionContext context, ushort afi, byte safi, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>Invoked on a valid, negotiated, rate-limit-passed ROUTE_REFRESH from the peer.</summary>
    ValueTask OnRouteRefreshRequestedAsync(
        BgpSessionContext context, ushort afi, byte safi, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>
    /// Invoked right after the session CTS is cancelled and right before waiting for the initial
    /// advertisement to stop ahead of a terminal NOTIFICATION (RFC 4271 §4.5).
    /// </summary>
    void OnBeforeTerminalNotification() { }

    /// <summary>Invoked in the session's final teardown block after transitioning to <see cref="BgpFsmState.Idle"/>.</summary>
    Task OnClosedAsync(BgpSessionContext context, BgpTeardownSummary summary) => Task.CompletedTask;
}

/// <summary>Default no-op <see cref="IBgpSessionHandler"/> implementation.</summary>
public sealed class NullBgpSessionHandler : IBgpSessionHandler
{
    /// <summary>Singleton no-op instance.</summary>
    public static NullBgpSessionHandler Instance { get; } = new();

    private NullBgpSessionHandler() { }
}
