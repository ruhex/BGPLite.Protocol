using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>
/// Zero-dependency diagnostics and telemetry sink for <see cref="BgpProtocolSession"/>.
/// Allows the protocol engine to stay 100% BCL-only while applications bridge events into
/// <c>ILogger</c>, metrics, or custom tracing pipelines.
/// </summary>
public interface IBgpSessionDiagnostics
{
    void OnStateChanged(BgpFsmState oldState, BgpFsmState newState) { }
    void OnConnected() { }
    void OnOpenTimeout(TimeSpan timeout) { }
    void OnOpenReceived(BgpOpenMessage open) { }
    void OnOpenNegotiated(OpenNegotiation negotiation) { }
    void OnOpenSent(BgpOpenMessage open) { }
    void OnOpenConfirmMessageReceived(BgpMessageType type) { }
    void OnKeepaliveSent(bool openConfirm) { }
    void OnKeepaliveReceived() { }
    void OnSessionEstablished(uint remoteAsn) { }
    void OnUpdateReceived(int withdrawnCount, int nlriCount) { }
    void OnUpdateRejected(byte errorCode, byte subErrorCode, string reason) { }
    void OnAttributesDiscarded(IReadOnlyList<byte> typeCodes) { }
    void OnNonGlobalIpv6NextHopExcluded(UInt128 nextHop, int prefixCount) { }
    void OnNotificationSent(byte errorCode, byte subErrorCode) { }
    void OnNotificationReceived(byte errorCode, byte subErrorCode, byte[]? data, BgpFsmState state) { }
    void OnUnexpectedMessage(BgpMessageType type, BgpFsmState state) { }
    void OnHoldTimerExpired(BgpFsmState state, TimeSpan holdTime) { }
    void OnKeepaliveSendFailed(IOException exception) { }
    void OnRouteRefreshReceived(ushort afi, byte safi) { }
    void OnRouteRefreshIgnored(ushort afi, byte safi, string reason) { }
    void OnRouteRefreshRateLimited(TimeSpan elapsed) { }
    void OnAfiSafiDisabled(ushort afi, byte safi, byte errorCode, byte subErrorCode, string reason) { }
    void OnMpSessionReset(ushort afi, byte safi, byte errorCode, byte subErrorCode, string reason) { }
    void OnProtocolError(byte errorCode, byte subErrorCode, string reason, Exception exception) { }
    void OnParseError(Exception exception) { }
    void OnPeerClosed(BgpFsmState state, IOException? exception) { }
    void OnSessionCancelled() { }
    void OnSessionFault(Exception exception) { }
    void OnLoopFault(string loopName, Exception exception) { }
    void OnInitialAdvertisementEnded(Exception exception) { }
    void OnCeaseOnShutdown(bool sent, Exception? exception) { }
    void OnMarkedSilentClose() { }
    void OnSessionClosed(bool wasEstablished) { }
}

/// <summary>Default no-op <see cref="IBgpSessionDiagnostics"/> implementation.</summary>
public sealed class NullBgpSessionDiagnostics : IBgpSessionDiagnostics
{
    /// <summary>Singleton no-op instance.</summary>
    public static NullBgpSessionDiagnostics Instance { get; } = new();

    private NullBgpSessionDiagnostics() { }
}
