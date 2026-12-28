using System.Runtime.ExceptionServices;
using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>
/// Pure, application-agnostic BGP-4 session engine implementing the passive FSM
/// (Idle → Connect → OpenSent → OpenConfirm → Established → Idle), OPEN negotiation, Hold/Keepalive
/// timers, RFC 7606 error handling, single-NOTIFICATION teardown latching (RFC 4271 §8.1),
/// ROUTE_REFRESH rate-limiting, and outbound UPDATE framing. Zero dependencies on application
/// configuration, persistence, routing tables, or logging frameworks.
/// </summary>
public sealed class BgpProtocolSession : IDisposable
{
    private readonly BgpFrameChannel _channel;
    private readonly BgpOutboundUpdateWriter _outboundWriter;
    private readonly BgpSessionOptions _options;
    private readonly IBgpSessionHandler _handler;
    private readonly IBgpSessionDiagnostics _diagnostics;
    private readonly TimeProvider _timeProvider;
    private readonly CancellationTokenSource _cts = new();

    private volatile BgpFsmState _state = BgpFsmState.Idle;
    private int _teardownReason = (int)TeardownReason.None;
    private int _started;
    private int _disposed;

    private volatile uint _remoteAsn;
    private volatile bool _peerMpV6Disabled;
    private OpenNegotiation? _negotiation;
    private BgpUpdateValidationOptions _effectiveValidationOptions = BgpUpdateValidationOptions.Default;

    private long _lastReceivedTimestamp;
    private long _lastRouteRefreshTimestamp;
    private int _hasRouteRefreshTimestamp;
    private int _keepAliveLoopTicks;
    private Task? _initialAdvertisementTask;

    /// <summary>Creates a BGP protocol session over <paramref name="connection"/>.</summary>
    public BgpProtocolSession(
        IBgpConnection connection,
        BgpSessionOptions options,
        IBgpSessionHandler? handler = null)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(options);

        _channel = new BgpFrameChannel(connection);
        _outboundWriter = new BgpOutboundUpdateWriter(_channel);
        _options = options;
        _handler = handler ?? NullBgpSessionHandler.Instance;
        _diagnostics = options.Diagnostics;
        _timeProvider = options.TimeProvider ?? TimeProvider.System;
    }

    /// <summary>Current BGP FSM state.</summary>
    public BgpFsmState State => _state;

    /// <summary>True while the session is in <see cref="BgpFsmState.Established"/>.</summary>
    public bool IsEstablished => _state == BgpFsmState.Established;

    /// <summary>Remote ASN negotiated from the peer's OPEN (0 before OPEN validation).</summary>
    public uint RemoteAsn => _remoteAsn;

    /// <summary>Negotiated OPEN parameters, or <c>null</c> prior to OPEN validation.</summary>
    public OpenNegotiation? Negotiation => _negotiation;

    /// <summary>True when inbound MP IPv6/Unicast has been disabled per RFC 7606 §3(j).</summary>
    public bool IsMpIpv6InboundDisabled => _peerMpV6Disabled;

    /// <summary>Actual prefix count currently mirrored as advertised on the wire.</summary>
    public int AdvertisedPrefixCount => _outboundWriter.AdvertisedPrefixCount;

    /// <summary>Number of ticks completed by the keepalive/hold-timer loop (diagnostics/test seam).</summary>
    public int KeepAliveLoopTicks => Volatile.Read(ref _keepAliveLoopTicks);

    /// <summary>Tries to read the session's cancellation token; returns <c>false</c> if already disposed.</summary>
    public bool TryGetSessionToken(out CancellationToken token)
    {
        try
        {
            token = _cts.Token;
            return true;
        }
        catch (ObjectDisposedException)
        {
            token = default;
            return false;
        }
    }

    /// <summary>Runs the passive BGP session lifecycle until termination and guarantees Idle cleanup.</summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("BgpProtocolSession.RunAsync may only be called once per session instance.");

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);

        try
        {
            TransitionTo(BgpFsmState.Connect);
            _diagnostics.OnConnected();

            var openMessage = await ReceiveInitialOpenAsync(linkedCts.Token);
            if (openMessage is null)
                return;

            if (openMessage is BgpNotificationMessage earlyNotification)
            {
                _diagnostics.OnNotificationReceived(
                    earlyNotification.ErrorCode, earlyNotification.SubErrorCode, earlyNotification.Data, BgpFsmState.Connect);
                Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.RemoteNotification, (int)TeardownReason.None);
                return;
            }

            if (openMessage is not BgpOpenMessage remoteOpen)
            {
                _diagnostics.OnUnexpectedMessage(openMessage.Type, BgpFsmState.Connect);
                await TrySendLatchedNotificationAsync(
                    TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
                return;
            }

            _diagnostics.OnOpenReceived(remoteOpen);

            var negotiation = OpenNegotiator.Validate(
                remoteOpen,
                _options.ExpectedRemoteAsn,
                _options.LocalRouterId,
                _options.HoldTimeSeconds,
                _options.LocalAsn,
                _options.Capabilities);

            var effectiveRole = _options.Role == BgpSessionRole.Auto ? negotiation.Role : _options.Role;
            _negotiation = negotiation with { Role = effectiveRole };
            _remoteAsn = negotiation.RemoteAsn;
            _effectiveValidationOptions = _options.ValidationOptions ?? DeriveValidationOptions(effectiveRole);
            _diagnostics.OnOpenNegotiated(_negotiation);

            TransitionTo(BgpFsmState.OpenSent);

            var localOpen = OpenNegotiator.BuildLocalOpen(
                _options.LocalAsn,
                _options.LocalRouterId,
                _options.HoldTimeSeconds,
                _options.Capabilities,
                remoteOpen);
            if (!await _channel.SendMessageAsync(localOpen))
                return;
            _diagnostics.OnOpenSent(localOpen);

            if (!await _channel.SendMessageAsync(BgpKeepaliveMessage.Instance))
                return;
            _diagnostics.OnKeepaliveSent(openConfirm: true);

            TransitionTo(BgpFsmState.OpenConfirm);

            var confirmHoldTime = _negotiation.NegotiatedHoldTime > 0
                ? TimeSpan.FromSeconds(_negotiation.NegotiatedHoldTime)
                : _options.OpenConfirmFallbackHoldTime;

            var response = await ReceiveOpenConfirmAsync(confirmHoldTime, linkedCts.Token);
            if (response is null)
                return;

            _diagnostics.OnOpenConfirmMessageReceived(response.Type);

            switch (response)
            {
                case BgpKeepaliveMessage:
                    break;
                case BgpNotificationMessage notif:
                    _diagnostics.OnNotificationReceived(notif.ErrorCode, notif.SubErrorCode, notif.Data, BgpFsmState.OpenConfirm);
                    Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.RemoteNotification, (int)TeardownReason.None);
                    return;
                default:
                    _diagnostics.OnUnexpectedMessage(response.Type, BgpFsmState.OpenConfirm);
                    await TrySendLatchedNotificationAsync(
                        TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
                    return;
            }

            _diagnostics.OnKeepaliveReceived();

            var ctx = CurrentContext();
            _handler.OnBeforeEstablished(ctx);
            TransitionTo(BgpFsmState.Established);
            _diagnostics.OnSessionEstablished(_remoteAsn);

            await RunEstablishedAsync(ctx, linkedCts.Token);
        }
        catch (OperationCanceledException)
        {
            _diagnostics.OnSessionCancelled();
        }
        catch (BgpNotificationException ex)
        {
            _diagnostics.OnProtocolError(ex.ErrorCode, ex.SubErrorCode, ex.Message, ex);
            await TrySendLatchedNotificationAsync(
                TeardownReason.LocalCease, ex.ErrorCode, ex.SubErrorCode, ex.NotificationData);
        }
        catch (BgpParseException ex)
        {
            _diagnostics.OnParseError(ex);
            await TrySendLatchedNotificationAsync(
                TeardownReason.LocalCease,
                ex.ErrorCode ?? BgpConstants.Error.MessageHeaderError,
                ex.SubErrorCode ?? BgpConstants.SubError.Unspecific,
                ex.NotificationData);
        }
        catch (IOException ex)
        {
            _diagnostics.OnPeerClosed(_state, ex);
            // Transport is already broken/closed — latch PeerClosed so finally does not block
            // trying to write a Cease NOTIFICATION onto a dead socket.
            Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.PeerClosed, (int)TeardownReason.None);
        }
        catch (Exception ex)
        {
            _diagnostics.OnSessionFault(ex);
            await TrySendLatchedNotificationAsync(
                TeardownReason.LocalCease, BgpConstants.Error.Cease, BgpConstants.SubError.Unspecific);
        }
        finally
        {
            var wasEstablished = _state == BgpFsmState.Established;
            if (wasEstablished)
            {
                await TrySendLatchedNotificationAsync(
                    TeardownReason.LocalCease, BgpConstants.Error.Cease, BgpConstants.SubError.Unspecific);
            }

            TransitionTo(BgpFsmState.Idle);

            var finalCtx = _negotiation is { } neg
                ? new BgpSessionContext(neg, _peerMpV6Disabled)
                : default;
            await _handler.OnClosedAsync(finalCtx, new BgpTeardownSummary(wasEstablished));
            _diagnostics.OnSessionClosed(wasEstablished);
        }
    }

    /// <summary>Withdraws every currently mirrored advertised prefix.</summary>
    public Task<OutboundWithdrawResult> WithdrawAllAsync(Action? onUpdateSent = null) =>
        _outboundWriter.WithdrawAllAsync(onUpdateSent);

    /// <summary>Withdraws only the specified subset of currently mirrored advertised prefixes.</summary>
    public Task<OutboundWithdrawResult> WithdrawPrefixesAsync(
        IReadOnlyList<IpPrefix> prefixes,
        Action? onUpdateSent = null) =>
        _outboundWriter.WithdrawPrefixesAsync(prefixes, onUpdateSent);

    /// <summary>Encodes and transmits announcements using the negotiated session parameters.</summary>
    public Task<OutboundSendResult> SendAnnouncementsAsync(
        uint nextHopV4,
        UInt128? nextHopV6,
        IReadOnlyList<BgpOutboundRoute> routes,
        Action? onUpdateSent = null)
    {
        var neg = _negotiation ?? throw new InvalidOperationException("Cannot send routes before OPEN negotiation.");
        var stopToken = TryGetSessionToken(out var token) ? token : new CancellationToken(canceled: true);
        return _outboundWriter.SendAnnouncementsAsync(
            _options.LocalAsn,
            neg.LocalFourByteAsn,
            nextHopV4,
            nextHopV6,
            neg.RemoteMpIpv6Unicast,
            routes,
            stopToken,
            onUpdateSent);
    }

    /// <summary>
    /// Incrementally reconciles the session's advertised wire mirror to match <paramref name="desiredRoutes"/>,
    /// withdrawing only removed prefixes and announcing only new or attribute-changed prefixes
    /// (or all desired routes when <paramref name="forceReadvertiseAll"/> is <c>true</c>).
    /// </summary>
    public Task<OutboundReconcileResult> ReconcileAnnouncementsAsync(
        uint nextHopV4,
        UInt128? nextHopV6,
        IReadOnlyList<BgpOutboundRoute> desiredRoutes,
        bool forceReadvertiseAll = false,
        Action? onUpdateSent = null)
    {
        var neg = _negotiation ?? throw new InvalidOperationException("Cannot reconcile routes before OPEN negotiation.");
        var stopToken = TryGetSessionToken(out var token) ? token : new CancellationToken(canceled: true);
        return _outboundWriter.ReconcileAnnouncementsAsync(
            _options.LocalAsn,
            neg.LocalFourByteAsn,
            nextHopV4,
            nextHopV6,
            neg.RemoteMpIpv6Unicast,
            desiredRoutes,
            forceReadvertiseAll,
            stopToken,
            onUpdateSent);
    }

    /// <summary>Emits End-of-RIB markers (RFC 4724 §2) for every advertised address family.</summary>
    public Task<int> SendEndOfRibAsync(Action? onUpdateSent = null)
    {
        var neg = _negotiation ?? throw new InvalidOperationException("Cannot send End-of-RIB before OPEN negotiation.");
        return _outboundWriter.SendEndOfRibAsync(neg.RemoteMpIpv6Unicast, onUpdateSent);
    }

    /// <summary>
    /// Tears the session down after an unrecoverable outbound failure (e.g. poisoned TCP write):
    /// latches <see cref="TeardownReason.LocalCease"/> without writing a NOTIFICATION and cancels
    /// the session loops.
    /// </summary>
    public void FaultSession()
    {
        Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.LocalCease, (int)TeardownReason.None);
        CancelSessionCtsSync();
    }

    /// <summary>
    /// Best-effort Cease NOTIFICATION for graceful shutdown or peer deletion (RFC 4271 §6.7 /
    /// RFC 4486). Latches the teardown atomically so at most one NOTIFICATION is emitted.
    /// </summary>
    public async Task NotifyCeaseAsync(
        CancellationToken ct = default,
        byte subErrorCode = BgpConstants.SubError.CeaseAdministrativeReset)
    {
        if (Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.LocalCease, (int)TeardownReason.None) != (int)TeardownReason.None)
            return;

        using var timeoutCts = _options.TerminalNotificationTimeout > TimeSpan.Zero
            ? new CancellationTokenSource(_options.TerminalNotificationTimeout, _timeProvider)
            : null;
        using var linked = timeoutCts is not null
            ? CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token)
            : null;
        var effectiveCt = linked?.Token ?? ct;

        try
        {
            var sent = await SendNotificationAsync(BgpConstants.Error.Cease, subErrorCode, data: null, effectiveCt);
            if (!sent)
                _channel.FenceOutboundWrites();
            _diagnostics.OnCeaseOnShutdown(sent, exception: null);
        }
        catch (Exception ex)
        {
            _channel.FenceOutboundWrites();
            _diagnostics.OnCeaseOnShutdown(sent: false, ex);
        }
        finally
        {
            CancelSessionCtsSync();
        }
    }

    /// <summary>
    /// Marks this session for silent teardown (no NOTIFICATION — RFC 4724 §4 shutdown or session
    /// replacement) and cancels its loops.
    /// </summary>
    public void MarkSilentClose()
    {
        Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.SilentClose, (int)TeardownReason.None);
        CancelSessionCtsSync();
        _diagnostics.OnMarkedSilentClose();
    }

    /// <summary>Idempotently wakes queued sends, cancels loops, and disposes framing/transport resources.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;

        _channel.BeginDispose();
        CancelSessionCtsSync();
        _channel.Dispose();
        _cts.Dispose();
    }

    private BgpSessionContext CurrentContext() => new(_negotiation!, _peerMpV6Disabled);

    private BgpUpdateValidationOptions DeriveValidationOptions(BgpSessionRole role)
    {
        var asTransCtx = new BgpProtocolErrorContext(
            BgpProtocolErrorKind.AsTransInAs4Path,
            BgpConstants.Error.UpdateMessageError,
            BgpConstants.SubError.MalformedAsPath,
            RfcRecommendedAction: BgpProtocolErrorAction.Ignore);
        var rejectAsTrans = _options.ErrorPolicy.Decide(in asTransCtx) != BgpProtocolErrorAction.Ignore;

        var wellKnownCtx = new BgpProtocolErrorContext(
            BgpProtocolErrorKind.UnrecognizedWellKnownAttribute,
            BgpConstants.Error.UpdateMessageError,
            BgpConstants.SubError.UnrecognizedWellKnownAttribute,
            RfcRecommendedAction: BgpProtocolErrorAction.SessionReset);
        var resetOnUnrecognizedWellKnown =
            _options.ErrorPolicy.Decide(in wellKnownCtx) == BgpProtocolErrorAction.SessionReset;

        return new BgpUpdateValidationOptions(
            Role: role,
            RejectAsTransInAs4Path: rejectAsTrans,
            SessionResetOnUnrecognizedWellKnown: resetOnUnrecognizedWellKnown);
    }

    private async Task<BgpMessage?> ReceiveInitialOpenAsync(CancellationToken sessionToken)
    {
        try
        {
            if (_options.OpenTimeout > TimeSpan.Zero)
            {
                using var timeoutCts = new CancellationTokenSource(_options.OpenTimeout, _timeProvider);
                using var openCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken, timeoutCts.Token);
                try
                {
                    return await _channel.ReceiveMessageAsync(openCts.Token);
                }
                catch (OperationCanceledException) when (!sessionToken.IsCancellationRequested)
                {
                    _diagnostics.OnOpenTimeout(_options.OpenTimeout);
                    return null;
                }
            }

            return await _channel.ReceiveMessageAsync(sessionToken);
        }
        catch (BgpParseException ex) when (ex.ErrorCode == BgpConstants.Error.UpdateMessageError)
        {
            // RFC 4271 §8.2.2: receiving an UPDATE in Connect is an FSM error regardless of body validity.
            _diagnostics.OnUnexpectedMessage(BgpMessageType.Update, BgpFsmState.Connect);
            await TrySendLatchedNotificationAsync(
                TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
            return null;
        }
    }

    private async Task<BgpMessage?> ReceiveOpenConfirmAsync(TimeSpan confirmHoldTime, CancellationToken sessionToken)
    {
        using var confirmTimeoutCts = new CancellationTokenSource(confirmHoldTime, _timeProvider);
        using var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken, confirmTimeoutCts.Token);
        try
        {
            return await _channel.ReceiveMessageAsync(confirmCts.Token);
        }
        catch (OperationCanceledException) when (!sessionToken.IsCancellationRequested)
        {
            _diagnostics.OnHoldTimerExpired(BgpFsmState.OpenConfirm, confirmHoldTime);
            await TrySendLatchedNotificationAsync(
                TeardownReason.HoldTimerExpired, BgpConstants.Error.HoldTimerExpired, BgpConstants.SubError.Unspecific);
            return null;
        }
        catch (BgpParseException ex) when (ex.ErrorCode is BgpConstants.Error.OpenMessageError or BgpConstants.Error.UpdateMessageError)
        {
            // RFC 4271 §8.2.2: any OPEN or UPDATE received in OpenConfirm is an FSM error regardless of body validity.
            var msgType = ex.ErrorCode == BgpConstants.Error.OpenMessageError
                ? BgpMessageType.Open
                : BgpMessageType.Update;
            _diagnostics.OnUnexpectedMessage(msgType, BgpFsmState.OpenConfirm);
            await TrySendLatchedNotificationAsync(
                TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
            return null;
        }
    }

    private async Task RunEstablishedAsync(BgpSessionContext ctx, CancellationToken cancellationToken)
    {
        if (_negotiation!.NegotiatedHoldTime == 0)
        {
            await _handler.OnEstablishedAsync(ctx, cancellationToken);
            var initialAdvertisement0 = _handler.StartInitialAdvertisementAsync(ctx, cancellationToken);
            Volatile.Write(ref _initialAdvertisementTask, initialAdvertisement0);

            await _handler.OnBeforeReadLoopStartAsync(ctx, cancellationToken);
            var readTask = ReadLoopAsync(cancellationToken);
            if (await Task.WhenAny(readTask, initialAdvertisement0) == initialAdvertisement0)
            {
                if (!initialAdvertisement0.IsCompletedSuccessfully)
                    await PropagateInitialFaultAsync(initialAdvertisement0, readTask, null);
            }
            else
            {
                await CancelSessionCtsAsync();
                await AwaitInitialAdvertisementAsync(initialAdvertisement0);
            }
            await readTask;
            await CancelSessionCtsAsync();
            return;
        }

        Interlocked.Exchange(ref _lastReceivedTimestamp, _timeProvider.GetTimestamp());

        // Start HoldTimerLoopAsync BEFORE OnEstablishedAsync / OnBeforeReadLoopStartAsync so a
        // slow consumer DB upsert cannot starve KEEPALIVEs when negotiated HoldTime is short (e.g. 3s).
        var keepaliveLoop = HoldTimerLoopAsync(cancellationToken);
        Task initialAdvertisement = Task.CompletedTask;
        ExceptionDispatchInfo? readFault = null;
        try
        {
            await _handler.OnEstablishedAsync(ctx, cancellationToken);
            if (cancellationToken.IsCancellationRequested)
                return;

            initialAdvertisement = _handler.StartInitialAdvertisementAsync(ctx, cancellationToken);
            Volatile.Write(ref _initialAdvertisementTask, initialAdvertisement);

            await _handler.OnBeforeReadLoopStartAsync(ctx, cancellationToken);
            if (cancellationToken.IsCancellationRequested)
                return;

            var readLoop = ReadLoopAsync(cancellationToken);

            if (await Task.WhenAny(readLoop, keepaliveLoop, initialAdvertisement) == initialAdvertisement)
            {
                if (!initialAdvertisement.IsCompletedSuccessfully)
                    await PropagateInitialFaultAsync(initialAdvertisement, readLoop, keepaliveLoop);
                await Task.WhenAny(readLoop, keepaliveLoop);
            }

            await CancelSessionCtsAsync();
            await AwaitInitialAdvertisementAsync(initialAdvertisement);
            try
            {
                await AwaitLoopTaskAsync(readLoop, "read");
            }
            catch (Exception ex) when (ex is BgpParseException or BgpNotificationException)
            {
                readFault = ExceptionDispatchInfo.Capture(ex);
            }
        }
        finally
        {
            await CancelSessionCtsAsync();
            await AwaitInitialAdvertisementAsync(initialAdvertisement);
            await AwaitLoopTaskAsync(keepaliveLoop, "keepalive");
        }
        readFault?.Throw();
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            BgpMessage message;
            try
            {
                message = await _channel.ReceiveMessageAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                if (_channel.IsPeerClosed)
                    _diagnostics.OnPeerClosed(BgpFsmState.Established, exception: null);
                throw;
            }
            catch (IOException ex)
            {
                _diagnostics.OnPeerClosed(BgpFsmState.Established, ex);
                Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.PeerClosed, (int)TeardownReason.None);
                return;
            }
            catch (BgpParseException ex) when (ex.ErrorCode == BgpConstants.Error.OpenMessageError)
            {
                // RFC 4271 §8.2.2: OPEN in Established is always an FSM error.
                _diagnostics.OnUnexpectedMessage(BgpMessageType.Open, BgpFsmState.Established);
                await TrySendEstablishedNotificationAsync(
                    TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
                return;
            }
            catch (BgpMpParseException ex)
            {
                var mpError = new BgpProtocolErrorContext(
                    BgpProtocolErrorKind.UnparseableMpValue,
                    ex.ErrorCode ?? BgpConstants.Error.UpdateMessageError,
                    ex.SubErrorCode ?? BgpConstants.SubError.MalformedAttributeList,
                    RfcRecommendedAction: BgpProtocolErrorAction.SessionReset,
                    Afi: ex.Afi,
                    Safi: ex.Safi,
                    Detail: ex.Message);

                if (_options.ErrorPolicy.Decide(in mpError) == BgpProtocolErrorAction.DisableAfiSafi
                    && ex.Afi == BgpConstants.Afi.IPv6
                    && ex.Safi == BgpConstants.Safi.Unicast)
                {
                    _diagnostics.OnAfiSafiDisabled(
                        ex.Afi, ex.Safi, mpError.ErrorCode, mpError.SubErrorCode, ex.Message);
                    _peerMpV6Disabled = true;
                    await _handler.OnAfiSafiDisabledAsync(CurrentContext(), ex.Afi, ex.Safi, cancellationToken);
                    continue;
                }

                var resetSubCode = BgpConstants.SubError.MalformedAttributeList;
                _diagnostics.OnMpSessionReset(
                    ex.Afi, ex.Safi, mpError.ErrorCode, resetSubCode, ex.Message);
                await TrySendEstablishedNotificationAsync(
                    TeardownReason.LocalCease, BgpConstants.Error.UpdateMessageError, resetSubCode);
                return;
            }
            catch (BgpParseException ex) when (ex.SessionResetRequired)
            {
                var errCode = ex.ErrorCode ?? BgpConstants.Error.UpdateMessageError;
                var subCode = ex.SubErrorCode ?? BgpConstants.SubError.Unspecific;
                var resetCtx = new BgpProtocolErrorContext(
                    ex.ErrorKind ?? BgpProtocolErrorKind.MalformedUpdateBody,
                    errCode,
                    subCode,
                    RfcRecommendedAction: BgpProtocolErrorAction.SessionReset,
                    Detail: ex.Message);

                if (_options.ErrorPolicy.Decide(in resetCtx) != BgpProtocolErrorAction.SessionReset)
                {
                    _diagnostics.OnUpdateRejected(errCode, subCode, ex.Message);
                    continue;
                }

                _diagnostics.OnProtocolError(errCode, subCode, ex.Message, ex);
                await TrySendEstablishedNotificationAsync(TeardownReason.LocalCease, errCode, subCode, ex.NotificationData);
                return;
            }
            catch (BgpParseException ex) when (ex.ErrorCode is not null)
            {
                var errorKind = ex.ErrorKind ?? BgpProtocolErrorKind.MalformedUpdateBody;
                var rfcAction = errorKind == BgpProtocolErrorKind.UnsupportedMpAddressFamily
                    ? BgpProtocolErrorAction.DiscardFrame
                    : BgpProtocolErrorAction.SessionReset;
                var bodyError = new BgpProtocolErrorContext(
                    errorKind,
                    ex.ErrorCode.Value,
                    ex.SubErrorCode ?? BgpConstants.SubError.Unspecific,
                    RfcRecommendedAction: rfcAction,
                    Detail: ex.Message);

                if (_options.ErrorPolicy.Decide(in bodyError) != BgpProtocolErrorAction.SessionReset)
                {
                    _diagnostics.OnUpdateRejected(bodyError.ErrorCode, bodyError.SubErrorCode, ex.Message);
                    continue;
                }

                _diagnostics.OnProtocolError(bodyError.ErrorCode, bodyError.SubErrorCode, ex.Message, ex);
                await TrySendEstablishedNotificationAsync(
                    TeardownReason.LocalCease, bodyError.ErrorCode, bodyError.SubErrorCode, ex.NotificationData);
                return;
            }

            switch (message)
            {
                case BgpUpdateMessage update:
                    Interlocked.Exchange(ref _lastReceivedTimestamp, _timeProvider.GetTimestamp());
                    try
                    {
                        await HandleInboundUpdateAsync(update, cancellationToken);
                    }
                    catch (BgpNotificationException ex)
                    {
                        _diagnostics.OnProtocolError(ex.ErrorCode, ex.SubErrorCode, ex.Message, ex);
                        await TrySendEstablishedNotificationAsync(
                            TeardownReason.LocalCease, ex.ErrorCode, ex.SubErrorCode, ex.NotificationData);
                        return;
                    }
                    break;

                case BgpKeepaliveMessage:
                    Interlocked.Exchange(ref _lastReceivedTimestamp, _timeProvider.GetTimestamp());
                    _diagnostics.OnKeepaliveReceived();
                    break;

                case BgpNotificationMessage notif:
                    _diagnostics.OnNotificationReceived(notif.ErrorCode, notif.SubErrorCode, notif.Data, BgpFsmState.Established);
                    Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.RemoteNotification, (int)TeardownReason.None);
                    return;

                case BgpRouteRefreshMessage refresh:
                    await HandleRouteRefreshAsync(refresh, cancellationToken);
                    break;

                default:
                    _diagnostics.OnUnexpectedMessage(message.Type, BgpFsmState.Established);
                    await TrySendEstablishedNotificationAsync(
                        TeardownReason.LocalCease, BgpConstants.Error.FiniteStateMachineError, BgpConstants.SubError.Unspecific);
                    return;
            }
        }
    }

    private async Task HandleInboundUpdateAsync(BgpUpdateMessage update, CancellationToken ct)
    {
        _diagnostics.OnUpdateReceived(update.WithdrawnRoutes.Count, update.Nlri.Count);

        var ctx = CurrentContext();
        var mpReachV6 = _peerMpV6Disabled ? null : update.MpReachV6;
        var mpUnreachV6 = _peerMpV6Disabled ? null : update.MpUnreachV6;
        var mpReachV4 = update.MpReachV4;
        var mpUnreachV4 = update.MpUnreachV4;

        UpdateCodec.RouteAttributes? attrs = null;
        IReadOnlyList<IpPrefix>? excludedPrefixes = null;
        var hasAnnouncements = update.Nlri.Count > 0 || mpReachV6 is not null || mpReachV4 is not null;

        if (hasAnnouncements)
        {
            try
            {
                // RFC 6793 §4.1: 4-octet AS_PATH encoding applies only when BOTH speakers
                // negotiated capability 65 (LocalFourByteAsn), not merely when the peer offered it.
                attrs = UpdateCodec.ParseRouteAttributes(
                    update,
                    _negotiation!.LocalFourByteAsn,
                    _options.LocalRouterId,
                    mpReachV6Present: mpReachV6 is not null || mpReachV4 is not null,
                    options: _effectiveValidationOptions);
            }
            catch (BgpNotificationException ex) when (ex.ErrorCode == BgpConstants.Error.UpdateMessageError && !ex.SessionResetRequired)
            {
                var errCtx = new BgpProtocolErrorContext(
                    BgpProtocolErrorKind.MalformedPathAttribute,
                    ex.ErrorCode,
                    ex.SubErrorCode,
                    RfcRecommendedAction: BgpProtocolErrorAction.TreatAsWithdraw,
                    Detail: ex.Message);
                if (_options.ErrorPolicy.Decide(in errCtx) == BgpProtocolErrorAction.SessionReset)
                    throw;

                var treatAsWithdrawn = CollectAnnouncementPrefixes(update.Nlri, mpReachV4, mpReachV6);
                var explicitWithdrawals = CollectExplicitWithdrawals(update.WithdrawnRoutes, mpUnreachV4, mpUnreachV6);
                await _handler.OnTreatAsWithdrawAsync(ctx, treatAsWithdrawn, explicitWithdrawals, ex, ct);
                _diagnostics.OnUpdateRejected(ex.ErrorCode, ex.SubErrorCode, ex.Message);
                return;
            }

            if (attrs.DiscardedAttributes is { Count: > 0 } dropped)
                _diagnostics.OnAttributesDiscarded(dropped);

            if (mpReachV4 is { } reach4)
            {
                try
                {
                    UpdateCodec.ValidateNextHopSemantics(reach4.NextHop, _options.LocalRouterId);
                }
                catch (BgpNotificationException ex) when (ex.ErrorCode == BgpConstants.Error.UpdateMessageError)
                {
                    // RFC 7606 §2: treat-as-withdraw applies to the ENTIRE UPDATE message — all
                    // announced NLRI (classic + MP_REACH) are treated as withdrawn and all explicit
                    // withdrawals (classic + MP_UNREACH) still apply.
                    var treatAsWithdrawn = CollectAnnouncementPrefixes(update.Nlri, reach4, mpReachV6);
                    var explicitWithdrawals = CollectExplicitWithdrawals(update.WithdrawnRoutes, mpUnreachV4, mpUnreachV6);
                    await _handler.OnTreatAsWithdrawAsync(ctx, treatAsWithdrawn, explicitWithdrawals, ex, ct);
                    _diagnostics.OnUpdateRejected(ex.ErrorCode, ex.SubErrorCode, ex.Message);
                    return;
                }
            }

            if (mpReachV6 is { } reach6 && !MpReachCodec.IsGlobalUnicastNextHop(reach6.NextHop))
            {
                _diagnostics.OnNonGlobalIpv6NextHopExcluded(reach6.NextHop, reach6.Prefixes.Count);
                excludedPrefixes = reach6.Prefixes;
                mpReachV6 = null;
            }
        }

        var inbound = new BgpInboundUpdate(
            update,
            attrs,
            update.WithdrawnRoutes,
            update.Nlri,
            mpReachV4,
            mpUnreachV4,
            mpReachV6,
            mpUnreachV6,
            excludedPrefixes);

        var action = await _handler.OnUpdateReceivedAsync(ctx, inbound, ct);
        if (action.ShouldResetSession)
        {
            throw new BgpNotificationException(
                action.ErrorCode, action.SubErrorCode, action.Reason ?? "Session reset by handler");
        }
    }

    private async Task HandleRouteRefreshAsync(BgpRouteRefreshMessage refresh, CancellationToken ct)
    {
        _diagnostics.OnRouteRefreshReceived(refresh.Afi, refresh.Safi);

        if (!_negotiation!.RemoteRouteRefresh)
        {
            _diagnostics.OnRouteRefreshIgnored(refresh.Afi, refresh.Safi, "capability not negotiated");
            return;
        }

        var isSupportedFamily = refresh.Safi == BgpConstants.Safi.Unicast &&
            (refresh.Afi == BgpConstants.Afi.IPv4 ||
             (refresh.Afi == BgpConstants.Afi.IPv6 && _negotiation.RemoteMpIpv6Unicast));
        if (!isSupportedFamily)
        {
            _diagnostics.OnRouteRefreshIgnored(refresh.Afi, refresh.Safi, "unsupported AFI/SAFI");
            return;
        }

        var nowTs = _timeProvider.GetTimestamp();
        if (Volatile.Read(ref _hasRouteRefreshTimestamp) != 0)
        {
            var prevTs = Interlocked.Read(ref _lastRouteRefreshTimestamp);
            var elapsed = _timeProvider.GetElapsedTime(prevTs, nowTs);
            if (elapsed < _options.MinRouteRefreshInterval)
            {
                _diagnostics.OnRouteRefreshRateLimited(elapsed);
                return;
            }
            if (Interlocked.CompareExchange(ref _lastRouteRefreshTimestamp, nowTs, prevTs) != prevTs)
                return;
        }
        else
        {
            Interlocked.Exchange(ref _lastRouteRefreshTimestamp, nowTs);
            Volatile.Write(ref _hasRouteRefreshTimestamp, 1);
        }

        await _handler.OnRouteRefreshRequestedAsync(CurrentContext(), refresh.Afi, refresh.Safi, ct);
    }

    private async Task HoldTimerLoopAsync(CancellationToken cancellationToken)
    {
        var holdTime = TimeSpan.FromSeconds(_negotiation!.NegotiatedHoldTime);
        var keepAliveInterval = _negotiation.KeepAliveInterval;
        var lastKeepaliveSentTimestamp = _timeProvider.GetTimestamp();

        while (!cancellationToken.IsCancellationRequested)
        {
            var nowTs = _timeProvider.GetTimestamp();
            var holdRemaining = holdTime - _timeProvider.GetElapsedTime(Interlocked.Read(ref _lastReceivedTimestamp), nowTs);
            var kaRemaining = keepAliveInterval - _timeProvider.GetElapsedTime(lastKeepaliveSentTimestamp, nowTs);
            var wait = holdRemaining < kaRemaining ? holdRemaining : kaRemaining;

            if (wait > TimeSpan.Zero)
                await Task.Delay(wait, _timeProvider, cancellationToken);

            Interlocked.Increment(ref _keepAliveLoopTicks);
            nowTs = _timeProvider.GetTimestamp();

            if (_timeProvider.GetElapsedTime(Interlocked.Read(ref _lastReceivedTimestamp), nowTs) >= holdTime)
            {
                _diagnostics.OnHoldTimerExpired(BgpFsmState.Established, holdTime);
                await TrySendEstablishedNotificationAsync(
                    TeardownReason.HoldTimerExpired, BgpConstants.Error.HoldTimerExpired, BgpConstants.SubError.Unspecific);
                return;
            }

            if (_timeProvider.GetElapsedTime(lastKeepaliveSentTimestamp, nowTs) >= keepAliveInterval)
            {
                try
                {
                    if (await _channel.SendMessageAsync(BgpKeepaliveMessage.Instance))
                        _diagnostics.OnKeepaliveSent(openConfirm: false);
                }
                catch (IOException ex)
                {
                    _diagnostics.OnKeepaliveSendFailed(ex);
                    Interlocked.CompareExchange(ref _teardownReason, (int)TeardownReason.LocalCease, (int)TeardownReason.None);
                    return;
                }

                lastKeepaliveSentTimestamp = _timeProvider.GetTimestamp();
            }
        }
    }

    private async Task TrySendLatchedNotificationAsync(
        TeardownReason reason, byte errorCode, byte subErrorCode, byte[]? data = null)
    {
        if (Interlocked.CompareExchange(ref _teardownReason, (int)reason, (int)TeardownReason.None) != (int)TeardownReason.None)
            return;

        await SendBestEffortNotificationAsync(errorCode, subErrorCode, data);
    }

    private async Task TrySendEstablishedNotificationAsync(
        TeardownReason reason, byte errorCode, byte subErrorCode, byte[]? data = null)
    {
        if (Interlocked.CompareExchange(ref _teardownReason, (int)reason, (int)TeardownReason.None) != (int)TeardownReason.None)
            return;

        await StopInitialAdvertisementAsync();
        await SendBestEffortNotificationAsync(errorCode, subErrorCode, data);
    }

    private async Task SendBestEffortNotificationAsync(byte errorCode, byte subErrorCode, byte[]? data)
    {
        using var notifyCts = _options.TerminalNotificationTimeout > TimeSpan.Zero
            ? new CancellationTokenSource(_options.TerminalNotificationTimeout, _timeProvider)
            : null;
        try
        {
            var sent = await SendNotificationAsync(errorCode, subErrorCode, data, notifyCts?.Token ?? default);
            if (!sent)
                _channel.FenceOutboundWrites();
        }
        catch
        {
            _channel.FenceOutboundWrites();
            /* best-effort — partial write counts per RFC 4271 §8.1 */
        }
    }

    private async Task<bool> SendNotificationAsync(byte errorCode, byte subErrorCode, byte[]? data, CancellationToken ct)
    {
        var notification = new BgpNotificationMessage
        {
            ErrorCode = errorCode,
            SubErrorCode = subErrorCode,
            Data = data is null ? null : (byte[])data.Clone()
        };
        var sent = await _channel.SendMessageAsync(notification, ct);
        if (sent)
            _diagnostics.OnNotificationSent(errorCode, subErrorCode);
        return sent;
    }

    private async Task StopInitialAdvertisementAsync()
    {
        await CancelSessionCtsAsync();
        _handler.OnBeforeTerminalNotification();
        var dump = Volatile.Read(ref _initialAdvertisementTask);
        if (dump is null || dump.IsCompleted)
            return;
        try { await dump.WaitAsync(_options.StopInitialAdvertisementBudget, _timeProvider); }
        catch (TimeoutException) { }
        catch (OperationCanceledException) { }
        catch { /* initial dump fault observed by RunEstablishedAsync */ }
    }

    private async Task PropagateInitialFaultAsync(Task initialAdvertisement, Task readLoop, Task? keepaliveLoop)
    {
        await CancelSessionCtsAsync();
        try { await AwaitLoopTaskAsync(readLoop, "read"); }
        catch (Exception ex) when (ex is BgpParseException or BgpNotificationException) { }
        if (keepaliveLoop is not null)
        {
            try { await AwaitLoopTaskAsync(keepaliveLoop, "keepalive"); }
            catch (Exception ex) when (ex is BgpParseException or BgpNotificationException) { }
        }
        await initialAdvertisement;
    }

    private async Task AwaitInitialAdvertisementAsync(Task initialAdvertisement)
    {
        if (initialAdvertisement.IsCompleted)
        {
            try { await initialAdvertisement; }
            catch (OperationCanceledException) { }
            catch (Exception ex) { _diagnostics.OnInitialAdvertisementEnded(ex); }
            return;
        }

        try
        {
            await initialAdvertisement.WaitAsync(_options.StopInitialAdvertisementBudget, _timeProvider);
        }
        catch (TimeoutException)
        {
            _ = ObserveFaultAsync(initialAdvertisement, _diagnostics);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _diagnostics.OnInitialAdvertisementEnded(ex); }

        static async Task ObserveFaultAsync(Task task, IBgpSessionDiagnostics diagnostics)
        {
            try { await task; }
            catch (OperationCanceledException) { }
            catch (Exception ex) { diagnostics.OnInitialAdvertisementEnded(ex); }
        }
    }

    private async Task AwaitLoopTaskAsync(Task task, string label)
    {
        try { await task; }
        catch (OperationCanceledException) { }
        catch (BgpParseException) { throw; }
        catch (BgpNotificationException) { throw; }
        catch (Exception ex) { _diagnostics.OnLoopFault(label, ex); }
    }

    private async Task CancelSessionCtsAsync()
    {
        try { await _cts.CancelAsync(); }
        catch (ObjectDisposedException) { }
    }

    private void CancelSessionCtsSync()
    {
        try { _cts.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    private void TransitionTo(BgpFsmState newState)
    {
        var old = _state;
        _diagnostics.OnStateChanged(old, newState);
        _state = newState;
    }

    private static List<IpPrefix> CollectAnnouncementPrefixes(
        IReadOnlyList<IpPrefix> nlri, MpReachCodec.MpReachV4? mpReachV4, MpReachCodec.MpReachV6? mpReachV6)
    {
        var list = new List<IpPrefix>(nlri.Count + (mpReachV4?.Prefixes.Count ?? 0) + (mpReachV6?.Prefixes.Count ?? 0));
        list.AddRange(nlri);
        if (mpReachV4 is { } r4) list.AddRange(r4.Prefixes);
        if (mpReachV6 is { } r6) list.AddRange(r6.Prefixes);
        return list;
    }

    private static List<IpPrefix> CollectExplicitWithdrawals(
        IReadOnlyList<IpPrefix> classic, IReadOnlyList<IpPrefix>? mpV4, IReadOnlyList<IpPrefix>? mpV6)
    {
        var list = new List<IpPrefix>(classic.Count + (mpV4?.Count ?? 0) + (mpV6?.Count ?? 0));
        list.AddRange(classic);
        if (mpV4 is { Count: > 0 }) list.AddRange(mpV4);
        if (mpV6 is { Count: > 0 }) list.AddRange(mpV6);
        return list;
    }
}

/// <summary>
/// Why a session is tearing down. Drives whether the RunAsync finally-block emits a best-effort
/// Cease (RFC 4271 §8.1: exactly one NOTIFICATION per teardown).
/// </summary>
internal enum TeardownReason
{
    /// <summary>No teardown reason latched yet — the finally may send a Cease from Established.</summary>
    None = 0,

    /// <summary>We emitted a Cease or protocol error NOTIFICATION — do not double-send.</summary>
    LocalCease,

    /// <summary>Peer sent a NOTIFICATION — release resources/Idle, do NOT reply (RFC 4271 §6.3/§8.1).</summary>
    RemoteNotification,

    /// <summary>We emitted Hold Timer Expired — do not double-send.</summary>
    HoldTimerExpired,

    /// <summary>Silent close: Graceful-Restart-aware shutdown or session replacement — emit none.</summary>
    SilentClose,

    /// <summary>Underlying TCP connection already closed/faulted — do not attempt to write a Cease.</summary>
    PeerClosed,
}
