using BGPLite.Protocol;
using BGPLite.Protocol.Session;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Standalone tests for <see cref="BgpProtocolSession"/> with zero application dependencies
/// (no <c>BgpConfig</c>, <c>RouteTable</c>, <c>IPeerStore</c>, <c>IRouteAssembler</c>, or
/// <c>ILogger</c>). Exercises strict RFC mode vs route-server policy, iBGP empty AS_PATH,
/// handler-driven session resets, and zero-dependency diagnostics.
/// </summary>
public class BgpProtocolSessionTests
{
    private const uint LocalRouterId = 0x0A000001u;
    private const uint PeerRouterId = 0x0A000002u;

    [Fact]
    public async Task StandaloneSession_Establishes_ExchangesUpdates_AndEmitsDiagnostics()
    {
        using var conn = new ScriptedConnection();
        var diag = new RecordingDiagnostics();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                Diagnostics = diag,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        // Inbound UPDATE delivered directly to handler
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []),
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });
        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);
        Assert.Equal(new IpPrefix(0xC0000200, 24), Assert.Single(handler.ReceivedUpdates[0].ClassicNlri));

        // Outbound announcement via protocol session directly
        var send = await session.SendAnnouncementsAsync(
            0x0A000001,
            null,
            [new BgpOutboundRoute(new IpPrefix(0xC6336400, 24), [], [])]);
        Assert.Equal(1, send.PrefixesSent);
        Assert.Equal(1, session.AdvertisedPrefixCount);

        await session.NotifyCeaseAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(BgpFsmState.Idle, session.State);
        Assert.True(handler.ClosedSummary?.WasEstablished);
        Assert.Contains((BgpFsmState.OpenConfirm, BgpFsmState.Established), diag.Transitions);
        Assert.Contains((BgpFsmState.Established, BgpFsmState.Idle), diag.Transitions);
    }

    [Fact]
    public async Task RfcStrict_IbgpPeer_AcceptsEmptyAsPath()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                Role = BgpSessionRole.Auto,
                ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65001); // Same ASN → Role.Internal (iBGP)
        await WaitUntilAsync(() => session.IsEstablished);
        Assert.Equal(BgpSessionRole.Internal, session.Negotiation!.Role);

        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildPathAttributes(new BgpOutboundPathAttributes
            {
                Origin = BgpOrigin.Igp,
                AsPath = [],
                FourByteAsnSession = true,
                NextHop = 0xC0000201,
                LocalPref = 100
            }),
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });
        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);

        Assert.Empty(handler.ReceivedUpdates[0].Attributes!.AsPath);
        Assert.True(session.IsEstablished);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RfcStrict_UnrecognizedWellKnownAttribute_ResetsSessionWithNotification_3_2()
    {
        using var conn = new ScriptedConnection();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
            });

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        var attrs = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []);
        attrs.Add(new PathAttribute { Flags = BgpConstants.Attribute.FlagTransitive, TypeCode = 99, Data = [0x01] });
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = attrs,
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });

        await run.WaitAsync(TimeSpan.FromSeconds(5));

        var notifications = conn.Sent
            .Select(f => BgpMessageReader.ReadMessage(f))
            .OfType<BgpNotificationMessage>()
            .ToList();
        var notif = Assert.Single(notifications);
        Assert.Equal(BgpConstants.Error.UpdateMessageError, notif.ErrorCode);
        Assert.Equal(BgpConstants.SubError.UnrecognizedWellKnownAttribute, notif.SubErrorCode);
    }

    [Fact]
    public async Task RfcStrict_UnparseableNlri_ResetsSessionWithNotification()
    {
        using var conn = new ScriptedConnection();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
            });

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        // UPDATE with invalid NLRI prefix length 33 (RFC 7606 §3(j) → session reset under RfcStrict).
        var frame = new byte[19 + 5];
        BgpConstants.Marker.CopyTo(frame);
        frame[16] = 0;
        frame[17] = (byte)frame.Length;
        frame[18] = (byte)BgpMessageType.Update;
        frame[23] = 33; // invalid IPv4 prefix length
        conn.EnqueueFrame(frame);

        await run.WaitAsync(TimeSpan.FromSeconds(5));

        var notifications = conn.Sent
            .Select(f => BgpMessageReader.ReadMessage(f))
            .OfType<BgpNotificationMessage>()
            .ToList();
        var notif = Assert.Single(notifications);
        Assert.Equal(BgpConstants.Error.UpdateMessageError, notif.ErrorCode);
        Assert.Equal(BgpConstants.SubError.InvalidNetworkField, notif.SubErrorCode);
    }

    [Fact]
    public async Task HandlerResetAction_SendsRequestedNotificationAndClosesSession()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler
        {
            NextAction = InboundUpdateAction.Reset(
                BgpConstants.Error.Cease, BgpConstants.SubError.CeaseMaxPrefixes, "cap exceeded")
        };
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []),
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });

        await run.WaitAsync(TimeSpan.FromSeconds(5));

        var notif = Assert.Single(conn.Sent.Select(f => BgpMessageReader.ReadMessage(f)).OfType<BgpNotificationMessage>());
        Assert.Equal(BgpConstants.Error.Cease, notif.ErrorCode);
        Assert.Equal(BgpConstants.SubError.CeaseMaxPrefixes, notif.SubErrorCode);
    }

    [Fact]
    public async Task LocalTwoByteOnlyConfig_IntersectsCapabilities_DecodesTwoByteUpdateWithAs4Path()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                Capabilities = new BgpLocalCapabilities(
                    FourOctetAsn: false,
                    MultiprotocolIpv4Unicast: true,
                    MultiprotocolIpv6Unicast: false,
                    RouteRefresh: false),
            },
            handler);

        var run = session.RunAsync();
        conn.EnqueueMessage(new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = 65002,
            HoldTime = 0,
            RouterId = PeerRouterId,
            Capabilities =
            [
                BgpCapabilityInfo.FourOctetAsn(65002),
                BgpCapabilityInfo.RouteRefresh(),
                BgpCapabilityInfo.MultiprotocolIpv6Unicast(),
            ],
        });
        conn.EnqueueMessage(BgpKeepaliveMessage.Instance);
        await WaitUntilAsync(() => session.IsEstablished);

        Assert.False(session.Negotiation!.LocalFourByteAsn);
        Assert.False(session.Negotiation.RemoteRouteRefresh);
        Assert.False(session.Negotiation.RemoteMpIpv6Unicast);

        // Peer obeys RFC 6793 §4.1 and encodes UPDATE for a 2-byte session (AS_PATH 2-octet + AS4_PATH).
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildPathAttributes(new BgpOutboundPathAttributes
            {
                Origin = BgpOrigin.Igp,
                AsPath = [65002u, 200000u],
                FourByteAsnSession = false,
                NextHop = 0xC0000201
            }),
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });
        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);
        Assert.Equal([65002u, 200000u], handler.ReceivedUpdates[0].Attributes!.AsPath);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RfcStrict_UnsupportedMpAddressFamily_DiscardsFrameAndKeepsSessionUp()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        // MP_REACH_NLRI for AFI=3/SAFI=1 (unnegotiated/unsupported family, RFC 4760 §8)
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes =
            [
                new PathAttribute
                {
                    Flags = BgpConstants.Attribute.FlagOptional,
                    TypeCode = MpReachCodec.MpReachNlriType,
                    Data = [0x00, 0x03, 0x01, 0x04, 0xC0, 0x00, 0x02, 0x01, 0x00]
                }
            ]
        });

        // Follow with a valid UPDATE to prove the session stayed Established under RfcStrict.
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []),
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });
        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);
        Assert.True(session.IsEstablished);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ErrorPolicyOnly_WithoutExplicitValidationOptions_DerivesMatchingValidationRules()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        var keepAliveWellKnownPolicy = BgpProtocolErrorPolicy.Create(error =>
            error.Kind == BgpProtocolErrorKind.UnrecognizedWellKnownAttribute
                ? BgpProtocolErrorAction.TreatAsWithdraw
                : error.RfcRecommendedAction);
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
                ErrorPolicy = keepAliveWellKnownPolicy,
                ValidationOptions = null, // must be derived from ErrorPolicy!
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        // Unrecognized well-known attribute → RouteServerErrorPolicy keeps session up via treat-as-withdraw.
        var attrs = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []);
        attrs.Add(new PathAttribute { Flags = BgpConstants.Attribute.FlagTransitive, TypeCode = 99, Data = [0x01] });
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = attrs,
            Nlri = [new IpPrefix(0xC0000200, 24)]
        });

        conn.EnqueueMessage(new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []),
            Nlri = [new IpPrefix(0xC6336400, 24)]
        });
        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);
        Assert.True(session.IsEstablished);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task InboundUpdate_MixedClassicNlriAndInvalidMpReachV4NextHop_TreatsEntireUpdateAsWithdraw()
    {
        // RFC 7606 §2: treat-as-withdraw applies to the ENTIRE UPDATE message — classic NLRI in the
        // same message MUST NOT be installed when MP_REACH AFI=1 carries an invalid next hop.
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        var classicPrefix = new IpPrefix(0xC0000200, 24);
        var mpV4Prefix = new IpPrefix(0xC6336400, 24);
        var withdrawnClassic = new IpPrefix(0x0A000000, 8);

        var attrs = UpdateCodec.BuildUpdateAttributes(65002, true, 0xC0000201, []);
        attrs.Add(AttributeHelper.WriteMpReachNlriV4(0x7F000001u, [mpV4Prefix])); // loopback next hop → invalid!
        conn.EnqueueMessage(new BgpUpdateMessage
        {
            WithdrawnRoutes = [withdrawnClassic],
            PathAttributes = attrs,
            Nlri = [classicPrefix],
        });

        await WaitUntilAsync(() => handler.TreatAsWithdraws.Count == 1);
        Assert.Empty(handler.ReceivedUpdates);
        var (withdrawnAnnounced, explicitWithdrawals, err) = handler.TreatAsWithdraws[0];
        Assert.Contains(classicPrefix, withdrawnAnnounced);
        Assert.Contains(mpV4Prefix, withdrawnAnnounced);
        Assert.Contains(withdrawnClassic, explicitWithdrawals);
        Assert.Equal(BgpConstants.SubError.InvalidNextHopAttribute, err.SubErrorCode);
        Assert.True(session.IsEstablished);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task InboundUpdate_NonGlobalIpv6NextHop_SurfacesExcludedPrefixesForImplicitWithdrawal()
    {
        using var conn = new ScriptedConnection();
        var handler = new RecordingHandler();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            },
            handler);

        var run = session.RunAsync();
        EnqueueHandshake(conn, remoteAsn: 65002);
        await WaitUntilAsync(() => session.IsEstablished);

        var v6Prefix = new IpPrefix(System.Net.IPAddress.Parse("2001:db8::"), 32);
        var linkLocalNh = BgpConstants.ToUInt128(System.Net.IPAddress.Parse("fe80::1"));
        var attrs = UpdateCodec.WithMpReachV6Attribute(
            UpdateCodec.BuildV6UpdateAttributes(65002, true, []),
            linkLocalNh,
            [v6Prefix]);
        conn.EnqueueMessage(new BgpUpdateMessage { PathAttributes = attrs });

        await WaitUntilAsync(() => handler.ReceivedUpdates.Count == 1);
        var received = handler.ReceivedUpdates[0];
        Assert.Null(received.MpReachV6);
        Assert.NotNull(received.ExcludedPrefixes);
        Assert.Equal([v6Prefix], received.ExcludedPrefixes);

        session.MarkSilentClose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task MalformedUpdate_InConnectState_EmitsFsmError5_0()
    {
        using var conn = new ScriptedConnection();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            });

        // Malformed UPDATE body (withdrawn_len=0x000A exceeds 2-byte body) sent before OPEN.
        var badUpdate = BuildRawFrame(BgpMessageType.Update, [0x00, 0x0A]);
        conn.EnqueueFrame(badUpdate);

        await session.RunAsync().WaitAsync(TimeSpan.FromSeconds(5));

        var notif = conn.Sent
            .Select(f => BgpMessageReader.ReadMessage(f))
            .OfType<BgpNotificationMessage>()
            .Single();
        Assert.Equal(BgpConstants.Error.FiniteStateMachineError, notif.ErrorCode);
        Assert.Equal(BgpConstants.SubError.Unspecific, notif.SubErrorCode);
    }

    [Fact]
    public async Task MalformedUpdate_InOpenConfirmState_EmitsFsmError5_0()
    {
        using var conn = new ScriptedConnection();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            });

        conn.EnqueueMessage(new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = 65002,
            HoldTime = 0,
            RouterId = PeerRouterId,
            Capabilities = [BgpCapabilityInfo.FourOctetAsn(65002)],
        });
        // Malformed UPDATE sent instead of KEEPALIVE in OpenConfirm.
        conn.EnqueueFrame(BuildRawFrame(BgpMessageType.Update, [0x00, 0x0A]));

        await session.RunAsync().WaitAsync(TimeSpan.FromSeconds(5));

        var notif = conn.Sent
            .Select(f => BgpMessageReader.ReadMessage(f))
            .OfType<BgpNotificationMessage>()
            .Single();
        Assert.Equal(BgpConstants.Error.FiniteStateMachineError, notif.ErrorCode);
        Assert.Equal(BgpConstants.SubError.Unspecific, notif.SubErrorCode);
    }

    [Fact]
    public async Task RunAsync_CalledTwice_ThrowsInvalidOperationException()
    {
        using var conn = new ScriptedConnection();
        using var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            });

        conn.Dispose();
        await session.RunAsync().WaitAsync(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<InvalidOperationException>(() => session.RunAsync());
    }

    [Fact]
    public async Task RunAsync_AfterDispose_ThrowsObjectDisposedException()
    {
        using var conn = new ScriptedConnection();
        var session = new BgpProtocolSession(
            conn,
            new BgpSessionOptions
            {
                LocalAsn = 65001,
                LocalRouterId = LocalRouterId,
                HoldTimeSeconds = 0,
            });

        session.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.RunAsync());
    }

    private static byte[] BuildRawFrame(BgpMessageType type, byte[] payload)
    {
        var frame = new byte[BgpConstants.MessageHeaderSize + payload.Length];
        BgpConstants.Marker.CopyTo(frame.AsSpan(0, BgpConstants.MarkerSize));
        frame[16] = (byte)(frame.Length >> 8);
        frame[17] = (byte)frame.Length;
        frame[18] = (byte)type;
        payload.CopyTo(frame, BgpConstants.MessageHeaderSize);
        return frame;
    }

    private static void EnqueueHandshake(ScriptedConnection conn, uint remoteAsn)
    {
        conn.EnqueueMessage(new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = (ushort)remoteAsn,
            HoldTime = 0,
            RouterId = PeerRouterId,
            Capabilities = [BgpCapabilityInfo.FourOctetAsn(remoteAsn)],
        });
        conn.EnqueueMessage(BgpKeepaliveMessage.Instance);
    }

    private static async Task WaitUntilAsync(Func<bool> predicate)
    {
        for (var i = 0; i < 200 && !predicate(); i++)
            await Task.Delay(10);
        Assert.True(predicate(), "Timed out waiting for session condition.");
    }

    private sealed class RecordingHandler : IBgpSessionHandler
    {
        public List<BgpInboundUpdate> ReceivedUpdates { get; } = [];
        public List<(IReadOnlyList<IpPrefix> Announced, IReadOnlyList<IpPrefix> Explicit, BgpNotificationException Error)> TreatAsWithdraws { get; } = [];
        public InboundUpdateAction NextAction { get; set; } = InboundUpdateAction.Continue;
        public BgpTeardownSummary? ClosedSummary { get; private set; }

        public ValueTask<InboundUpdateAction> OnUpdateReceivedAsync(
            BgpSessionContext context, BgpInboundUpdate update, CancellationToken cancellationToken)
        {
            ReceivedUpdates.Add(update);
            return ValueTask.FromResult(NextAction);
        }

        public ValueTask OnTreatAsWithdrawAsync(
            BgpSessionContext context,
            IReadOnlyList<IpPrefix> treatAsWithdrawnPrefixes,
            IReadOnlyList<IpPrefix> explicitWithdrawals,
            BgpNotificationException error,
            CancellationToken cancellationToken)
        {
            TreatAsWithdraws.Add((treatAsWithdrawnPrefixes, explicitWithdrawals, error));
            return ValueTask.CompletedTask;
        }

        public Task OnClosedAsync(BgpSessionContext context, BgpTeardownSummary summary)
        {
            ClosedSummary = summary;
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingDiagnostics : IBgpSessionDiagnostics
    {
        public List<(BgpFsmState Old, BgpFsmState New)> Transitions { get; } = [];
        public void OnStateChanged(BgpFsmState oldState, BgpFsmState newState) => Transitions.Add((oldState, newState));
    }
}
