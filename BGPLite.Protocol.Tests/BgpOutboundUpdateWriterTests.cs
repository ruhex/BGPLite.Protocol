using System.Net;
using BGPLite.Protocol;
using BGPLite.Protocol.Session;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Direct unit tests for <see cref="BgpOutboundUpdateWriter"/>: dual-stack v4/v6 splitting,
/// MP-IPv6 negotiation &amp; next-hop gating, 100-NLRI batching, community partitioning, 4096-byte
/// oversize pre-validation, wire-mirror withdrawals, and End-of-RIB markers.
/// </summary>
public class BgpOutboundUpdateWriterTests
{
    private static readonly UInt128 GlobalV6NextHop = BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::1"));

    [Fact]
    public async Task SendAndWithdraw_DualStack_EmitsClassicV4AndMpV6FramesAndMirrorsExactCount()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        var routes = new[]
        {
            new BgpOutboundRoute(new IpPrefix(0xC0000200, 24), [CommunityCodec.Parse("65001:10")], []),
            new BgpOutboundRoute(new IpPrefix(0xC6336400, 24), [CommunityCodec.Parse("65001:20")], []),
            new BgpOutboundRoute(new IpPrefix(BgpConstants.ToUInt128(IPAddress.Parse("2001:db8:1::")), 48, isIpv4: false), [CommunityCodec.Parse("65001:30")], []),
        };

        var callbacks = 0;
        var send = await writer.SendAnnouncementsAsync(
            localAsn: 65001,
            localFourByteAsn: true,
            nextHopV4: 0x0A000001,
            nextHopV6: GlobalV6NextHop,
            peerMpIpv6Unicast: true,
            routes: routes,
            onUpdateSent: () => callbacks++);

        Assert.Equal(3, send.PrefixesSent);
        Assert.Equal(3, send.UpdatesSent);
        Assert.Equal(3, callbacks);
        Assert.Equal(0, send.SuppressedV6Count);
        Assert.Equal(Ipv6SuppressionReason.None, send.V6SuppressionReason);
        Assert.Empty(send.OversizeDrops);
        Assert.Equal(3, writer.AdvertisedPrefixCount);

        var parsed = conn.Sent.Select(f => Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(f))).ToList();
        Assert.Equal(2, parsed.Count(u => u.Nlri.Count == 1 && u.MpReachV6 is null));
        var v6Announce = Assert.Single(parsed, u => u.MpReachV6 is not null);
        Assert.Empty(v6Announce.Nlri);
        Assert.Single(v6Announce.MpReachV6!.Value.Prefixes);

        var withdrawn = await writer.WithdrawAllAsync(() => callbacks++);
        Assert.Equal(3, withdrawn.PrefixesWithdrawn);
        Assert.Equal(2, withdrawn.UpdatesSent); // 1 classic v4 + 1 MP_UNREACH v6
        Assert.Equal(0, writer.AdvertisedPrefixCount);

        var withdrawFrames = conn.Sent.Skip(3).Select(f => Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(f))).ToList();
        Assert.Equal(2, withdrawFrames[0].WithdrawnRoutes.Count);
        Assert.Single(withdrawFrames[1].MpUnreachV6!);
    }

    [Theory]
    [InlineData(false, true, Ipv6SuppressionReason.NotNegotiated)]
    [InlineData(true, false, Ipv6SuppressionReason.MissingNextHop)]
    public async Task SendAnnouncements_SuppressesV6WhenGateNotMet(
        bool peerMpV6, bool hasNextHopV6, Ipv6SuppressionReason expectedReason)
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        var routes = new[]
        {
            new BgpOutboundRoute(new IpPrefix(0xC0000200, 24), [], []),
            new BgpOutboundRoute(new IpPrefix(BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::")), 32, isIpv4: false), [], []),
        };

        var result = await writer.SendAnnouncementsAsync(
            65001, true, 0x0A000001, hasNextHopV6 ? GlobalV6NextHop : null, peerMpV6, routes);

        Assert.Equal(1, result.PrefixesSent);
        Assert.Equal(1, result.SuppressedV6Count);
        Assert.Equal(expectedReason, result.V6SuppressionReason);
        Assert.Equal(1, writer.AdvertisedPrefixCount);
    }

    [Fact]
    public async Task SendAnnouncements_OversizeCommunityGroup_DropsOnlyOversizeGroup()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        // 1100 communities = 4400 bytes > 4096-byte BGP max frame size (unsplittable).
        var hugeCommunities = Enumerable.Range(1, 1100).Select(i => (65001u << 16) | (uint)i).ToArray();
        var routes = new[]
        {
            new BgpOutboundRoute(new IpPrefix(0xC0000200, 24), hugeCommunities, []),
            new BgpOutboundRoute(new IpPrefix(0xC6336400, 24), [CommunityCodec.Parse("65001:1")], []),
        };

        var result = await writer.SendAnnouncementsAsync(65001, true, 0x0A000001, null, false, routes);

        Assert.Equal(1, result.PrefixesSent);
        Assert.Equal(1, result.UpdatesSent);
        var drop = Assert.Single(result.OversizeDrops);
        Assert.True(drop.FrameSize > BgpConstants.MaxMessageSize);
        Assert.Equal(1, drop.PrefixCount);
        Assert.Equal(1, writer.AdvertisedPrefixCount);
    }

    [Fact]
    public async Task SendEndOfRib_EmitsV4OnlyOrDualStackMarkers()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        Assert.Equal(1, await writer.SendEndOfRibAsync(peerMpIpv6Unicast: false));
        Assert.Equal(2, await writer.SendEndOfRibAsync(peerMpIpv6Unicast: true));
        Assert.Equal(3, conn.Sent.Count);

        var last = Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(conn.Sent[2]));
        Assert.NotNull(last.MpUnreachV6);
        Assert.Empty(last.MpUnreachV6!);
    }

    [Fact]
    public async Task WithdrawAndEndOfRib_AfterTerminalNotification_DoNotSendOrInvokeCallbacks()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        await writer.SendAnnouncementsAsync(
            65001, true, 0x0A000001, null, false,
            [new BgpOutboundRoute(new IpPrefix(0xC0000200, 24), [], [])]);
        Assert.Equal(1, writer.AdvertisedPrefixCount);

        await channel.SendMessageAsync(new BgpNotificationMessage
        {
            ErrorCode = BgpConstants.Error.Cease,
            SubErrorCode = BgpConstants.SubError.CeaseAdministrativeReset
        });

        var callbacks = 0;
        var withdrawn = await writer.WithdrawAllAsync(() => callbacks++);
        Assert.Equal(0, withdrawn.PrefixesWithdrawn);
        Assert.Equal(0, withdrawn.UpdatesSent);
        Assert.Equal(1, writer.AdvertisedPrefixCount); // nothing reached the wire, mirror stays intact

        var eor = await writer.SendEndOfRibAsync(peerMpIpv6Unicast: true, () => callbacks++);
        Assert.Equal(0, eor);
        Assert.Equal(0, callbacks);
    }

    [Fact]
    public async Task SendAnnouncements_CancelledMidLoop_DoesNotFlushPartialTailBatch()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        using var cts = new CancellationTokenSource();
        var routes = Enumerable.Range(0, 150)
            .Select(i => new BgpOutboundRoute(new IpPrefix((uint)(0x0A000000 + (i << 8)), 24), [], []))
            .ToArray();

        // Cancel right after the first 100-prefix batch is sent so the remaining 50 must not flush.
        var result = await writer.SendAnnouncementsAsync(
            65001, true, 0x0A000001, null, false, routes, cts.Token, () => cts.Cancel());

        Assert.Equal(100, result.PrefixesSent);
        Assert.Equal(1, result.UpdatesSent);
        Assert.Equal(100, writer.AdvertisedPrefixCount);
    }

    [Fact]
    public async Task SendAnnouncements_SequentialCalls_KeepCumulativeAdvertisedPrefixCount()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        await writer.SendAnnouncementsAsync(
            65001, true, 0x0A000001, null, false,
            [new BgpOutboundRoute(new IpPrefix(0xC0000200, 24), [], [])]);
        await writer.SendAnnouncementsAsync(
            65001, true, 0x0A000001, null, false,
            [new BgpOutboundRoute(new IpPrefix(0xC6336400, 24), [], [])]);

        Assert.Equal(2, writer.AdvertisedPrefixCount);
    }

    [Fact]
    public async Task ReconcileAnnouncements_EmitsMinimalIncrementalDiff_AndZeroTrafficWhenUnchanged()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        var pKeep = new IpPrefix(0xC0000200, 24);
        var pDrop = new IpPrefix(0xC6336400, 24);
        var pMutate = new IpPrefix(0xCB007100, 24);
        var pAdd = new IpPrefix(0x0A000100, 24);
        var pV6Drop = new IpPrefix(BgpConstants.ToUInt128(IPAddress.Parse("2001:db8:1::")), 48, isIpv4: false);

        var comm1 = CommunityCodec.Parse("65001:10");
        var comm2 = CommunityCodec.Parse("65001:20");

        var initial = new[]
        {
            new BgpOutboundRoute(pKeep, [comm1], []),
            new BgpOutboundRoute(pDrop, [comm1], []),
            new BgpOutboundRoute(pMutate, [comm1], []),
            new BgpOutboundRoute(pV6Drop, [comm1], []),
        };

        await writer.SendAnnouncementsAsync(65001, true, 0x0A000001, GlobalV6NextHop, true, initial);
        Assert.Equal(4, writer.AdvertisedPrefixCount);
        var framesAfterInitial = conn.Sent.Count;

        // 1. Reconcile against identical set -> zero wire traffic.
        var noop = await writer.ReconcileAnnouncementsAsync(65001, true, 0x0A000001, GlobalV6NextHop, true, initial);
        Assert.Equal(0, noop.Withdrawn.PrefixesWithdrawn);
        Assert.Equal(0, noop.Announced.PrefixesSent);
        Assert.Equal(framesAfterInitial, conn.Sent.Count);

        // 2. Drop pDrop + pV6Drop, change community on pMutate, add pAdd, keep pKeep untouched.
        var next = new[]
        {
            new BgpOutboundRoute(pKeep, [comm1], []),
            new BgpOutboundRoute(pMutate, [comm2], []),
            new BgpOutboundRoute(pAdd, [comm2], []),
        };

        var diff = await writer.ReconcileAnnouncementsAsync(65001, true, 0x0A000001, GlobalV6NextHop, true, next);
        Assert.Equal(2, diff.Withdrawn.PrefixesWithdrawn); // pDrop + pV6Drop
        Assert.Equal(2, diff.Announced.PrefixesSent);      // pMutate (community changed) + pAdd
        Assert.Equal(3, writer.AdvertisedPrefixCount);

        var diffUpdates = conn.Sent.Skip(framesAfterInitial)
            .Select(f => Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(f)))
            .ToList();

        // pKeep must NOT appear in any withdrawal or re-announcement!
        Assert.DoesNotContain(diffUpdates, u => u.WithdrawnRoutes.Contains(pKeep) || u.Nlri.Contains(pKeep));
        // pMutate must be implicitly replaced (announced, NOT withdrawn).
        Assert.DoesNotContain(diffUpdates, u => u.WithdrawnRoutes.Contains(pMutate));
        Assert.Contains(diffUpdates, u => u.Nlri.Contains(pMutate) && u.Nlri.Contains(pAdd));
        // pDrop withdrawn via classic v4, pV6Drop withdrawn via MP_UNREACH v6.
        Assert.Contains(diffUpdates, u => u.WithdrawnRoutes.SequenceEqual([pDrop]));
        Assert.Contains(diffUpdates, u => u.MpUnreachV6 is { Count: 1 } && u.MpUnreachV6[0] == pV6Drop);

        // 3. forceReadvertiseAll (RFC 2918 ROUTE-REFRESH) re-announces all 3 without withdrawing them.
        var beforeFull = conn.Sent.Count;
        var full = await writer.ReconcileAnnouncementsAsync(
            65001, true, 0x0A000001, GlobalV6NextHop, true, next, forceReadvertiseAll: true);
        Assert.Equal(0, full.Withdrawn.PrefixesWithdrawn);
        Assert.Equal(3, full.Announced.PrefixesSent);
        Assert.True(conn.Sent.Count > beforeFull);
    }

    [Fact]
    public async Task WithdrawPrefixes_IgnoresUnadvertisedAndDeduplicatesInput()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        var p1 = new IpPrefix(0xC0000200, 24);
        var pUnknown = new IpPrefix(0xC6336400, 24);
        await writer.SendAnnouncementsAsync(65001, true, 0x0A000001, null, false, [new BgpOutboundRoute(p1, [], [])]);

        var withdrawn = await writer.WithdrawPrefixesAsync([pUnknown, p1, p1]);
        Assert.Equal(1, withdrawn.PrefixesWithdrawn);
        Assert.Equal(1, withdrawn.UpdatesSent);
        Assert.Equal(0, writer.AdvertisedPrefixCount);
    }
}
