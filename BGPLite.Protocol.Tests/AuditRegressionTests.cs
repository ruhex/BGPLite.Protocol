using System.Net;
using BGPLite.Protocol;
using BGPLite.Protocol.Session;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Regression tests covering protocol-layer correctness and hardening fixes from the deep audit.
/// </summary>
public class AuditRegressionTests
{
    private const uint LocalRouterId = 0x0A000001u;
    private const uint PeerRouterId = 0x0A000002u;

    [Fact]
    public void OpenNegotiator_Validate_AsTransWithoutCap65_RejectsWithBadPeerAs()
    {
        var open = new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = (ushort)BgpConstants.AsPath.AsTrans,
            HoldTime = 180,
            RouterId = PeerRouterId,
            Capabilities = []
        };

        var ex = Assert.Throws<BgpNotificationException>(() =>
            OpenNegotiator.Validate(open, expectedRemoteAsn: null, localRouterId: LocalRouterId, localHoldTime: 180));

        Assert.Equal(BgpConstants.Error.OpenMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.BadPeerAs, ex.SubErrorCode);
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(0x7F000001u)]
    [InlineData(0xE0000001u)]
    [InlineData(0xFFFFFFFFu)]
    public void OpenNegotiator_BuildLocalOpen_InvalidRouterId_Throws(uint badRouterId)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OpenNegotiator.BuildLocalOpen(65001, badRouterId, 180));
    }

    [Fact]
    public void CapabilityHelper_EnforcesExactRfcLengths()
    {
        var malformedOpen = new BgpOpenMessage
        {
            Capabilities =
            [
                new BgpCapabilityInfo { Code = BgpConstants.Capability.FourOctetAsn, Data = [0, 0, 0xFD, 0xE9, 0xFF] },
                new BgpCapabilityInfo { Code = BgpConstants.Capability.Multiprotocol, Data = [0, 1, 0, 1, 0xFF] },
                new BgpCapabilityInfo { Code = BgpConstants.Capability.Multiprotocol, Data = [0, 2, 0, 1, 0xFF] },
                new BgpCapabilityInfo { Code = BgpConstants.Capability.RouteRefresh, Data = [0x01] }
            ]
        };

        Assert.Null(CapabilityHelper.GetRemoteAsn(malformedOpen));
        Assert.False(CapabilityHelper.SupportsMultiprotocolIpv4Unicast(malformedOpen));
        Assert.False(CapabilityHelper.SupportsMultiprotocolIpv6Unicast(malformedOpen));
        Assert.False(CapabilityHelper.SupportsRouteRefresh(malformedOpen));
    }

    [Theory]
    [InlineData("fe80::1%eth0/64")]
    [InlineData("2001:db8::1%1/64")]
    [InlineData(" 2001:db8::/32")]
    [InlineData("2001:db8::/32 ")]
    [InlineData(" 10.0.0.0/24")]
    public void PrefixCidr_TryParse_RejectsScopeIdAndWhitespace(string input)
    {
        Assert.False(PrefixCidr.TryParse(input, out _));
        Assert.False(PrefixCidr.TryParse(input.AsSpan(), out _));
    }

    [Fact]
    public async Task OutboundWriter_SplitsLargeCommunityV6GroupInsteadOfDropping100Prefixes()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        // 700 communities = 2800 bytes. 100 IPv6 /128s = 1700 bytes → 4500+ bytes if stuffed into
        // one frame, which previously dropped all 100 prefixes. Dynamic splitting must deliver all 100.
        var manyCommunities = Enumerable.Range(1, 700).Select(i => (65001u << 16) | (uint)i).ToArray();
        var nextHop6 = BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::1"));
        var baseAddr = BgpConstants.ToUInt128(IPAddress.Parse("2001:db8:1::"));
        var routes = Enumerable.Range(0, 100)
            .Select(i => new BgpOutboundRoute(new IpPrefix(baseAddr + (uint)i, 128, isIpv4: false), manyCommunities, []))
            .ToArray();

        var result = await writer.SendAnnouncementsAsync(65001, true, 0x0A000001, nextHop6, true, routes);

        Assert.Equal(100, result.PrefixesSent);
        Assert.Empty(result.OversizeDrops);
        Assert.True(result.UpdatesSent >= 2);
        Assert.Equal(100, writer.AdvertisedPrefixCount);
    }

    [Fact]
    public async Task OutboundWriter_GroupsInterleavedCommunitiesBeforeBatching()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);

        var c1 = new[] { CommunityCodec.Parse("65001:1") };
        var c2 = new[] { CommunityCodec.Parse("65001:2") };
        var routes = Enumerable.Range(0, 200)
            .Select(i => new BgpOutboundRoute(
                new IpPrefix((uint)(0x0A000000 + (i << 8)), 24),
                i % 2 == 0 ? c1 : c2,
                []))
            .ToArray();

        var result = await writer.SendAnnouncementsAsync(65001, true, 0x0A000001, null, false, routes);

        Assert.Equal(200, result.PrefixesSent);
        Assert.Equal(2, result.UpdatesSent); // 1 batch of 100 for c1 + 1 batch of 100 for c2 (was 4!)
    }

    [Fact]
    public void MessageWriter_WriteUpdate_ReservedFlagOnSecondAttr_LeavesBufferUntouched()
    {
        var update = new BgpUpdateMessage
        {
            PathAttributes =
            [
                AttributeHelper.WriteOrigin(BgpOrigin.Igp),
                new PathAttribute { Flags = 0x48, TypeCode = 2, Data = [2, 1, 0, 0, 0xFD, 0xE9] } // reserved bit 0x08
            ],
            Nlri = [new IpPrefix(0x0A000000, 8)]
        };

        var buf = new byte[256];
        Array.Fill(buf, (byte)0xAA);

        Assert.Throws<ArgumentOutOfRangeException>(() => BgpMessageWriter.WriteMessage(update, buf));
        Assert.All(buf, b => Assert.Equal((byte)0xAA, b));
    }

    [Fact]
    public void MessageReader_ParseUpdate_UnsupportedMpReach_DoesNotMaskTruncatedMpUnreachReset()
    {
        var update = new BgpUpdateMessage
        {
            PathAttributes =
            [
                new PathAttribute
                {
                    Flags = BgpConstants.Attribute.FlagOptional,
                    TypeCode = MpReachCodec.MpReachNlriType,
                    Data = [0x00, 0x03, 0x01, 0x04, 0xC0, 0x00, 0x02, 0x01, 0x00] // unsupported AFI=3
                },
                new PathAttribute
                {
                    Flags = BgpConstants.Attribute.FlagOptional,
                    TypeCode = MpReachCodec.MpUnreachNlriType,
                    Data = [0x00] // truncated < 3 bytes -> mandatory session reset!
                }
            ]
        };

        var buf = new byte[BgpMessageWriter.GetBufferSize(update)];
        BgpMessageWriter.WriteMessage(update, buf);

        var ex = Assert.Throws<BgpParseException>(() => BgpMessageReader.ReadMessage(buf));
        Assert.True(ex.SessionResetRequired);
    }

    [Fact]
    public async Task FrameChannel_AfterBeginDispose_RejectsUncontendedSendImmediately()
    {
        using var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);

        channel.BeginDispose();
        var sent = await channel.SendMessageAsync(BgpKeepaliveMessage.Instance);

        Assert.False(sent);
        Assert.Empty(conn.Sent);
    }

    [Fact]
    public void ValidationOptions_Default_IsRfcStrict()
    {
        Assert.Equal(BgpUpdateValidationOptions.RfcStrict(), BgpUpdateValidationOptions.Default);
    }

    [Fact]
    public async Task ProtocolSession_PeerEofInEstablished_DoesNotWriteCeaseNotification()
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

        var run = session.RunAsync();
        conn.EnqueueMessage(new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = 65002,
            HoldTime = 0,
            RouterId = PeerRouterId,
            Capabilities = [BgpCapabilityInfo.FourOctetAsn(65002)],
        });
        conn.EnqueueMessage(BgpKeepaliveMessage.Instance);

        for (var i = 0; i < 200 && !session.IsEstablished; i++)
            await Task.Delay(10);
        Assert.True(session.IsEstablished);

        conn.Dispose();
        await run.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(BgpFsmState.Idle, session.State);
        Assert.DoesNotContain(conn.Sent.Select(f => BgpMessageReader.ReadMessage(f)), m => m is BgpNotificationMessage);
    }

    [Fact]
    public async Task OutboundUpdateWriter_ReclaimsInternedStatesOnReplaceAndWithdraw()
    {
        var conn = new ScriptedConnection();
        using var channel = new BgpFrameChannel(conn);
        var writer = new BgpOutboundUpdateWriter(channel);
        var prefix = new IpPrefix(0x0A000000u, 8, isIpv4: true);

        for (uint c = 1; c <= 20; c++)
        {
            await writer.ReconcileAnnouncementsAsync(
                65001, true, LocalRouterId, null, false,
                [new BgpOutboundRoute(prefix, [c], [])],
                forceReadvertiseAll: false,
                CancellationToken.None);
            Assert.Equal(1, writer.InternedStateCount);
        }

        await writer.WithdrawAllAsync();
        Assert.Equal(0, writer.AdvertisedPrefixCount);
        Assert.Equal(0, writer.InternedStateCount);
    }
}
