using BGPLite.Protocol;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Direct unit tests for the pure <see cref="OpenNegotiator.Validate(BgpOpenMessage, uint?, uint, int)"/>
/// extraction. Every OPEN-validation branch is exercised without standing up a BgpSession
/// over a live socket — mirroring how the RFC-6793 tests exercise MergeAsPathWithAs4Path.
/// <para>
/// The <c>Negotiate</c> helper defaults <c>localHoldTime</c> to <c>180</c> (the <c>BgpConfig</c>
/// default), so the legacy tests where the peer also proposes 180 keep their original semantics.
/// The hold-time-negotiation tests pass an explicit <c>localHoldTime</c> to exercise the
/// <c>min(local, peer)</c> rule.
/// </para>
/// </summary>
public class OpenNegotiatorTests
{
    private const uint LocalRouterId = 0x0A000001u; // 10.0.0.1
    private const uint PeerRouterId = 0x0A000002u;  // 10.0.0.2
    private const uint AsnFourOctet = 200000u;      // > 16 bits → exercises the 4-octet capability
    private const int DefaultLocalHoldTime = 180;    // matches BgpConfig.HoldTime default

    private static BgpOpenMessage Open(
        ushort holdTime = 180,
        uint routerId = PeerRouterId,
        List<BgpCapabilityInfo>? capabilities = null,
        byte version = BgpConstants.BgpVersion,
        ushort asn = 65002) =>
        new()
        {
            Version = version,
            Asn = asn,
            HoldTime = holdTime,
            RouterId = routerId,
            Capabilities = capabilities ?? [BgpCapabilityInfo.FourOctetAsn(AsnFourOctet)]
        };

    /// <summary>Shorthand for the 4-arg ValidateOpen with the default local hold time (180s).</summary>
    private static OpenNegotiation Negotiate(
        BgpOpenMessage open, uint? expectedRemoteAsn = AsnFourOctet, int localHoldTime = DefaultLocalHoldTime) =>
        OpenNegotiator.Validate(open, expectedRemoteAsn, LocalRouterId, localHoldTime);

    [Fact]
    public void ValidOpen_NegotiatesFourByteAsn_RouteRefresh_KeepAlive()
    {
        var open = Open(capabilities:
        [
            BgpCapabilityInfo.FourOctetAsn(AsnFourOctet),
            new() { Code = BgpConstants.Capability.RouteRefresh }
        ]);

        var n = Negotiate(open, expectedRemoteAsn: AsnFourOctet);

        Assert.Equal(AsnFourOctet, n.RemoteAsn);
        Assert.True(n.RemoteFourByteAsn);
        Assert.True(n.LocalFourByteAsn); // RFC 6793 §6 — AS_PATH encoding follows negotiated capability
        Assert.True(n.RemoteRouteRefresh);
        Assert.Equal(180, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.FromSeconds(60), n.KeepAliveInterval); // max(180/3, 1) = 60
    }

    [Fact]
    public void TwoByteAsn_NegotiatesFourByteFalse()
    {
        var open = Open(asn: 65002, capabilities: []); // no 4-octet capability, no route refresh

        var n = Negotiate(open, expectedRemoteAsn: 65002);

        Assert.Equal(65002u, n.RemoteAsn);
        Assert.False(n.RemoteFourByteAsn);
        Assert.False(n.LocalFourByteAsn);
        Assert.False(n.RemoteRouteRefresh);
    }

    [Fact]
    public void HoldTime_Zero_Accepted_WithZeroKeepAlive()
    {
        var n = Negotiate(Open(holdTime: 0));

        Assert.Equal(0, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.Zero, n.KeepAliveInterval);
    }

    [Fact]
    public void HoldTime_Three_Accepted_KeepAliveClampedToOne()
    {
        var n = Negotiate(Open(holdTime: 3));

        Assert.Equal(TimeSpan.FromSeconds(1), n.KeepAliveInterval); // max(3/3, 1) = 1
    }

    [Fact]
    public void UnsupportedVersion_Throws()
    {
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(version: 3)));

        Assert.Equal(BgpConstants.Error.OpenMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.UnsupportedVersion, ex.SubErrorCode);
        // RFC 4271 §6.2: the Data field carries a 2-octet version hint. BGPLite supports
        // only v4, so a bid of 3 hits the "smallest locally-supported" branch → 4.
        Assert.Equal([(byte)0, (byte)4], ex.NotificationData);
    }

    [Fact]
    public void UnsupportedVersion_BidAboveSupported_DataFieldStillFour()
    {
        // A bid ABOVE 4 hits the "largest locally-supported less than the bid" branch, which
        // also resolves to 4 — one constant is correct for both §6.2 branches.
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(version: 5)));

        Assert.Equal(BgpConstants.SubError.UnsupportedVersion, ex.SubErrorCode);
        Assert.Equal([(byte)0, (byte)4], ex.NotificationData);
    }

    [Fact]
    public void MalformedFourOctetAsnCapability_Throws()
    {
        var open = Open(capabilities:
        [
            new() { Code = BgpConstants.Capability.FourOctetAsn, Data = [0x01, 0x02, 0x03] } // 3 bytes, not 4
        ]);

        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(open, expectedRemoteAsn: null));

        Assert.Equal(BgpConstants.Error.OpenMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.UnsupportedCapability, ex.SubErrorCode);
        Assert.NotNull(ex.NotificationData); // carries the malformed capability TLV
    }

    [Fact]
    public void UnexpectedAsn_Throws_BadPeerAs()
    {
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(), expectedRemoteAsn: 65010));

        Assert.Equal(BgpConstants.SubError.BadPeerAs, ex.SubErrorCode);
    }

    [Fact]
    public void ExpectedAsn_Null_AcceptsAnyAsn() // auto-register / unknown-peer path
    {
        var n = Negotiate(Open(), expectedRemoteAsn: null);

        Assert.Equal(AsnFourOctet, n.RemoteAsn);
    }

    [Fact]
    public void HoldTime_TooLow_Throws_UnacceptableHoldTime()
    {
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(holdTime: 2)));

        Assert.Equal(BgpConstants.SubError.UnacceptableHoldTime, ex.SubErrorCode);
    }

    [Fact]
    public void RouterId_Zero_Throws_BadBgpIdentifier()
    {
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(routerId: 0)));

        Assert.Equal(BgpConstants.SubError.BadBgpIdentifier, ex.SubErrorCode);
    }

    [Theory]
    [InlineData(0x7F000001u)]
    [InlineData(0xE0000001u)]
    [InlineData(0xF0000001u)]
    [InlineData(0xFFFFFFFFu)]
    public void RouterId_NonUnicast_Throws_BadBgpIdentifier(uint routerId)
    {
        var ex = Assert.Throws<BgpNotificationException>(() => Negotiate(Open(routerId: routerId)));

        Assert.Equal(BgpConstants.Error.OpenMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.BadBgpIdentifier, ex.SubErrorCode);
    }

    [Fact]
    public void RouterId_CollisionWithLocal_Throws_BadBgpIdentifier()
    {
        var ex = Assert.Throws<BgpNotificationException>(
            () => Negotiate(Open(routerId: LocalRouterId)));

        Assert.Equal(BgpConstants.SubError.BadBgpIdentifier, ex.SubErrorCode);
    }

    // ---- hold time negotiation = min(local, peer) per RFC 4271 §6.2.2 ----

    /// <summary>
    /// When the peer proposes a SMALLER hold time than local, the negotiated value is the
    /// peer's (min). Keepalive is derived from the negotiated value, not the peer's raw value —
    /// so a peer that proposes 30 against a local 180 yields negotiated=30, keepalive=max(30/3,1)=10.
    /// </summary>
    [Fact]
    public void HoldTime_PeerSmallerThanLocal_NegotiatesToPeer()
    {
        var n = Negotiate(Open(holdTime: 30), localHoldTime: 180);

        Assert.Equal(30, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.FromSeconds(10), n.KeepAliveInterval); // max(30/3, 1) = 10
    }

    /// <summary>
    /// When the peer proposes a LARGER hold time than local, the negotiated value is the
    /// local (min). Guards against the previous behaviour of always taking the peer's value — a
    /// peer proposing 180 against a local 9 (the minimum useful hold time for fast dead-peer
    /// detection) must yield 9, not 180.
    /// </summary>
    [Fact]
    public void HoldTime_PeerLargerThanLocal_NegotiatesToLocal()
    {
        var n = Negotiate(Open(holdTime: 180), localHoldTime: 9);

        Assert.Equal(9, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.FromSeconds(3), n.KeepAliveInterval); // max(9/3, 1) = 3
    }

    /// <summary>
    /// Equal local and peer hold times negotiate to that value — the boundary of the min rule.
    /// </summary>
    [Fact]
    public void HoldTime_PeerEqualsLocal_NegotiatesToThatValue()
    {
        var n = Negotiate(Open(holdTime: 90), localHoldTime: 90);

        Assert.Equal(90, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.FromSeconds(30), n.KeepAliveInterval);
    }

    /// <summary>
    /// If the LOCAL side disables the timer (0), the negotiated hold time is 0 even when the
    /// peer proposes a positive value — the session runs without keepalive/hold timers. Matches the
    /// "either side disables" semantics (RFC 4271 §4.2) and the common implementation practice
    /// (Cisco/Juniper). Complements HoldTime_Zero_Accepted_WithZeroKeepAlive (peer=0 case).
    /// </summary>
    [Fact]
    public void HoldTime_LocalZero_DisablesTimer_EvenWhenPeerProposesPositive()
    {
        var n = Negotiate(Open(holdTime: 180), localHoldTime: 0);

        Assert.Equal(0, n.NegotiatedHoldTime);
        Assert.Equal(TimeSpan.Zero, n.KeepAliveInterval);
    }

    /// <summary>
    /// RFC 7607 §2: "If a BGP speaker receives zero as the peer AS in an OPEN message, it MUST abort
    /// the connection and send a NOTIFICATION with Error Code 'OPEN Message Error' and subcode
    /// 'Bad Peer AS'." Both the declared My Autonomous System field and the effective ASN (the
    /// 4-octet capability value, which takes precedence per RFC 6793 §4.1) are checked. Because
    /// BGPLite auto-registers unknown peers, an AS-0 peer previously landed in the PeerStore as a
    /// real peer.
    /// </summary>
    [Fact]
    public void Validate_MyAsZero_BadPeerAs()
    {
        var open = new BgpOpenMessage { Version = 4, Asn = 0, HoldTime = 180, RouterId = 0x0A000002 };

        var ex = Assert.Throws<BgpNotificationException>(
            () => OpenNegotiator.Validate(open, expectedRemoteAsn: null, localRouterId: 0x0A0A0A0A, localHoldTime: 180));
        Assert.Equal(BgpConstants.Error.OpenMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.BadPeerAs, ex.SubErrorCode);
    }

    [Fact]
    public void Validate_FourOctetCapabilityCarryingZero_BadPeerAs()
    {
        // Asn is deliberately NON-zero: with Asn = 0 the `open.Asn == 0` half short-circuits and
        // this test would still pass if the capability-derived check were deleted.
        var open = new BgpOpenMessage
        {
            Version = 4,
            Asn = 65002,
            HoldTime = 180,
            RouterId = 0x0A000002,
            Capabilities = [BgpCapabilityInfo.FourOctetAsn(0)],
        };

        var ex = Assert.Throws<BgpNotificationException>(
            () => OpenNegotiator.Validate(open, expectedRemoteAsn: null, localRouterId: 0x0A0A0A0A, localHoldTime: 180));
        Assert.Equal(BgpConstants.SubError.BadPeerAs, ex.SubErrorCode);
    }

    /// <summary>
    /// The My-AS field disagreeing with the 4-octet capability is NOT an error: RFC 6793 §4.1 says
    /// the capability value is used "in lieu of" the My Autonomous System field and mandates no
    /// error handling for a disagreement. Guards against re-adding a check that would reject peers
    /// the RFC says to accept.
    /// </summary>
    [Fact]
    public void Validate_MyAsDisagreesWithCapability_UsesCapabilityValue()
    {
        var open = new BgpOpenMessage
        {
            Version = 4,
            Asn = 65000, // not AS_TRANS, though the capability carries a 4-octet AS
            HoldTime = 180,
            RouterId = 0x0A000002,
            Capabilities = [BgpCapabilityInfo.FourOctetAsn(131072)],
        };

        var negotiation = OpenNegotiator.Validate(open, expectedRemoteAsn: null, localRouterId: 0x0A0A0A0A, localHoldTime: 180);

        Assert.Equal(131072u, negotiation.RemoteAsn);
        Assert.True(negotiation.RemoteFourByteAsn);
    }

    [Fact]
    public void Validate_ReportsMultiprotocolAndGracefulRestartCapabilities()
    {
        var open = Open(capabilities:
        [
            BgpCapabilityInfo.FourOctetAsn(AsnFourOctet),
            BgpCapabilityInfo.MultiprotocolIpv4Unicast(),
            BgpCapabilityInfo.MultiprotocolIpv6Unicast(),
            BgpCapabilityInfo.GracefulRestart(restartState: true, restartTime: 120, ipv4Forwarding: true, ipv6Forwarding: false),
        ]);

        var n = OpenNegotiator.Validate(open, expectedRemoteAsn: AsnFourOctet, localRouterId: LocalRouterId, localHoldTime: 180, localAsn: 65001);

        Assert.True(n.RemoteMpIpv4Unicast);
        Assert.True(n.RemoteMpIpv6Unicast);
        Assert.NotNull(n.RemoteGracefulRestart);
        Assert.True(n.RemoteGracefulRestart!.Value.RestartState);
        Assert.Equal((ushort)120, n.RemoteGracefulRestart.Value.RestartTime);
        Assert.True(n.RemoteGracefulRestart.Value.Ipv4UnicastForwarding);
        Assert.False(n.RemoteGracefulRestart.Value.Ipv6UnicastForwarding);
        Assert.Equal(BgpSessionRole.External, n.Role);
    }

    [Fact]
    public void Validate_MatchingLocalAsn_InfersInternalRole()
    {
        var open = Open(asn: 65001, capabilities: [BgpCapabilityInfo.FourOctetAsn(65001)]);

        var n = OpenNegotiator.Validate(open, expectedRemoteAsn: 65001, localRouterId: LocalRouterId, localHoldTime: 180, localAsn: 65001);

        Assert.Equal(BgpSessionRole.Internal, n.Role);
    }

    [Fact]
    public void BuildLocalOpen_PassiveResponse_EchoesOptionalPeerCapabilities()
    {
        var peerWithoutOptional = Open(capabilities: [BgpCapabilityInfo.FourOctetAsn(65002)]);
        var replyMinimal = OpenNegotiator.BuildLocalOpen(65001, LocalRouterId, 180, BgpLocalCapabilities.Default, peerWithoutOptional);

        Assert.Equal((ushort)65001, replyMinimal.Asn);
        Assert.Equal((ushort)180, replyMinimal.HoldTime);
        Assert.Equal(LocalRouterId, replyMinimal.RouterId);
        Assert.Equal(65001u, CapabilityHelper.GetRemoteAsn(replyMinimal));
        Assert.True(CapabilityHelper.SupportsMultiprotocolIpv4Unicast(replyMinimal));
        Assert.False(CapabilityHelper.SupportsRouteRefresh(replyMinimal));
        Assert.False(CapabilityHelper.SupportsMultiprotocolIpv6Unicast(replyMinimal));
        Assert.Null(CapabilityHelper.GetGracefulRestart(replyMinimal));

        var peerWithAll = Open(capabilities:
        [
            BgpCapabilityInfo.FourOctetAsn(65002),
            BgpCapabilityInfo.RouteRefresh(),
            BgpCapabilityInfo.MultiprotocolIpv6Unicast(),
        ]);
        var replyFull = OpenNegotiator.BuildLocalOpen(200000, LocalRouterId, 90, BgpLocalCapabilities.Default, peerWithAll);

        Assert.Equal((ushort)BgpConstants.AsPath.AsTrans, replyFull.Asn);
        Assert.Equal(200000u, CapabilityHelper.GetRemoteAsn(replyFull));
        Assert.True(CapabilityHelper.SupportsMultiprotocolIpv4Unicast(replyFull));
        Assert.True(CapabilityHelper.SupportsRouteRefresh(replyFull));
        Assert.True(CapabilityHelper.SupportsMultiprotocolIpv6Unicast(replyFull));
    }

    [Fact]
    public void BuildLocalOpen_ActiveInitiation_AdvertisesAllEnabledCapabilities()
    {
        var caps = new BgpLocalCapabilities(
            FourOctetAsn: true,
            MultiprotocolIpv4Unicast: true,
            MultiprotocolIpv6Unicast: true,
            RouteRefresh: true,
            GracefulRestart: new BgpGracefulRestartCapability(false, 90, true, true));

        var open = OpenNegotiator.BuildLocalOpen(65001, LocalRouterId, 180, caps, remoteOpen: null);

        Assert.True(CapabilityHelper.SupportsMultiprotocolIpv4Unicast(open));
        Assert.True(CapabilityHelper.SupportsMultiprotocolIpv6Unicast(open));
        Assert.True(CapabilityHelper.SupportsRouteRefresh(open));
        var gr = CapabilityHelper.GetGracefulRestart(open);
        Assert.NotNull(gr);
        Assert.Equal((ushort)90, gr!.Value.RestartTime);
        Assert.True(gr.Value.Ipv4UnicastForwarding);
        Assert.True(gr.Value.Ipv6UnicastForwarding);
    }

    [Theory]
    [InlineData(0u, (ushort)180, true)]
    [InlineData(65001u, (ushort)1, true)]
    [InlineData(65001u, (ushort)2, true)]
    [InlineData(200000u, (ushort)180, false)]
    public void BuildLocalOpen_InvalidInputs_ThrowArgumentOutOfRange(uint localAsn, ushort holdTime, bool fourOctetAsn)
    {
        var caps = new BgpLocalCapabilities(FourOctetAsn: fourOctetAsn);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OpenNegotiator.BuildLocalOpen(localAsn, LocalRouterId, holdTime, caps));
    }

    [Fact]
    public void Validate_IntersectsWithLocalCapabilities_DisablesLocallyUnsupportedFeatures()
    {
        var peerOpen = Open(capabilities:
        [
            BgpCapabilityInfo.FourOctetAsn(AsnFourOctet),
            BgpCapabilityInfo.RouteRefresh(),
            BgpCapabilityInfo.MultiprotocolIpv4Unicast(),
            BgpCapabilityInfo.MultiprotocolIpv6Unicast(),
        ]);

        var localTwoByteOnly = new BgpLocalCapabilities(
            FourOctetAsn: false,
            MultiprotocolIpv4Unicast: false,
            MultiprotocolIpv6Unicast: false,
            RouteRefresh: false);

        var n = OpenNegotiator.Validate(
            peerOpen, expectedRemoteAsn: AsnFourOctet, localRouterId: LocalRouterId,
            localHoldTime: 180, localAsn: 65001, localCapabilities: localTwoByteOnly);

        Assert.True(n.RemoteFourByteAsn);
        Assert.False(n.LocalFourByteAsn); // RFC 6793 §4.1: requires BOTH sides
        Assert.False(n.RemoteRouteRefresh);
        Assert.False(n.RemoteMpIpv4Unicast);
        Assert.False(n.RemoteMpIpv6Unicast);
    }
}
