namespace BGPLite.Protocol;

/// <summary>
/// Parsed Graceful Restart capability parameters (RFC 4724 §3).
/// </summary>
public readonly record struct BgpGracefulRestartCapability(
    bool RestartState,
    ushort RestartTime,
    bool Ipv4UnicastForwarding,
    bool Ipv6UnicastForwarding);

/// <summary>
/// Capabilities a local BGP speaker advertises in its OPEN message (RFC 5492).
/// </summary>
public sealed record BgpLocalCapabilities(
    bool FourOctetAsn = true,
    bool MultiprotocolIpv4Unicast = true,
    bool MultiprotocolIpv6Unicast = true,
    bool RouteRefresh = true,
    BgpGracefulRestartCapability? GracefulRestart = null)
{
    /// <summary>
    /// Default capability set: 4-octet ASN, Multiprotocol IPv4/Unicast, Multiprotocol IPv6/Unicast
    /// (negotiated with the peer), Route Refresh (negotiated with the peer), and Graceful Restart off.
    /// </summary>
    public static BgpLocalCapabilities Default { get; } = new();
}

/// <summary>
/// Negotiated OPEN parameters produced by <see cref="OpenNegotiator.Validate(BgpOpenMessage, uint?, uint, int)"/>.
/// </summary>
public sealed record OpenNegotiation(
    uint RemoteAsn,
    bool RemoteFourByteAsn,
    bool LocalFourByteAsn,
    bool RemoteRouteRefresh,
    ushort NegotiatedHoldTime,
    TimeSpan KeepAliveInterval,
    bool RemoteMpIpv4Unicast = false,
    bool RemoteMpIpv6Unicast = false,
    BgpGracefulRestartCapability? RemoteGracefulRestart = null,
    BgpSessionRole Role = BgpSessionRole.External);

/// <summary>
/// Pure OPEN validation, capability negotiation, and local OPEN construction (RFC 4271 §4.2/§6.2,
/// RFC 5492, RFC 6793, RFC 2918, RFC 4724, RFC 4760). Verifies the BGP version, 4-octet-ASN
/// capability well-formedness, the expected peer ASN (<c>null</c> accepts any non-zero declared ASN),
/// the hold time (0 or ≥ 3), and the BGP Identifier (non-zero unicast, no collision with the local
/// router ID), then derives the negotiated session parameters. Throws
/// <see cref="BgpNotificationException"/> with the RFC-mandated error/subcode on rejection.
/// <para>
/// Hold time negotiation (RFC 4271 §6.2.2): the negotiated value is the smaller of the
/// locally configured hold time and the peer's <c>open.HoldTime</c>. A value of 0 means
/// "timer disabled" (RFC 4271 §4.2) — if either side proposes 0, the negotiated hold time is 0
/// and the keepalive/hold timers are disabled for the session.
/// </para>
/// </summary>
public static class OpenNegotiator
{
    /// <summary>
    /// RFC 4271 §6.2/§6.8 unicast BGP Identifier policy: reject unspecified (0/8), loopback
    /// (127/8), multicast (224/4), and reserved (240/4) values, including the limited broadcast.
    /// </summary>
    public static bool IsValidBgpIdentifier(uint routerId) =>
        (routerId >> 24) != 0
        && (routerId >> 24) != 127
        && (routerId >> 28) < 0xE;

    /// <summary>
    /// Validates OPEN fields and capabilities, returning negotiated ASN, timer, identifier,
    /// address-family, Graceful Restart, and feature state.
    /// </summary>
    public static OpenNegotiation Validate(BgpOpenMessage open, uint? expectedRemoteAsn, uint localRouterId, int localHoldTime) =>
        Validate(open, expectedRemoteAsn, localRouterId, localHoldTime, localAsn: null);

    /// <summary>
    /// Validates OPEN fields and capabilities, also inferring the session role
    /// (<see cref="BgpSessionRole.External"/> vs <see cref="BgpSessionRole.Internal"/>) when
    /// <paramref name="localAsn"/> is provided.
    /// </summary>
    public static OpenNegotiation Validate(
        BgpOpenMessage open, uint? expectedRemoteAsn, uint localRouterId, int localHoldTime, uint? localAsn) =>
        Validate(open, expectedRemoteAsn, localRouterId, localHoldTime, localAsn, localCapabilities: null);

    /// <summary>
    /// Validates OPEN fields and capabilities, intersecting peer capabilities with
    /// <paramref name="localCapabilities"/> (RFC 6793 §4.1, RFC 2918, RFC 4760) and inferring the
    /// session role when <paramref name="localAsn"/> is provided.
    /// </summary>
    public static OpenNegotiation Validate(
        BgpOpenMessage open,
        uint? expectedRemoteAsn,
        uint localRouterId,
        int localHoldTime,
        uint? localAsn,
        BgpLocalCapabilities? localCapabilities)
    {
        ArgumentNullException.ThrowIfNull(open);
        var caps = localCapabilities ?? BgpLocalCapabilities.Default;

        // Guard the entry point defensively so a caller cannot pass an out-of-range local hold time
        // (negative, 1..2 s, or > 65535) that would violate RFC 4271 §4.2 or truncate to a bogus ushort.
        if ((localHoldTime != 0 && localHoldTime < 3) || localHoldTime > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(localHoldTime), localHoldTime,
                "Local hold time must be 0 (disabled) or in 3..65535 seconds (RFC 4271 §4.2).");

        if (open.Version != BgpConstants.BgpVersion)
            // RFC 4271 §6.2: the Data field indicates the largest locally-supported version less
            // than the peer's bid, or the smallest locally-supported version when even that is
            // larger. This speaker supports only version 4, so both branches resolve to 4.
            throw new BgpNotificationException(
                BgpConstants.Error.OpenMessageError, BgpConstants.SubError.UnsupportedVersion,
                $"Unsupported BGP version: {open.Version}",
                [(byte)(BgpConstants.BgpVersion >> 8), (byte)BgpConstants.BgpVersion]);

        var malformedFourOctetAsnCapability = UpdateCodec.GetMalformedFourOctetAsnCapabilityData(open);
        if (malformedFourOctetAsnCapability.Length > 0)
        {
            throw new BgpNotificationException(
                BgpConstants.Error.OpenMessageError,
                BgpConstants.SubError.UnsupportedCapability,
                "Malformed 4-octet ASN capability",
                malformedFourOctetAsnCapability);
        }

        var remoteFourByteAsn = CapabilityHelper.GetRemoteAsn(open).HasValue;
        var remoteAsn = CapabilityHelper.GetEffectiveAsn(open);
        var remoteRouteRefresh = CapabilityHelper.SupportsRouteRefresh(open);
        var remoteMpIpv4 = CapabilityHelper.SupportsMultiprotocolIpv4Unicast(open);
        var remoteMpIpv6 = CapabilityHelper.SupportsMultiprotocolIpv6Unicast(open);
        var remoteGr = CapabilityHelper.GetGracefulRestart(open) is { } gr
            ? new BgpGracefulRestartCapability(gr.RestartState, gr.RestartTime, gr.Ipv4UnicastForwarding, gr.Ipv6UnicastForwarding)
            : (BgpGracefulRestartCapability?)null;

        // RFC 7607 §2: "If a BGP speaker receives zero as the peer AS in an OPEN message, it MUST
        // abort the connection and send a NOTIFICATION with Error Code 'OPEN Message Error' and
        // subcode 'Bad Peer AS'." Both fields are checked: the declared My Autonomous System and
        // the effective ASN (the 4-octet capability value when present, RFC 6793 §4.1).
        if (open.Asn == 0 || remoteAsn == 0)
            throw new BgpNotificationException(BgpConstants.Error.OpenMessageError, BgpConstants.SubError.BadPeerAs, "Invalid peer AS: 0 (RFC 7607)");

        // RFC 6793 §4.1: AS_TRANS (23456) is reserved solely as a 2-octet placeholder when a
        // 4-octet ASN capability (code 65) carries the true ASN; without cap 65 it is invalid.
        if (open.Asn == BgpConstants.AsPath.AsTrans && !remoteFourByteAsn)
            throw new BgpNotificationException(
                BgpConstants.Error.OpenMessageError, BgpConstants.SubError.BadPeerAs,
                $"Invalid peer AS: AS_TRANS ({BgpConstants.AsPath.AsTrans}) without 4-octet ASN capability (RFC 6793 §4.1)");

        if (expectedRemoteAsn.HasValue && remoteAsn != expectedRemoteAsn.Value)
            throw new BgpNotificationException(BgpConstants.Error.OpenMessageError, BgpConstants.SubError.BadPeerAs, $"Unexpected ASN: expected {expectedRemoteAsn}, got {remoteAsn}");

        var peerHoldTime = open.HoldTime;
        if (peerHoldTime != 0 && peerHoldTime < 3)
            throw new BgpNotificationException(BgpConstants.Error.OpenMessageError, BgpConstants.SubError.UnacceptableHoldTime, $"Unacceptable hold time: {peerHoldTime}");

        // RFC 4271 §6.2/§6.8: invalid non-unicast identifiers and local collisions are rejected.
        if (!IsValidBgpIdentifier(open.RouterId))
            throw new BgpNotificationException(BgpConstants.Error.OpenMessageError, BgpConstants.SubError.BadBgpIdentifier,
                $"Invalid non-unicast BGP identifier: {BgpConstants.UintToIPAddress(open.RouterId)}");

        if (open.RouterId == localRouterId)
            throw new BgpNotificationException(BgpConstants.Error.OpenMessageError, BgpConstants.SubError.BadBgpIdentifier, "BGP identifier collision with local RouterId");

        // Negotiate hold time = min(local, peer) per RFC 4271 §6.2.2; 0 on either side disables timers.
        var negotiatedHoldTime = (ushort)Math.Min(localHoldTime, peerHoldTime);

        var keepAliveInterval = negotiatedHoldTime == 0
            ? TimeSpan.Zero
            : TimeSpan.FromSeconds(Math.Max(negotiatedHoldTime / 3, 1));

        var role = localAsn.HasValue && remoteAsn == localAsn.Value
            ? BgpSessionRole.Internal
            : BgpSessionRole.External;

        var negotiatedFourByteAsn = caps.FourOctetAsn && remoteFourByteAsn;
        var negotiatedRouteRefresh = caps.RouteRefresh && remoteRouteRefresh;
        var negotiatedMpIpv4 = caps.MultiprotocolIpv4Unicast && remoteMpIpv4;
        var negotiatedMpIpv6 = caps.MultiprotocolIpv6Unicast && remoteMpIpv6;

        return new OpenNegotiation(
            remoteAsn,
            remoteFourByteAsn,
            negotiatedFourByteAsn, // RFC 6793 §4.1: 4-octet AS_PATH encoding applies only when BOTH speakers advertise capability 65
            negotiatedRouteRefresh,
            negotiatedHoldTime,
            keepAliveInterval,
            negotiatedMpIpv4,
            negotiatedMpIpv6,
            remoteGr,
            role);
    }

    /// <summary>
    /// Builds the local BGP OPEN message (RFC 4271 §4.2, RFC 5492, RFC 6793). When
    /// <paramref name="remoteOpen"/> is supplied (passive response), Route Refresh and Multiprotocol
    /// IPv6/Unicast are included only when advertised by the peer; when <paramref name="remoteOpen"/>
    /// is <c>null</c> (active initiation), every enabled capability is advertised.
    /// </summary>
    public static BgpOpenMessage BuildLocalOpen(
        uint localAsn,
        uint localRouterId,
        ushort localHoldTime,
        BgpLocalCapabilities? capabilities = null,
        BgpOpenMessage? remoteOpen = null)
    {
        if (localAsn == 0)
            throw new ArgumentOutOfRangeException(nameof(localAsn), localAsn, "Local ASN must be non-zero (RFC 7607).");
        if (localAsn == BgpConstants.AsPath.AsTrans)
            throw new ArgumentOutOfRangeException(nameof(localAsn), localAsn,
                "AS_TRANS (23456) is reserved and cannot be used as a local ASN (RFC 6793 §4.1).");
        if (!IsValidBgpIdentifier(localRouterId))
            throw new ArgumentOutOfRangeException(nameof(localRouterId), localRouterId,
                "Local BGP Identifier must be a valid unicast IPv4 address (RFC 4271 §6.2).");
        if (localHoldTime is 1 or 2)
            throw new ArgumentOutOfRangeException(nameof(localHoldTime), localHoldTime,
                "Local hold time must be 0 (disabled) or at least 3 seconds (RFC 4271 §4.2).");

        var caps = capabilities ?? BgpLocalCapabilities.Default;
        if (localAsn > ushort.MaxValue && !caps.FourOctetAsn)
            throw new ArgumentOutOfRangeException(nameof(localAsn), localAsn,
                "A 4-octet local ASN requires advertising the Four-Octet ASN capability (RFC 6793).");

        var advertised = new List<BgpCapabilityInfo>(5);

        if (caps.FourOctetAsn)
            advertised.Add(BgpCapabilityInfo.FourOctetAsn(localAsn));

        if (caps.MultiprotocolIpv4Unicast)
            advertised.Add(BgpCapabilityInfo.MultiprotocolIpv4Unicast());

        if (caps.RouteRefresh && (remoteOpen is null || CapabilityHelper.SupportsRouteRefresh(remoteOpen)))
            advertised.Add(BgpCapabilityInfo.RouteRefresh());

        if (caps.MultiprotocolIpv6Unicast && (remoteOpen is null || CapabilityHelper.SupportsMultiprotocolIpv6Unicast(remoteOpen)))
            advertised.Add(BgpCapabilityInfo.MultiprotocolIpv6Unicast());

        if (caps.GracefulRestart is { } gr)
            advertised.Add(BgpCapabilityInfo.GracefulRestart(
                gr.RestartState, gr.RestartTime, gr.Ipv4UnicastForwarding, gr.Ipv6UnicastForwarding));

        var asn16 = localAsn > ushort.MaxValue
            ? (ushort)BgpConstants.AsPath.AsTrans
            : (ushort)localAsn;

        return new BgpOpenMessage
        {
            Version = BgpConstants.BgpVersion,
            Asn = asn16,
            HoldTime = localHoldTime,
            RouterId = localRouterId,
            Capabilities = advertised
        };
    }
}
