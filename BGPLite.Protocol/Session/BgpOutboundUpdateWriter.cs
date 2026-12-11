using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>
/// Protocol-level outbound route item passed to <see cref="BgpOutboundUpdateWriter"/>,
/// decoupled from application routing tables and filters.
/// </summary>
public readonly record struct BgpOutboundRoute(
    IpPrefix Prefix,
    IReadOnlyList<uint> Communities,
    IReadOnlyList<(uint Global, uint Local1, uint Local2)> LargeCommunities);

/// <summary>Reason IPv6 routes were suppressed during an outbound send.</summary>
public enum Ipv6SuppressionReason
{
    /// <summary>No IPv6 routes were suppressed.</summary>
    None = 0,

    /// <summary>The peer did not negotiate Multiprotocol IPv6/Unicast (RFC 4760).</summary>
    NotNegotiated = 1,

    /// <summary>No global unicast IPv6 next hop was configured (RFC 2545 §3).</summary>
    MissingNextHop = 2
}

/// <summary>Record of an unsplittable community group dropped because its UPDATE exceeded 4096 bytes.</summary>
public readonly record struct OversizeUpdateDrop(int FrameSize, int PrefixCount);

/// <summary>Outcome of <see cref="BgpOutboundUpdateWriter.SendAnnouncementsAsync"/>.</summary>
public sealed record OutboundSendResult(
    int PrefixesSent,
    int UpdatesSent,
    int SuppressedV6Count,
    Ipv6SuppressionReason V6SuppressionReason,
    IReadOnlyList<OversizeUpdateDrop> OversizeDrops);

/// <summary>Outcome of <see cref="BgpOutboundUpdateWriter.WithdrawAllAsync"/> or <see cref="BgpOutboundUpdateWriter.WithdrawPrefixesAsync"/>.</summary>
public readonly record struct OutboundWithdrawResult(int PrefixesWithdrawn, int UpdatesSent);

/// <summary>Outcome of <see cref="BgpOutboundUpdateWriter.ReconcileAnnouncementsAsync"/>.</summary>
public sealed record OutboundReconcileResult(
    OutboundWithdrawResult Withdrawn,
    OutboundSendResult Announced);

/// <summary>
/// Protocol-level outbound UPDATE framer and wire mirror over <see cref="BgpFrameChannel"/>.
/// Owns IPv4/IPv6 family splitting, MP IPv6 gating, 100-NLRI batching, per-community-set
/// partitioning and attribute caching, 4096-byte pre-validation, End-of-RIB markers, and the
/// exact mirror of advertised prefixes for subsequent withdrawals.
/// </summary>
public sealed class BgpOutboundUpdateWriter
{
    /// <summary>Maximum number of NLRI prefixes packed into a single outbound UPDATE.</summary>
    public const int MaxNlriPerUpdate = 100;

    private readonly BgpFrameChannel _channel;
    private readonly Dictionary<IpPrefix, AdvertisedRouteState> _advertised = [];
    private int _advertisedCount;

    /// <summary>Creates an outbound UPDATE writer bound to <paramref name="channel"/>.</summary>
    public BgpOutboundUpdateWriter(BgpFrameChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
    }

    /// <summary>Actual prefix count currently mirrored as advertised on the wire.</summary>
    public int AdvertisedPrefixCount => Volatile.Read(ref _advertisedCount);

    /// <summary>
    /// Withdraws every currently advertised prefix in bounded classic-IPv4 and MP_UNREACH-IPv6
    /// batches and clears the wire mirror. Callers must serialize concurrent calls against
    /// <see cref="SendAnnouncementsAsync"/> and <see cref="ReconcileAnnouncementsAsync"/>.
    /// </summary>
    public Task<OutboundWithdrawResult> WithdrawAllAsync(Action? onUpdateSent = null)
    {
        if (_advertised.Count == 0)
            return Task.FromResult(new OutboundWithdrawResult(0, 0));
        return WithdrawPrefixesAsync([.. _advertised.Keys], onUpdateSent);
    }

    /// <summary>
    /// Withdraws only those prefixes in <paramref name="prefixes"/> that are currently mirrored as
    /// advertised on the wire, in bounded classic-IPv4 and MP_UNREACH-IPv6 batches, removing each
    /// prefix from the wire mirror only after its UPDATE write succeeds.
    /// </summary>
    public async Task<OutboundWithdrawResult> WithdrawPrefixesAsync(
        IReadOnlyList<IpPrefix> prefixes,
        Action? onUpdateSent = null)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        if (prefixes.Count == 0 || _advertised.Count == 0)
            return new OutboundWithdrawResult(0, 0);

        var seen = new HashSet<IpPrefix>(prefixes.Count);
        var v4 = new List<IpPrefix>();
        var v6 = new List<IpPrefix>();
        foreach (var p in prefixes)
        {
            if (!_advertised.ContainsKey(p) || !seen.Add(p))
                continue;
            if (p.IsIpv4)
                v4.Add(p);
            else
                v6.Add(p);
        }

        if (v4.Count == 0 && v6.Count == 0)
            return new OutboundWithdrawResult(0, 0);

        var withdrawnCount = 0;
        var updatesSent = 0;
        var aborted = false;

        // IPv4 withdrawals ride the classic WITHDRAWN ROUTES field (RFC 4271 §4.3).
        for (var i = 0; i < v4.Count && !aborted; i += MaxNlriPerUpdate)
        {
            var len = Math.Min(MaxNlriPerUpdate, v4.Count - i);
            var batch = v4.GetRange(i, len);
            var update = new BgpUpdateMessage
            {
                WithdrawnRoutes = batch,
                PathAttributes = [],
                Nlri = []
            };
            if (!await _channel.SendMessageAsync(update))
            {
                aborted = true;
                break;
            }

            foreach (var p in batch)
                _advertised.Remove(p);
            Volatile.Write(ref _advertisedCount, _advertised.Count);
            withdrawnCount += batch.Count;
            updatesSent++;
            onUpdateSent?.Invoke();
        }

        // IPv6 withdrawals ride MP_UNREACH_NLRI (RFC 4760 §7).
        for (var i = 0; i < v6.Count && !aborted; i += MaxNlriPerUpdate)
        {
            var len = Math.Min(MaxNlriPerUpdate, v6.Count - i);
            var batch = v6.GetRange(i, len);
            var update = new BgpUpdateMessage
            {
                WithdrawnRoutes = [],
                PathAttributes = UpdateCodec.WithMpUnreachV6Attribute(batch),
                Nlri = []
            };
            if (!await _channel.SendMessageAsync(update))
            {
                aborted = true;
                break;
            }

            foreach (var p in batch)
                _advertised.Remove(p);
            Volatile.Write(ref _advertisedCount, _advertised.Count);
            withdrawnCount += batch.Count;
            updatesSent++;
            onUpdateSent?.Invoke();
        }

        return new OutboundWithdrawResult(withdrawnCount, updatesSent);
    }

    /// <summary>
    /// Incrementally reconciles the peer's wire mirror to match <paramref name="desiredRoutes"/>:
    /// withdraws only prefixes that disappeared (or became suppressed), and announces only prefixes
    /// that are new or whose next-hop/communities changed (RFC 4271 implicit replacement). When
    /// <paramref name="forceReadvertiseAll"/> is <c>true</c> (e.g. RFC 2918 ROUTE-REFRESH),
    /// withdraws removed prefixes and re-announces every desired route.
    /// </summary>
    public async Task<OutboundReconcileResult> ReconcileAnnouncementsAsync(
        uint localAsn,
        bool localFourByteAsn,
        uint nextHopV4,
        UInt128? nextHopV6,
        bool peerMpIpv6Unicast,
        IReadOnlyList<BgpOutboundRoute> desiredRoutes,
        bool forceReadvertiseAll = false,
        CancellationToken stopSendingToken = default,
        Action? onUpdateSent = null)
    {
        ArgumentNullException.ThrowIfNull(desiredRoutes);

        var suppressedV6Count = 0;
        var v6SuppressionReason = Ipv6SuppressionReason.None;
        var desiredByPrefix = new Dictionary<IpPrefix, BgpOutboundRoute>(desiredRoutes.Count);

        foreach (var route in desiredRoutes)
        {
            if (!route.Prefix.IsIpv4)
            {
                if (!peerMpIpv6Unicast)
                {
                    suppressedV6Count++;
                    v6SuppressionReason = Ipv6SuppressionReason.NotNegotiated;
                    continue;
                }
                if (!nextHopV6.HasValue)
                {
                    suppressedV6Count++;
                    v6SuppressionReason = Ipv6SuppressionReason.MissingNextHop;
                    continue;
                }
            }
            desiredByPrefix[route.Prefix] = route;
        }

        var toWithdraw = new List<IpPrefix>();
        foreach (var advertisedPrefix in _advertised.Keys)
        {
            if (!desiredByPrefix.ContainsKey(advertisedPrefix))
                toWithdraw.Add(advertisedPrefix);
        }

        var effectiveV6NextHop = nextHopV6 ?? 0;
        var toAnnounce = new List<BgpOutboundRoute>();
        foreach (var route in desiredByPrefix.Values)
        {
            if (forceReadvertiseAll)
            {
                toAnnounce.Add(route);
                continue;
            }

            var expectedV4Nh = route.Prefix.IsIpv4 ? nextHopV4 : 0u;
            var expectedV6Nh = route.Prefix.IsIpv4 ? (UInt128)0 : effectiveV6NextHop;
            if (!_advertised.TryGetValue(route.Prefix, out var prev)
                || !prev.Matches(expectedV4Nh, expectedV6Nh, route.Communities, route.LargeCommunities))
            {
                toAnnounce.Add(route);
            }
        }

        var withdrawn = toWithdraw.Count > 0 && !stopSendingToken.IsCancellationRequested
            ? await WithdrawPrefixesAsync(toWithdraw, onUpdateSent)
            : new OutboundWithdrawResult(0, 0);

        OutboundSendResult announced;
        if (toAnnounce.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            var sent = await SendAnnouncementsAsync(
                localAsn,
                localFourByteAsn,
                nextHopV4,
                nextHopV6,
                peerMpIpv6Unicast,
                toAnnounce,
                stopSendingToken,
                onUpdateSent);
            announced = sent with
            {
                SuppressedV6Count = suppressedV6Count,
                V6SuppressionReason = v6SuppressionReason,
            };
        }
        else
        {
            announced = new OutboundSendResult(0, 0, suppressedV6Count, v6SuppressionReason, []);
        }

        return new OutboundReconcileResult(withdrawn, announced);
    }

    /// <summary>
    /// Encodes and transmits <paramref name="routes"/> as family-split, community-partitioned
    /// UPDATE frames, committing each emitted frame's prefixes to the wire mirror only after the
    /// write succeeds. Callers must serialize concurrent calls against <see cref="WithdrawAllAsync"/>.
    /// </summary>
    public async Task<OutboundSendResult> SendAnnouncementsAsync(
        uint localAsn,
        bool localFourByteAsn,
        uint nextHopV4,
        UInt128? nextHopV6,
        bool peerMpIpv6Unicast,
        IReadOnlyList<BgpOutboundRoute> routes,
        CancellationToken stopSendingToken = default,
        Action? onUpdateSent = null)
    {
        ArgumentNullException.ThrowIfNull(routes);

        var v4Routes = new List<BgpOutboundRoute>(routes.Count);
        var v6Routes = new List<BgpOutboundRoute>();
        foreach (var route in routes)
        {
            if (route.Prefix.IsIpv4)
                v4Routes.Add(route);
            else
                v6Routes.Add(route);
        }

        var suppressedV6Count = 0;
        var v6SuppressionReason = Ipv6SuppressionReason.None;
        if (v6Routes.Count > 0 && !peerMpIpv6Unicast)
        {
            suppressedV6Count = v6Routes.Count;
            v6SuppressionReason = Ipv6SuppressionReason.NotNegotiated;
            v6Routes.Clear();
        }
        else if (v6Routes.Count > 0 && !nextHopV6.HasValue)
        {
            suppressedV6Count = v6Routes.Count;
            v6SuppressionReason = Ipv6SuppressionReason.MissingNextHop;
            v6Routes.Clear();
        }

        _advertised.EnsureCapacity(_advertised.Count + v4Routes.Count + v6Routes.Count);

        var prefixesSent = 0;
        var updatesSent = 0;
        var oversizeDrops = new List<OversizeUpdateDrop>();

        var batch = new List<BgpOutboundRoute>(MaxNlriPerUpdate);
        var attrCache = UpdateCodec.CreateUpdateAttributeCache();
        var v6AttrCache = UpdateCodec.CreateV6UpdateAttributeCache();

        foreach (var route in v4Routes)
        {
            if (stopSendingToken.IsCancellationRequested) break;
            batch.Add(route);
            if (batch.Count < MaxNlriPerUpdate) continue;
            var (batchPrefixes, batchUpdates) = await SendV4BatchAsync(
                localAsn, localFourByteAsn, nextHopV4, batch, attrCache, onUpdateSent, oversizeDrops);
            prefixesSent += batchPrefixes;
            updatesSent += batchUpdates;
            batch.Clear();
        }

        if (batch.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            var (batchPrefixes, batchUpdates) = await SendV4BatchAsync(
                localAsn, localFourByteAsn, nextHopV4, batch, attrCache, onUpdateSent, oversizeDrops);
            prefixesSent += batchPrefixes;
            updatesSent += batchUpdates;
        }

        var v6NextHop = nextHopV6 ?? 0;
        batch.Clear();
        foreach (var route in v6Routes)
        {
            if (stopSendingToken.IsCancellationRequested) break;
            batch.Add(route);
            if (batch.Count < MaxNlriPerUpdate) continue;
            var (batchPrefixes, batchUpdates) = await SendV6BatchAsync(
                localAsn, localFourByteAsn, v6NextHop, batch, v6AttrCache, onUpdateSent, oversizeDrops);
            prefixesSent += batchPrefixes;
            updatesSent += batchUpdates;
            batch.Clear();
        }

        if (batch.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            var (batchPrefixes, batchUpdates) = await SendV6BatchAsync(
                localAsn, localFourByteAsn, v6NextHop, batch, v6AttrCache, onUpdateSent, oversizeDrops);
            prefixesSent += batchPrefixes;
            updatesSent += batchUpdates;
        }

        Volatile.Write(ref _advertisedCount, _advertised.Count);

        return new OutboundSendResult(
            prefixesSent,
            updatesSent,
            suppressedV6Count,
            v6SuppressionReason,
            oversizeDrops);
    }

    /// <summary>
    /// Emits End-of-RIB markers (RFC 4724 §2): a minimum-length UPDATE for IPv4/Unicast, and
    /// when <paramref name="peerMpIpv6Unicast"/> is true, an UPDATE carrying an empty
    /// MP_UNREACH_NLRI for IPv6/Unicast.
    /// </summary>
    public async Task<int> SendEndOfRibAsync(bool peerMpIpv6Unicast, Action? onUpdateSent = null)
    {
        if (!await _channel.SendMessageAsync(new BgpUpdateMessage()))
            return 0;

        onUpdateSent?.Invoke();
        var updatesSent = 1;

        if (peerMpIpv6Unicast)
        {
            var eor = new BgpUpdateMessage { PathAttributes = UpdateCodec.WithMpUnreachV6Attribute([]) };
            if (await _channel.SendMessageAsync(eor))
            {
                onUpdateSent?.Invoke();
                updatesSent++;
            }
        }

        return updatesSent;
    }

    private async Task<(int PrefixesSent, int UpdatesSent)> SendV4BatchAsync(
        uint localAsn,
        bool localFourByteAsn,
        uint nextHop,
        List<BgpOutboundRoute> routes,
        Dictionary<IReadOnlyList<uint>, List<PathAttribute>> attrCache,
        Action? onUpdateSent,
        List<OversizeUpdateDrop> oversizeDrops)
    {
        var prefixesSent = 0;
        var updatesSent = 0;

        foreach (var groupRoutes in GroupByCommunitySet(routes))
        {
            var attrs = UpdateCodec.GetCachedUpdateAttributes(
                localAsn, localFourByteAsn, nextHop, groupRoutes[0].Communities, attrCache);
            attrs = UpdateCodec.WithLargeCommunityAttribute(attrs, groupRoutes[0].LargeCommunities);

            var nlri = new List<IpPrefix>(groupRoutes.Count);
            foreach (var r in groupRoutes)
                nlri.Add(r.Prefix);

            var (sent, drop) = await SendUpdateBatchAsync(
                attrs,
                nlri,
                mpReach: null,
                nextHopV4: nextHop,
                nextHopV6: 0,
                groupRoutes[0].Communities,
                groupRoutes[0].LargeCommunities,
                onUpdateSent);
            if (drop is { } oversize)
            {
                oversizeDrops.Add(oversize);
            }
            else if (sent)
            {
                prefixesSent += nlri.Count;
                updatesSent++;
            }
        }

        return (prefixesSent, updatesSent);
    }

    private async Task<(int PrefixesSent, int UpdatesSent)> SendV6BatchAsync(
        uint localAsn,
        bool localFourByteAsn,
        UInt128 nextHop6,
        List<BgpOutboundRoute> routes,
        Dictionary<IReadOnlyList<uint>, List<PathAttribute>> v6AttrCache,
        Action? onUpdateSent,
        List<OversizeUpdateDrop> oversizeDrops)
    {
        var prefixesSent = 0;
        var updatesSent = 0;

        foreach (var groupRoutes in GroupByCommunitySet(routes))
        {
            var attrs = UpdateCodec.GetCachedV6UpdateAttributes(
                localAsn, localFourByteAsn, groupRoutes[0].Communities, v6AttrCache);
            attrs = UpdateCodec.WithLargeCommunityAttribute(attrs, groupRoutes[0].LargeCommunities);

            var nlri = new List<IpPrefix>(groupRoutes.Count);
            foreach (var r in groupRoutes)
                nlri.Add(r.Prefix);

            attrs = UpdateCodec.WithMpReachV6Attribute(attrs, nextHop6, nlri);
            var (sent, drop) = await SendUpdateBatchAsync(
                attrs,
                [],
                mpReach: new MpReachCodec.MpReachV6(nextHop6, nlri),
                nextHopV4: 0,
                nextHopV6: nextHop6,
                groupRoutes[0].Communities,
                groupRoutes[0].LargeCommunities,
                onUpdateSent);
            if (drop is { } oversize)
            {
                oversizeDrops.Add(oversize);
            }
            else if (sent)
            {
                prefixesSent += nlri.Count;
                updatesSent++;
            }
        }

        return (prefixesSent, updatesSent);
    }

    private async Task<(bool Sent, OversizeUpdateDrop? OversizeDrop)> SendUpdateBatchAsync(
        List<PathAttribute> attrs,
        List<IpPrefix> nlri,
        MpReachCodec.MpReachV6? mpReach,
        uint nextHopV4,
        UInt128 nextHopV6,
        IReadOnlyList<uint> communities,
        IReadOnlyList<(uint Global, uint Local1, uint Local2)> largeCommunities,
        Action? onUpdateSent)
    {
        var update = new BgpUpdateMessage
        {
            PathAttributes = attrs,
            Nlri = nlri,
            MpReachV6 = mpReach
        };

        var bufferSize = BgpMessageWriter.GetBufferSize(update);
        if (bufferSize > BgpConstants.MaxMessageSize)
            return (false, new OversizeUpdateDrop(bufferSize, mpReach?.Prefixes.Count ?? nlri.Count));

        // Do not pass a cancellation token to route-carrying sends (D10 send-fault latch invariant):
        // an aborted write must surface as IOException so the session tears down.
        if (!await _channel.SendMessageAsync(update))
            return (false, null);

        var state = new AdvertisedRouteState(
            nextHopV4,
            nextHopV6,
            communities.Count == 0 ? [] : [.. communities],
            largeCommunities.Count == 0 ? [] : [.. largeCommunities]);

        if (mpReach is { } reach)
        {
            foreach (var p in reach.Prefixes)
                _advertised[p] = state;
        }
        else
        {
            foreach (var p in nlri)
                _advertised[p] = state;
        }

        Volatile.Write(ref _advertisedCount, _advertised.Count);
        onUpdateSent?.Invoke();
        return (true, null);
    }

    private readonly record struct AdvertisedRouteState(
        uint NextHopV4,
        UInt128 NextHopV6,
        uint[] Communities,
        (uint Global, uint Local1, uint Local2)[] LargeCommunities)
    {
        public bool Matches(
            uint nextHopV4,
            UInt128 nextHopV6,
            IReadOnlyList<uint> communities,
            IReadOnlyList<(uint Global, uint Local1, uint Local2)> largeCommunities) =>
            NextHopV4 == nextHopV4
            && NextHopV6 == nextHopV6
            && CommunitySetComparer.Instance.Equals(Communities, communities)
            && LargeCommunitySetComparer.Instance.Equals(LargeCommunities, largeCommunities);
    }

    internal static List<List<BgpOutboundRoute>> GroupByCommunitySet(IReadOnlyList<BgpOutboundRoute> routes)
    {
        if (routes.Count == 0)
            return [];

        var first = routes[0];
        for (var i = 1; i < routes.Count; i++)
        {
            if (!CommunitySetComparer.Instance.Equals(first.Communities, routes[i].Communities)
                || !LargeCommunitySetComparer.Instance.Equals(first.LargeCommunities, routes[i].LargeCommunities))
            {
                return routes
                    .GroupBy(r => (r.Communities, r.LargeCommunities), CommunitySetPairComparer.Instance)
                    .Select(g => g.ToList())
                    .ToList();
            }
        }

        return [[.. routes]];
    }
}
