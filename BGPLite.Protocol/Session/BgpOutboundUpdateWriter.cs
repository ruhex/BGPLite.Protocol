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
    // Wire mirror maps each advertised prefix to a ref-counted interned state ID instead of storing
    // a full AdvertisedRouteState + duplicated uint[] arrays per prefix/batch (saves ~60-70% RAM at
    // scale while reclaiming state entries when all referencing prefixes are withdrawn or replaced).
    private readonly Dictionary<IpPrefix, int> _advertised = [];
    private readonly List<(AdvertisedRouteState State, int RefCount)> _states = [];
    private readonly Stack<int> _freeStateIds = [];
    private readonly Dictionary<AdvertisedRouteState, int> _stateIndex = new(AdvertisedRouteStateComparer.Instance);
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
    public Task<OutboundWithdrawResult> WithdrawPrefixesAsync(
        IReadOnlyList<IpPrefix> prefixes,
        Action? onUpdateSent = null) =>
        WithdrawPrefixesCoreAsync(prefixes, onUpdateSent).ContinueWith(
            static t => t.GetAwaiter().GetResult().Result,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    private async Task<(OutboundWithdrawResult Result, bool Aborted)> WithdrawPrefixesCoreAsync(
        IReadOnlyList<IpPrefix> prefixes,
        Action? onUpdateSent)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        if (prefixes.Count == 0 || _advertised.Count == 0)
            return (new OutboundWithdrawResult(0, 0), false);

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
            return (new OutboundWithdrawResult(0, 0), false);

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
                RemoveAdvertisedState(p);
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
                RemoveAdvertisedState(p);
            Volatile.Write(ref _advertisedCount, _advertised.Count);
            withdrawnCount += batch.Count;
            updatesSent++;
            onUpdateSent?.Invoke();
        }

        return (new OutboundWithdrawResult(withdrawnCount, updatesSent), aborted);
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
            if (!_advertised.TryGetValue(route.Prefix, out var prevStateId)
                || !_states[prevStateId].State.Matches(expectedV4Nh, expectedV6Nh, route.Communities, route.LargeCommunities))
            {
                toAnnounce.Add(route);
            }
        }

        var withdrawAborted = false;
        OutboundWithdrawResult withdrawn;
        if (toWithdraw.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            (withdrawn, withdrawAborted) = await WithdrawPrefixesCoreAsync(toWithdraw, onUpdateSent);
        }
        else
        {
            withdrawn = new OutboundWithdrawResult(0, 0);
        }

        OutboundSendResult announced;
        if (!withdrawAborted && toAnnounce.Count > 0 && !stopSendingToken.IsCancellationRequested)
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
        var aborted = false;

        var attrCache = UpdateCodec.CreateUpdateAttributeCache();
        var v6AttrCache = UpdateCodec.CreateV6UpdateAttributeCache();

        // Partition by community set BEFORE batching so interleaved communities do not fragment
        // into many tiny UPDATEs, and respect BOTH MaxNlriPerUpdate and the 4096-byte BGP limit so
        // large community sets split cleanly instead of dropping a 100-prefix batch.
        foreach (var groupRoutes in GroupByCommunitySet(v4Routes))
        {
            if (aborted || stopSendingToken.IsCancellationRequested) break;
            var (sentCount, updateCount, groupAborted) = await SendV4GroupAsync(
                localAsn, localFourByteAsn, nextHopV4, groupRoutes, attrCache, stopSendingToken, onUpdateSent, oversizeDrops);
            prefixesSent += sentCount;
            updatesSent += updateCount;
            if (groupAborted) aborted = true;
        }

        var v6NextHop = nextHopV6 ?? 0;
        foreach (var groupRoutes in GroupByCommunitySet(v6Routes))
        {
            if (aborted || stopSendingToken.IsCancellationRequested) break;
            var (sentCount, updateCount, groupAborted) = await SendV6GroupAsync(
                localAsn, localFourByteAsn, v6NextHop, groupRoutes, v6AttrCache, stopSendingToken, onUpdateSent, oversizeDrops);
            prefixesSent += sentCount;
            updatesSent += updateCount;
            if (groupAborted) aborted = true;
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

    private async Task<(int PrefixesSent, int UpdatesSent, bool Aborted)> SendV4GroupAsync(
        uint localAsn,
        bool localFourByteAsn,
        uint nextHop,
        List<BgpOutboundRoute> groupRoutes,
        Dictionary<IReadOnlyList<uint>, List<PathAttribute>> attrCache,
        CancellationToken stopSendingToken,
        Action? onUpdateSent,
        List<OversizeUpdateDrop> oversizeDrops)
    {
        var attrs = UpdateCodec.GetCachedUpdateAttributes(
            localAsn, localFourByteAsn, nextHop, groupRoutes[0].Communities, attrCache);
        attrs = UpdateCodec.WithLargeCommunityAttribute(attrs, groupRoutes[0].LargeCommunities);

        var baseFrameSize = BgpMessageWriter.GetBufferSize(new BgpUpdateMessage { PathAttributes = attrs });
        if (baseFrameSize >= BgpConstants.MaxMessageSize)
        {
            var totalNlriBytes = 0;
            foreach (var r in groupRoutes)
                totalNlriBytes += PrefixWireLength(r.Prefix);
            oversizeDrops.Add(new OversizeUpdateDrop(baseFrameSize + totalNlriBytes, groupRoutes.Count));
            return (0, 0, false);
        }

        var stateId = InternState(nextHop, 0, groupRoutes[0].Communities, groupRoutes[0].LargeCommunities);
        var prefixesSent = 0;
        var updatesSent = 0;
        var nlri = new List<IpPrefix>(Math.Min(MaxNlriPerUpdate, groupRoutes.Count));
        var currentSize = baseFrameSize;

        foreach (var route in groupRoutes)
        {
            if (stopSendingToken.IsCancellationRequested)
                return (prefixesSent, updatesSent, true);

            var prefixLen = PrefixWireLength(route.Prefix);
            if (baseFrameSize + prefixLen > BgpConstants.MaxMessageSize)
            {
                oversizeDrops.Add(new OversizeUpdateDrop(baseFrameSize + prefixLen, 1));
                continue;
            }

            if (nlri.Count > 0 && (nlri.Count >= MaxNlriPerUpdate || currentSize + prefixLen > BgpConstants.MaxMessageSize))
            {
                var (sent, drop) = await SendUpdateBatchAsync(attrs, nlri, mpReach: null, stateId, currentSize, onUpdateSent);
                if (drop is { } oversize)
                    oversizeDrops.Add(oversize);
                else if (sent)
                {
                    prefixesSent += nlri.Count;
                    updatesSent++;
                }
                else
                    return (prefixesSent, updatesSent, true);

                nlri = new List<IpPrefix>(Math.Min(MaxNlriPerUpdate, groupRoutes.Count));
                currentSize = baseFrameSize;
                if (stopSendingToken.IsCancellationRequested)
                    return (prefixesSent, updatesSent, true);
            }

            nlri.Add(route.Prefix);
            currentSize += prefixLen;
        }

        if (nlri.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            var (sent, drop) = await SendUpdateBatchAsync(attrs, nlri, mpReach: null, stateId, currentSize, onUpdateSent);
            if (drop is { } oversize)
                oversizeDrops.Add(oversize);
            else if (sent)
            {
                prefixesSent += nlri.Count;
                updatesSent++;
            }
            else
                return (prefixesSent, updatesSent, true);
        }

        return (prefixesSent, updatesSent, false);
    }

    private async Task<(int PrefixesSent, int UpdatesSent, bool Aborted)> SendV6GroupAsync(
        uint localAsn,
        bool localFourByteAsn,
        UInt128 nextHop6,
        List<BgpOutboundRoute> groupRoutes,
        Dictionary<IReadOnlyList<uint>, List<PathAttribute>> v6AttrCache,
        CancellationToken stopSendingToken,
        Action? onUpdateSent,
        List<OversizeUpdateDrop> oversizeDrops)
    {
        var baseAttrs = UpdateCodec.GetCachedV6UpdateAttributes(
            localAsn, localFourByteAsn, groupRoutes[0].Communities, v6AttrCache);
        baseAttrs = UpdateCodec.WithLargeCommunityAttribute(baseAttrs, groupRoutes[0].LargeCommunities);

        // Compute overhead of empty MP_REACH_NLRI v6 (+1 byte worst-case when MP_REACH length
        // crosses 255 octets and switches from 1-byte to 2-byte extended length).
        var emptyMpAttrs = UpdateCodec.WithMpReachV6Attribute(baseAttrs, nextHop6, []);
        var baseFrameSize = BgpMessageWriter.GetBufferSize(new BgpUpdateMessage { PathAttributes = emptyMpAttrs });
        if (baseFrameSize >= BgpConstants.MaxMessageSize)
        {
            var totalNlriBytes = 0;
            foreach (var r in groupRoutes)
                totalNlriBytes += PrefixWireLength(r.Prefix);
            oversizeDrops.Add(new OversizeUpdateDrop(baseFrameSize + totalNlriBytes + 1, groupRoutes.Count));
            return (0, 0, false);
        }

        var stateId = InternState(0, nextHop6, groupRoutes[0].Communities, groupRoutes[0].LargeCommunities);
        var prefixesSent = 0;
        var updatesSent = 0;
        var nlri = new List<IpPrefix>(Math.Min(MaxNlriPerUpdate, groupRoutes.Count));
        var nlriBytes = 0;

        static int EstimatedFrameSize(int emptySize, int nlriByteCount) =>
            emptySize + nlriByteCount + (21 + nlriByteCount > 255 ? 1 : 0);

        foreach (var route in groupRoutes)
        {
            if (stopSendingToken.IsCancellationRequested)
                return (prefixesSent, updatesSent, true);

            var prefixLen = PrefixWireLength(route.Prefix);
            if (EstimatedFrameSize(baseFrameSize, prefixLen) > BgpConstants.MaxMessageSize)
            {
                oversizeDrops.Add(new OversizeUpdateDrop(EstimatedFrameSize(baseFrameSize, prefixLen), 1));
                continue;
            }

            if (nlri.Count > 0 && (nlri.Count >= MaxNlriPerUpdate || EstimatedFrameSize(baseFrameSize, nlriBytes + prefixLen) > BgpConstants.MaxMessageSize))
            {
                var attrs = UpdateCodec.WithMpReachV6Attribute(baseAttrs, nextHop6, nlri);
                var frameSize = EstimatedFrameSize(baseFrameSize, nlriBytes);
                var (sent, drop) = await SendUpdateBatchAsync(
                    attrs, [], new MpReachCodec.MpReachV6(nextHop6, nlri), stateId, frameSize, onUpdateSent);
                if (drop is { } oversize)
                    oversizeDrops.Add(oversize);
                else if (sent)
                {
                    prefixesSent += nlri.Count;
                    updatesSent++;
                }
                else
                    return (prefixesSent, updatesSent, true);

                nlri = new List<IpPrefix>(Math.Min(MaxNlriPerUpdate, groupRoutes.Count));
                nlriBytes = 0;
                if (stopSendingToken.IsCancellationRequested)
                    return (prefixesSent, updatesSent, true);
            }

            nlri.Add(route.Prefix);
            nlriBytes += prefixLen;
        }

        if (nlri.Count > 0 && !stopSendingToken.IsCancellationRequested)
        {
            var attrs = UpdateCodec.WithMpReachV6Attribute(baseAttrs, nextHop6, nlri);
            var frameSize = EstimatedFrameSize(baseFrameSize, nlriBytes);
            var (sent, drop) = await SendUpdateBatchAsync(
                attrs, [], new MpReachCodec.MpReachV6(nextHop6, nlri), stateId, frameSize, onUpdateSent);
            if (drop is { } oversize)
                oversizeDrops.Add(oversize);
            else if (sent)
            {
                prefixesSent += nlri.Count;
                updatesSent++;
            }
            else
                return (prefixesSent, updatesSent, true);
        }

        return (prefixesSent, updatesSent, false);
    }

    private async Task<(bool Sent, OversizeUpdateDrop? OversizeDrop)> SendUpdateBatchAsync(
        List<PathAttribute> attrs,
        List<IpPrefix> nlri,
        MpReachCodec.MpReachV6? mpReach,
        int stateId,
        int expectedBufferSize,
        Action? onUpdateSent)
    {
        var update = new BgpUpdateMessage
        {
            PathAttributes = attrs,
            Nlri = nlri,
            MpReachV6 = mpReach
        };

        if (expectedBufferSize > BgpConstants.MaxMessageSize)
            return (false, new OversizeUpdateDrop(expectedBufferSize, mpReach?.Prefixes.Count ?? nlri.Count));

        // Do not pass a cancellation token to route-carrying sends (D10 send-fault latch invariant):
        // an aborted write must surface as IOException so the session tears down.
        if (!await _channel.SendMessageAsync(update, expectedBufferSize))
            return (false, null);

        if (mpReach is { } reach)
        {
            foreach (var p in reach.Prefixes)
                SetAdvertisedState(p, stateId);
        }
        else
        {
            foreach (var p in nlri)
                SetAdvertisedState(p, stateId);
        }

        Volatile.Write(ref _advertisedCount, _advertised.Count);
        onUpdateSent?.Invoke();
        return (true, null);
    }

    internal int InternedStateCount => _stateIndex.Count;

    private void SetAdvertisedState(IpPrefix prefix, int stateId)
    {
        if (_advertised.TryGetValue(prefix, out var oldId))
        {
            if (oldId == stateId) return;
            ReleaseStateRef(oldId);
        }

        _advertised[prefix] = stateId;
        var entry = _states[stateId];
        _states[stateId] = (entry.State, entry.RefCount + 1);
    }

    private void RemoveAdvertisedState(IpPrefix prefix)
    {
        if (_advertised.Remove(prefix, out var oldId))
            ReleaseStateRef(oldId);
    }

    private void ReleaseStateRef(int stateId)
    {
        var entry = _states[stateId];
        var nextCount = entry.RefCount - 1;
        if (nextCount <= 0)
        {
            _stateIndex.Remove(entry.State);
            _states[stateId] = default;
            _freeStateIds.Push(stateId);
        }
        else
        {
            _states[stateId] = (entry.State, nextCount);
        }
    }

    private int InternState(
        uint nextHopV4,
        UInt128 nextHopV6,
        IReadOnlyList<uint> communities,
        IReadOnlyList<(uint Global, uint Local1, uint Local2)> largeCommunities)
    {
        var probe = new AdvertisedRouteState(
            nextHopV4,
            nextHopV6,
            communities as uint[] ?? (communities.Count == 0 ? [] : [.. communities]),
            largeCommunities as (uint, uint, uint)[] ?? (largeCommunities.Count == 0 ? [] : [.. largeCommunities]));

        if (_stateIndex.TryGetValue(probe, out var existingId))
            return existingId;

        var owned = new AdvertisedRouteState(
            nextHopV4,
            nextHopV6,
            communities.Count == 0 ? [] : [.. communities],
            largeCommunities.Count == 0 ? [] : [.. largeCommunities]);

        int id;
        if (_freeStateIds.Count > 0)
        {
            id = _freeStateIds.Pop();
            _states[id] = (owned, 0);
        }
        else
        {
            id = _states.Count;
            _states.Add((owned, 0));
        }

        _stateIndex[owned] = id;
        return id;
    }

    private static int PrefixWireLength(IpPrefix prefix) => 1 + (prefix.Length + 7) / 8;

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

    private sealed class AdvertisedRouteStateComparer : IEqualityComparer<AdvertisedRouteState>
    {
        public static readonly AdvertisedRouteStateComparer Instance = new();

        public bool Equals(AdvertisedRouteState x, AdvertisedRouteState y) =>
            x.NextHopV4 == y.NextHopV4
            && x.NextHopV6 == y.NextHopV6
            && CommunitySetComparer.Instance.Equals(x.Communities, y.Communities)
            && LargeCommunitySetComparer.Instance.Equals(x.LargeCommunities, y.LargeCommunities);

        public int GetHashCode(AdvertisedRouteState obj)
        {
            var hc = new HashCode();
            hc.Add(obj.NextHopV4);
            hc.Add(obj.NextHopV6);
            hc.Add(CommunitySetComparer.Instance.GetHashCode(obj.Communities));
            hc.Add(LargeCommunitySetComparer.Instance.GetHashCode(obj.LargeCommunities));
            return hc.ToHashCode();
        }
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
