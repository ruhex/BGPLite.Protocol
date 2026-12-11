namespace BGPLite.Protocol;

/// <summary>
/// General outbound path-attribute specification for building announcing BGP UPDATE messages via
/// <see cref="UpdateCodec.BuildPathAttributes"/>. Supports arbitrary AS paths, ORIGIN values,
/// optional NEXT_HOP (omitted for MP_REACH-only UPDATEs), MED, LOCAL_PREF, standard communities,
/// large communities, and caller-supplied extension attributes.
/// </summary>
public sealed record BgpOutboundPathAttributes
{
    /// <summary>ORIGIN attribute value (RFC 4271 §5.1.1). Defaults to <see cref="BgpOrigin.Igp"/>.</summary>
    public BgpOrigin Origin { get; init; } = BgpOrigin.Igp;

    /// <summary>AS_PATH sequence (may be empty for iBGP origination per RFC 4271 §5.1.2).</summary>
    public IReadOnlyList<uint> AsPath { get; init; } = [];

    /// <summary>Whether the negotiated session uses 4-octet ASNs (RFC 6793).</summary>
    public bool FourByteAsnSession { get; init; } = true;

    /// <summary>Classic IPv4 NEXT_HOP attribute (omitted when <c>null</c>, e.g. IPv6 MP_REACH UPDATEs).</summary>
    public uint? NextHop { get; init; }

    /// <summary>Optional MULTI_EXIT_DISC (MED) attribute (RFC 4271 §5.1.4).</summary>
    public uint? Med { get; init; }

    /// <summary>Optional LOCAL_PREF attribute (RFC 4271 §5.1.5, typically iBGP).</summary>
    public uint? LocalPref { get; init; }

    /// <summary>Optional standard BGP communities (RFC 1997).</summary>
    public IReadOnlyList<uint> Communities { get; init; } = [];

    /// <summary>Optional BGP Large Communities (RFC 8092).</summary>
    public IReadOnlyList<(uint Global, uint Local1, uint Local2)> LargeCommunities { get; init; } = [];

    /// <summary>Optional additional attributes (for example MP_REACH_NLRI or custom optional attributes).</summary>
    public IReadOnlyList<PathAttribute> AdditionalAttributes { get; init; } = [];
}
