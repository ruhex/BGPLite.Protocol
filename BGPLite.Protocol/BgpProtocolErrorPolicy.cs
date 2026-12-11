namespace BGPLite.Protocol;

/// <summary>
/// Classification of semantic and body-level BGP protocol errors whose handling may vary between
/// strict RFC defaults and operational resilience policies. Fixed-header stream-integrity failures
/// (bad marker, bad message length, unknown message type) are intentionally excluded because the
/// TCP framing is desynchronized and must always terminate the session (RFC 4271 §6.1).
/// </summary>
public enum BgpProtocolErrorKind
{
    /// <summary>Unparseable classic NLRI or withdrawn-routes prefix (RFC 7606 §3(j)).</summary>
    UnparseableNlri,

    /// <summary>Malformed UPDATE message body or path-attribute framing.</summary>
    MalformedUpdateBody,

    /// <summary>Unrecognized well-known path attribute (RFC 4271 §6.3).</summary>
    UnrecognizedWellKnownAttribute,

    /// <summary>Malformed or missing path attribute eligible for treat-as-withdraw (RFC 7606).</summary>
    MalformedPathAttribute,

    /// <summary>Zero-length AS_PATH received on an eBGP session (RFC 4271 §5.1.2).</summary>
    EmptyAsPath,

    /// <summary>AS_TRANS (23456) encountered inside an AS4_PATH attribute.</summary>
    AsTransInAs4Path,

    /// <summary>Duplicate MP_REACH_NLRI or MP_UNREACH_NLRI attribute (RFC 7606 §3(g)).</summary>
    DuplicateMpAttribute,

    /// <summary>Conflicting flags on MP_REACH_NLRI or MP_UNREACH_NLRI (RFC 4760 §4).</summary>
    MpAttributeFlagsConflict,

    /// <summary>Unparseable MP_REACH_NLRI or MP_UNREACH_NLRI value for a supported AFI/SAFI (RFC 7606 §3(j)).</summary>
    UnparseableMpValue,

    /// <summary>MP_REACH_NLRI or MP_UNREACH_NLRI carrying an unsupported/unnegotiated AFI/SAFI (RFC 4760 §8).</summary>
    UnsupportedMpAddressFamily
}

/// <summary>
/// Action a BGP speaker takes in response to a classified protocol error.
/// </summary>
public enum BgpProtocolErrorAction
{
    /// <summary>Emit NOTIFICATION with the error/subcode and reset the BGP session.</summary>
    SessionReset,

    /// <summary>Withdraw all NLRI carried in the UPDATE and keep the session up (RFC 7606 §2).</summary>
    TreatAsWithdraw,

    /// <summary>Discard the offending UPDATE frame without sending NOTIFICATION and keep the session up.</summary>
    DiscardFrame,

    /// <summary>Withdraw routes of the offending AFI/SAFI and ignore that family for the rest of the session (RFC 7606 §3(j)).</summary>
    DisableAfiSafi,

    /// <summary>Discard only the malformed optional attribute and continue processing the UPDATE (RFC 7606 §2).</summary>
    DiscardAttribute,

    /// <summary>Accept the value without taking an error action.</summary>
    Ignore
}

/// <summary>
/// Factual classification of a BGP protocol error passed to <see cref="IBgpProtocolErrorPolicy"/>.
/// </summary>
public readonly record struct BgpProtocolErrorContext(
    BgpProtocolErrorKind Kind,
    byte ErrorCode,
    byte SubErrorCode,
    BgpProtocolErrorAction RfcRecommendedAction,
    ushort? Afi = null,
    byte? Safi = null,
    string? Detail = null);

/// <summary>
/// Strategy hook that decides how a BGP speaker responds to classified protocol errors.
/// Implementations may override semantic error handling while fixed-header stream-integrity
/// failures remain mandatory session resets.
/// </summary>
public interface IBgpProtocolErrorPolicy
{
    /// <summary>Returns the action to take for <paramref name="error"/>.</summary>
    BgpProtocolErrorAction Decide(in BgpProtocolErrorContext error);
}

/// <summary>
/// Built-in <see cref="IBgpProtocolErrorPolicy"/> implementations and factories.
/// </summary>
public sealed class BgpProtocolErrorPolicy : IBgpProtocolErrorPolicy
{
    private readonly Func<BgpProtocolErrorContext, BgpProtocolErrorAction> _selector;

    private BgpProtocolErrorPolicy(Func<BgpProtocolErrorContext, BgpProtocolErrorAction> selector)
    {
        _selector = selector;
    }

    /// <summary>
    /// Strict RFC 4271 / RFC 6793 / RFC 7606 / RFC 4760 policy: always returns
    /// <see cref="BgpProtocolErrorContext.RfcRecommendedAction"/>.
    /// </summary>
    public static IBgpProtocolErrorPolicy RfcStrict { get; } =
        new BgpProtocolErrorPolicy(static error => error.RfcRecommendedAction);

    /// <summary>Creates a custom policy backed by <paramref name="selector"/>.</summary>
    public static IBgpProtocolErrorPolicy Create(Func<BgpProtocolErrorContext, BgpProtocolErrorAction> selector)
    {
        ArgumentNullException.ThrowIfNull(selector);
        return new BgpProtocolErrorPolicy(selector);
    }

    /// <inheritdoc />
    public BgpProtocolErrorAction Decide(in BgpProtocolErrorContext error) => _selector(error);
}
