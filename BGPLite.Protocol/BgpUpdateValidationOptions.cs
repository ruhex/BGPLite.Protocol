namespace BGPLite.Protocol;

/// <summary>
/// Options controlling inbound UPDATE path-attribute validation in
/// <see cref="UpdateCodec.ParseRouteAttributes(BgpUpdateMessage, bool, uint?, bool, BgpUpdateValidationOptions?)"/>.
/// </summary>
public sealed record BgpUpdateValidationOptions(
    BgpSessionRole Role = BgpSessionRole.External,
    bool RejectAsTransInAs4Path = false,
    bool SessionResetOnUnrecognizedWellKnown = true)
{
    /// <summary>
    /// Strict RFC 4271 / RFC 6793 / RFC 7606 default validation profile (rejects empty AS_PATH on
    /// eBGP, permits AS_TRANS inside AS4_PATH, and flags unrecognized well-known attributes as
    /// requiring a session reset).
    /// </summary>
    public static BgpUpdateValidationOptions Default { get; } = new();

    /// <summary>
    /// Strict RFC 4271 / RFC 6793 / RFC 7606 validation profile: accepts empty AS_PATH on
    /// <see cref="BgpSessionRole.Internal"/> sessions, permits AS_TRANS inside AS4_PATH, and flags
    /// unrecognized well-known attributes as requiring a session reset.
    /// </summary>
    public static BgpUpdateValidationOptions RfcStrict(BgpSessionRole role = BgpSessionRole.External) =>
        new(Role: role, RejectAsTransInAs4Path: false, SessionResetOnUnrecognizedWellKnown: true);
}
