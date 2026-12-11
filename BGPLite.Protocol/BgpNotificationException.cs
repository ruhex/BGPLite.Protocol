namespace BGPLite.Protocol;

/// <summary>
/// Thrown when a BGP protocol error is detected that requires sending a NOTIFICATION
/// (Error/SubError) to the peer before tearing down the session, or routing an UPDATE error
/// through RFC 7606 treat-as-withdraw. Carries the exact codes (per RFC 4271 §6) so the session
/// layer emits the mandated error code and subcode.
/// </summary>
public sealed class BgpNotificationException(
    byte errorCode,
    byte subErrorCode,
    string message,
    byte[]? notificationData = null,
    bool sessionResetRequired = false) : Exception(message)
{
    private readonly byte[]? _notificationData = notificationData is null ? null : (byte[])notificationData.Clone();

    /// <summary>RFC 4271 §6 NOTIFICATION Error Code.</summary>
    public byte ErrorCode { get; } = errorCode;

    /// <summary>RFC 4271 §6 NOTIFICATION Error Subcode.</summary>
    public byte SubErrorCode { get; } = subErrorCode;

    /// <summary>Optional NOTIFICATION Data bytes (defensively cloned).</summary>
    public byte[]? NotificationData => _notificationData is null ? null : (byte[])_notificationData.Clone();

    /// <summary>
    /// True when the active validation policy mandates a session reset (NOTIFICATION + close)
    /// rather than treat-as-withdraw (for example an unrecognized well-known attribute under
    /// strict RFC 4271 §6.3).
    /// </summary>
    public bool SessionResetRequired { get; } = sessionResetRequired;
}
