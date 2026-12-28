using BGPLite.Protocol;

using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Session;

/// <summary>
/// Pure protocol configuration for <see cref="BgpProtocolSession"/>, decoupled from application
/// configuration models, logging providers, and persistence layers.
/// </summary>
public sealed record BgpSessionOptions
{
    /// <summary>Local 2-octet or 4-octet Autonomous System Number (RFC 6793).</summary>
    public required uint LocalAsn { get; init; }

    /// <summary>Local BGP Identifier (IPv4 address packed in big-endian uint, RFC 4271 §4.2).</summary>
    public required uint LocalRouterId { get; init; }

    /// <summary>Local Hold Time proposed in OPEN (0 disables timers, otherwise ≥ 3 s per RFC 4271 §4.2).</summary>
    public ushort HoldTimeSeconds { get; init; } = BgpConstants.DefaultHoldTime;

    /// <summary>
    /// Maximum wait for the peer's initial OPEN message after TCP accept (Slowloris defense).
    /// <see cref="TimeSpan.Zero"/> disables the timeout.
    /// </summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Fallback Hold Timer used in OpenConfirm when the negotiated hold time is 0 (RFC 4271 §8.2.2
    /// suggested 4-minute handshake bound).
    /// </summary>
    public TimeSpan OpenConfirmFallbackHoldTime { get; init; } = TimeSpan.FromMinutes(4);

    /// <summary>Minimum interval between accepted peer ROUTE_REFRESH requests (RFC 2918 DoS guard).</summary>
    public TimeSpan MinRouteRefreshInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Maximum wait for an in-flight initial advertisement to stop before sending a terminal NOTIFICATION.</summary>
    public TimeSpan StopInitialAdvertisementBudget { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Maximum wait for a best-effort terminal NOTIFICATION write so a stalled peer cannot pin teardown.</summary>
    public TimeSpan TerminalNotificationTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Optional expected remote ASN; <c>null</c> accepts any valid non-zero ASN.</summary>
    public uint? ExpectedRemoteAsn { get; init; }

    /// <summary>Session peering role (default <see cref="BgpSessionRole.Auto"/> infers eBGP/iBGP from ASNs).</summary>
    public BgpSessionRole Role { get; init; } = BgpSessionRole.Auto;

    /// <summary>Capabilities advertised in the local OPEN message (RFC 5492).</summary>
    public BgpLocalCapabilities Capabilities { get; init; } = BgpLocalCapabilities.Default;

    /// <summary>
    /// Optional explicit inbound attribute-validation options. When <c>null</c>, strict RFC options
    /// (<see cref="BgpUpdateValidationOptions.RfcStrict"/>) are derived from the negotiated role.
    /// </summary>
    public BgpUpdateValidationOptions? ValidationOptions { get; init; }

    /// <summary>Error-handling policy for semantic and body-level UPDATE errors (default: strict RFC).</summary>
    public IBgpProtocolErrorPolicy ErrorPolicy { get; init; } = BgpProtocolErrorPolicy.RfcStrict;

    /// <summary>Zero-dependency diagnostics/telemetry sink (default: no-op).</summary>
    public IBgpSessionDiagnostics Diagnostics { get; init; } = NullBgpSessionDiagnostics.Instance;

    /// <summary>Clock abstraction for deterministic timer and debounce testing (default: system clock).</summary>
    public TimeProvider? TimeProvider { get; init; }
}
