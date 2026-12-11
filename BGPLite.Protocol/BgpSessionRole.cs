namespace BGPLite.Protocol;

/// <summary>
/// BGP peering role (RFC 4271 §5.1.2): external (eBGP) or internal (iBGP).
/// </summary>
public enum BgpSessionRole
{
    /// <summary>Infer from comparing local ASN and remote ASN (equal = Internal, different = External).</summary>
    Auto = 0,

    /// <summary>External BGP (eBGP): local ASN differs from remote ASN.</summary>
    External = 1,

    /// <summary>Internal BGP (iBGP): local ASN matches remote ASN.</summary>
    Internal = 2
}
