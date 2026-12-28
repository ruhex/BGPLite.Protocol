using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace BGPLite.Protocol;

/// <summary>
/// Canonical CIDR parser with host-bit masking, strict dotted-quad IPv4 validation, and explicit
/// default-route (<c>/0</c>) opt-in.
/// <para>
/// <b>Policy:</b>
/// <list type="bullet">
/// <item><b>Host-bit masking is ALWAYS applied</b> — <c>10.0.0.5/24</c> normalizes to
/// <c>10.0.0.0/24</c> so equivalent CIDRs share one canonical routing key.</item>
/// <item><b>Length range is 1..32 (IPv4) / 1..128 (IPv6)</b> by default; pass
/// <c>allowDefault: true</c> to permit <c>/0</c> (the default route).</item>
/// <item><b>Family</b>: the <see cref="TryParse(string?, out IpPrefix, bool)"/> overload accepts
/// both IPv4 and IPv6; the <see cref="TryParse(string?, out uint, out byte, bool)"/>
/// overload is IPv4-only.</item>
/// <item><b>IPv4 literals must be canonical dotted quads</b> — see
/// <see cref="IsCanonicalIpv4"/>. <see cref="IPAddress.TryParse"/> accepts non-canonical inet_aton
/// forms and rewrites them into a different network, so they are rejected here. IPv6 literal
/// parsing is already strict and is left to the framework.</item>
/// <item><b>Non-throwing</b>: returns <c>false</c> on any malformed or out-of-policy input.</item>
/// </list>
/// </para>
/// </summary>
public static class PrefixCidr
{
    /// <summary>
    /// Parses a CIDR string into a family-aware <see cref="IpPrefix"/> (IPv4 1..32, IPv6 1..128),
    /// applying the canonical policy (host-bit masking, length range). Returns <c>false</c> (with
    /// <paramref name="prefix"/> zeroed) on any malformed or out-of-policy input — callers should
    /// report/skip, not throw.
    /// </summary>
    /// <param name="cidr">The CIDR string to parse ("a.b.c.d/len" or "2001:db8::/48").</param>
    /// <param name="prefix">On success, the masked network prefix (family carried by <see cref="IpPrefix.IsIpv4"/>).</param>
    /// <param name="allowDefault">When <c>true</c>, accept <c>/0</c> (the default route). Default
    /// <c>false</c> — user-supplied sources (API/file/URL) must not originate a default.</param>
    /// <returns><c>true</c> if the string is a valid CIDR within policy; <c>false</c> otherwise.</returns>
    public static bool TryParse(string? cidr, out IpPrefix prefix, bool allowDefault = false)
    {
        if (cidr is null)
        {
            prefix = default;
            return false;
        }
        return TryParse(cidr.AsSpan(), out prefix, allowDefault);
    }

    /// <summary>
    /// Zero-allocation span overload of <see cref="TryParse(string?, out IpPrefix, bool)"/>:
    /// parses canonical IPv4 directly into a packed <see cref="uint"/> without allocating an
    /// <see cref="IPAddress"/>, and rejects IPv6 scope IDs and surrounding whitespace.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> cidr, out IpPrefix prefix, bool allowDefault = false)
    {
        prefix = default;

        if (cidr.IsEmpty || char.IsWhiteSpace(cidr[0]) || char.IsWhiteSpace(cidr[^1]))
            return false;

        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash == cidr.Length - 1)
            return false;

        var address = cidr[..slash];
        var lenSpan = cidr[(slash + 1)..];

        if (TryParseCanonicalIpv4(address, out var ipv4))
        {
            if (!byte.TryParse(lenSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var len4) || len4 > 32)
                return false;
            if (len4 == 0 && !allowDefault)
                return false;
            prefix = new IpPrefix(ipv4, len4);
            return true;
        }

        // Fast reject non-canonical IPv4 literals (no ':') before invoking IPAddress.TryParse.
        if (address.IndexOf(':') < 0)
            return false;

        // Reject IPv6 zone/scope IDs (%eth0, %1) and surrounding whitespace.
        if (address.IndexOf('%') >= 0 || char.IsWhiteSpace(address[^1]))
            return false;

        if (!IPAddress.TryParse(address, out var addr))
            return false;

        // IPv4-mapped forms (::ffff:a.b.c.d) are NOT accepted as IPv6 prefixes.
        if (addr.AddressFamily != AddressFamily.InterNetworkV6 || addr.IsIPv4MappedToIPv6 || addr.ScopeId != 0)
            return false;

        if (!byte.TryParse(lenSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var len6) || len6 > 128)
            return false;
        if (len6 == 0 && !allowDefault)
            return false;

        prefix = new IpPrefix(BgpConstants.ToUInt128(addr), len6, isIpv4: false);
        return true;
    }

    /// <summary>
    /// Parses a CIDR string ("<c>a.b.c.d/len</c>") into a packed IPv4 prefix + mask length, applying
    /// the canonical policy (host-bit masking, length range, IPv4-only). Returns <c>false</c> (with
    /// <paramref name="prefix"/>/<paramref name="length"/> zeroed) on any malformed or out-of-policy
    /// input — callers should report/skip, not throw.
    /// </summary>
    /// <param name="cidr">The CIDR string to parse.</param>
    /// <param name="prefix">On success, the masked network address as a packed big-endian uint.</param>
    /// <param name="length">On success, the prefix length (0 only when <paramref name="allowDefault"/>
    /// is true; otherwise 1..32).</param>
    /// <param name="allowDefault">When <c>true</c>, accept <c>/0</c> (the default route). Default
    /// <c>false</c> — user-supplied sources (API/file/URL) must not originate a default.</param>
    /// <returns><c>true</c> if the string is a valid IPv4 CIDR within policy; <c>false</c> otherwise.</returns>
    public static bool TryParse(string? cidr, out uint prefix, out byte length, bool allowDefault = false)
    {
        prefix = 0;
        length = 0;

        if (string.IsNullOrWhiteSpace(cidr))
            return false;

        var span = cidr.AsSpan();
        var slash = span.IndexOf('/');
        if (slash <= 0 || slash == span.Length - 1)
            return false;

        if (!TryParseCanonicalIpv4(span[..slash], out var packed))
            return false;

        if (!byte.TryParse(span[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var len))
            return false;

        var minLen = allowDefault ? 0 : 1;
        if (len < minLen || len > 32)
            return false;

        var masked = len == 0 ? 0u : packed & (0xFFFFFFFFu << (32 - len));
        prefix = masked;
        length = len;
        return true;
    }

    private static bool TryParseCanonicalIpv4(ReadOnlySpan<char> text, out uint packed)
    {
        packed = 0;
        var octets = 0;
        uint value = 0;
        while (true)
        {
            var dot = text.IndexOf('.');
            var part = dot < 0 ? text : text[..dot];
            if (part.Length is 0 or > 3)
                return false;
            if (part.Length > 1 && part[0] == '0')
                return false;

            uint octet = 0;
            for (var i = 0; i < part.Length; i++)
            {
                var c = part[i];
                if (c is < '0' or > '9')
                    return false;
                octet = octet * 10 + (uint)(c - '0');
            }
            if (octet > 255)
                return false;

            value = (value << 8) | octet;
            if (++octets > 4)
                return false;
            if (dot < 0)
            {
                if (octets != 4) return false;
                packed = value;
                return true;
            }
            text = text[(dot + 1)..];
        }
    }

    /// <summary>
    /// True only for a canonical dotted quad: exactly four decimal octets, each 0..255, with no
    /// leading zeros and no sign/whitespace/radix prefix.
    /// <para>
    /// <see cref="IPAddress.TryParse"/> still honours the inet_aton grammar, and the problem is
    /// that it does not reject those forms — it REWRITES them: <c>010.0.0.0</c> parses as octal to
    /// <c>8.0.0.0</c>, <c>0xC0A80000</c> to <c>192.168.0.0</c>, and the short forms <c>172.16</c>
    /// and <c>192.168.1</c> to <c>172.0.0.16</c> and <c>192.168.0.1</c>. A zero-padded or
    /// shortened line in <c>nets.txt</c>, in a peer's URL source, or in a <c>POST /api/peers</c>
    /// custom prefix would therefore make the route server originate a DIFFERENT network than the
    /// operator configured — <c>010.0.0.0/8</c> as 8.0.0.0/8, somebody else's address space — with
    /// no rejection and no log line on the file/URL and RIPEstat paths, because to the parser the
    /// line is not malformed, merely transformed. Zero-padded and short forms are shapes real
    /// tooling emits, so the gate lives here, at the one canonical parser, rather than at each of
    /// the four input paths.
    /// </para>
    /// </summary>
    public static bool IsCanonicalIpv4(ReadOnlySpan<char> text)
    {
        var octets = 0;
        while (true)
        {
            var dot = text.IndexOf('.');
            var part = dot < 0 ? text : text[..dot];
            if (part.Length is 0 or > 3)
                return false;
            if (part.Length > 1 && part[0] == '0')
                return false;                       // leading zero — octal under inet_aton
            foreach (var c in part)
                if (c is < '0' or > '9')
                    return false;                   // rejects "0x7f", "+1", whitespace
            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                return false;                       // 0..255 (all-digit by now, so range only)
            if (++octets > 4)
                return false;
            if (dot < 0)
                return octets == 4;
            text = text[(dot + 1)..];
        }
    }
}
