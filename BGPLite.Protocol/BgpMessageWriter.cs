using System.Buffers.Binary;

namespace BGPLite.Protocol;

public static class BgpMessageWriter
{
    public static int WriteMessage(BgpMessage message, Span<byte> buffer)
    {
        return message switch
        {
            BgpOpenMessage open => WriteOpen(open, buffer),
            BgpKeepaliveMessage => WriteKeepalive(buffer),
            BgpUpdateMessage update => WriteUpdate(update, buffer),
            BgpNotificationMessage notification => WriteNotification(notification, buffer),
            BgpRouteRefreshMessage refresh => WriteRouteRefresh(refresh, buffer),
            _ => throw new NotSupportedException($"Unknown BGP message type: {message.Type}")
        };
    }

    public static int GetBufferSize(BgpMessage message)
    {
        return message switch
        {
            BgpOpenMessage open => BgpConstants.MessageHeaderSize + GetOpenPayloadSize(open),
            BgpKeepaliveMessage => BgpConstants.MessageHeaderSize,
            BgpUpdateMessage update => BgpConstants.MessageHeaderSize + GetUpdatePayloadSize(update),
            BgpNotificationMessage n => BgpConstants.MessageHeaderSize + 2 + (n.Data?.Length ?? 0),
            BgpRouteRefreshMessage => BgpConstants.MessageHeaderSize + 4,
            _ => throw new NotSupportedException($"Unknown BGP message type: {message.Type}")
        };
    }

    private static void WriteHeader(BgpMessageType type, int totalLength, Span<byte> buffer)
    {
        // RFC 4271 §4.1: BGP message length is a 16-bit field. BgpMessageReader
        // rejects anything outside [MinMessageSize, MaxMessageSize], so we must
        // reject the same range up front to keep writer and reader aligned
        // (otherwise the writer could emit a frame the reader would discard).
        if (totalLength < BgpConstants.MinMessageSize || totalLength > BgpConstants.MaxMessageSize)
            throw new ArgumentOutOfRangeException(nameof(totalLength), totalLength, $"BGP message length must be in {BgpConstants.MinMessageSize}..{BgpConstants.MaxMessageSize}.");
        if (buffer.Length < totalLength)
            throw new ArgumentException($"Destination buffer too small: need {totalLength} bytes, have {buffer.Length}.", nameof(buffer));

        BgpConstants.Marker.CopyTo(buffer);
        BinaryPrimitives.WriteUInt16BigEndian(buffer[16..], (ushort)totalLength);
        buffer[18] = (byte)type;
    }

    #region OPEN

    private static int WriteOpen(BgpOpenMessage msg, Span<byte> buffer)
    {
        // optParamsLen = 2 (type+length) + capDataLen. If optParamsLen fits in
        // a byte, then capDataLen and every individual cap.Data.Length fit too,
        // so one guard covers all three (RFC 4271 §4.2 / §6.2). Run the check
        // BEFORE writing to the caller's buffer so a rejected write leaves the
        // span untouched.
        var capDataLen = GetCapabilitiesDataLength(msg.Capabilities);
        var optParamsLen = msg.Capabilities.Count == 0 ? 0 : 2 + capDataLen;
        RequireFitsByte(optParamsLen, nameof(BgpOpenMessage.Capabilities), "optional-parameters");

        var payloadSize = 9 + 1 + optParamsLen;
        var totalLength = BgpConstants.MessageHeaderSize + payloadSize;

        WriteHeader(BgpMessageType.Open, totalLength, buffer);

        var p = BgpConstants.MessageHeaderSize;
        buffer[p++] = msg.Version;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[p..], msg.Asn);
        p += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[p..], msg.HoldTime);
        p += 2;
        BinaryPrimitives.WriteUInt32BigEndian(buffer[p..], msg.RouterId);
        p += 4;

        buffer[p++] = (byte)optParamsLen;

        WriteCapabilities(msg.Capabilities, capDataLen, buffer[p..]);

        return totalLength;
    }

    private static int GetOpenPayloadSize(BgpOpenMessage msg)
    {
        if (msg.Capabilities.Count == 0) return 10; // 9 (fixed) + 1 (optParams length byte)
        // Capabilities present: 9 (fixed) + 1 (optParams length byte) + 2 (Capabilities TLV header) + capDataLen
        return 12 + GetCapabilitiesDataLength(msg.Capabilities);
    }

    private static int GetCapabilitiesDataLength(List<BgpCapabilityInfo> capabilities)
    {
        var capDataLen = 0;
        foreach (var cap in capabilities)
            capDataLen += 2 + cap.Data.Length;
        return capDataLen;
    }

    private static void WriteCapabilities(List<BgpCapabilityInfo> capabilities, int capDataLen, Span<byte> buffer)
    {
        if (capabilities.Count == 0) return;

        var p = 0;
        buffer[p++] = 2; // Type: Capabilities
        buffer[p++] = (byte)capDataLen;

        foreach (var cap in capabilities)
        {
            buffer[p++] = cap.Code;
            buffer[p++] = (byte)cap.Data.Length;
            cap.Data.AsSpan().CopyTo(buffer[p..]);
            p += cap.Data.Length;
        }
    }

    private static void RequireFitsByte(int value, string paramName, string field)
    {
        if (value < 0 || value > byte.MaxValue)
            throw new ArgumentOutOfRangeException(paramName, value, $"{field} length must fit in a single byte (0..{byte.MaxValue}).");
    }

    #endregion

    #region KEEPALIVE

    private static int WriteKeepalive(Span<byte> buffer)
    {
        WriteHeader(BgpMessageType.Keepalive, BgpConstants.MessageHeaderSize, buffer);
        return BgpConstants.MessageHeaderSize;
    }

    #endregion

    #region UPDATE

    private static int WriteUpdate(BgpUpdateMessage msg, Span<byte> buffer)
    {
        var effectiveAttrs = MaterializeUpdateAttributes(msg);
        // Validate reserved flag bits on ALL attributes BEFORE writing to buffer so a rejected
        // attribute leaves the caller's span untouched.
        foreach (var attr in effectiveAttrs)
        {
            if ((attr.Flags & BgpConstants.Attribute.FlagReservedMask) != 0)
                throw new ArgumentOutOfRangeException(nameof(msg), attr.Flags,
                    $"Path attribute reserved flag bits 0x{BgpConstants.Attribute.FlagReservedMask:X2} must be zero (RFC 4271 §4.3).");
        }

        var withdrawnLen = GetNlriLength(msg.WithdrawnRoutes);
        var attrsLen = GetAttributesLength(effectiveAttrs);
        var nlriLen = GetNlriLength(msg.Nlri);
        var payloadSize = 2 + withdrawnLen + 2 + attrsLen + nlriLen;
        var totalLength = BgpConstants.MessageHeaderSize + payloadSize;

        WriteHeader(BgpMessageType.Update, totalLength, buffer);

        var p = BgpConstants.MessageHeaderSize;

        // Withdrawn routes
        BinaryPrimitives.WriteUInt16BigEndian(buffer[p..], (ushort)withdrawnLen);
        p += 2;
        foreach (var w in msg.WithdrawnRoutes)
            p += PrefixCodec.Encode(w, buffer[p..]);

        // Path attributes in ascending type-code order (D15). Fast-path skips OrderBy allocation
        // when already sorted (the common case for UpdateCodec builders).
        var attrs = IsSortedByTypeCode(effectiveAttrs)
            ? effectiveAttrs
            : [.. effectiveAttrs.OrderBy(static a => a.TypeCode)];

        BinaryPrimitives.WriteUInt16BigEndian(buffer[p..], (ushort)attrsLen);
        p += 2;
        foreach (var attr in attrs)
            p += WriteAttribute(attr, buffer[p..]);

        // NLRI
        foreach (var nlri in msg.Nlri)
            p += PrefixCodec.Encode(nlri, buffer[p..]);

        return totalLength;
    }

    private static bool IsSortedByTypeCode(List<PathAttribute> attributes)
    {
        for (var i = 1; i < attributes.Count; i++)
        {
            if (attributes[i].TypeCode < attributes[i - 1].TypeCode)
                return false;
        }
        return true;
    }

    private static int GetUpdatePayloadSize(BgpUpdateMessage msg) =>
        2 + GetNlriLength(msg.WithdrawnRoutes) + 2 + GetAttributesLength(MaterializeUpdateAttributes(msg)) + GetNlriLength(msg.Nlri);

    /// <summary>
    /// Returns the UPDATE's path-attribute list, synthesizing MP_REACH_NLRI (14) and/or
    /// MP_UNREACH_NLRI (15) from the typed MP properties whenever <see cref="BgpUpdateMessage.PathAttributes"/>
    /// does not already carry those type codes — ensuring lossless <c>BgpMessageReader → BgpMessageWriter</c>
    /// round-trips without duplicating attributes when callers pre-build them.
    /// </summary>
    private static List<PathAttribute> MaterializeUpdateAttributes(BgpUpdateMessage msg)
    {
        var needsMpReach = msg.MpReachV6 is not null || msg.MpReachV4 is not null;
        var needsMpUnreach = msg.MpUnreachV6 is not null || msg.MpUnreachV4 is not null;
        if (!needsMpReach && !needsMpUnreach)
            return msg.PathAttributes;

        var hasMpReach = false;
        var hasMpUnreach = false;
        foreach (var attr in msg.PathAttributes)
        {
            if (attr.TypeCode == MpReachCodec.MpReachNlriType) hasMpReach = true;
            else if (attr.TypeCode == MpReachCodec.MpUnreachNlriType) hasMpUnreach = true;
        }

        var addReach = needsMpReach && !hasMpReach;
        var addUnreach = needsMpUnreach && !hasMpUnreach;
        if (!addReach && !addUnreach)
            return msg.PathAttributes;

        var result = new List<PathAttribute>(msg.PathAttributes.Count + (addReach ? 1 : 0) + (addUnreach ? 1 : 0));
        result.AddRange(msg.PathAttributes);

        if (addReach)
        {
            if (msg.MpReachV6 is { } reach6)
                result.Add(AttributeHelper.WriteMpReachNlriV6(reach6.NextHop, reach6.Prefixes));
            else if (msg.MpReachV4 is { } reach4)
                result.Add(AttributeHelper.WriteMpReachNlriV4(reach4.NextHop, reach4.Prefixes));
        }

        if (addUnreach)
        {
            if (msg.MpUnreachV6 is { } unreach6)
                result.Add(AttributeHelper.WriteMpUnreachNlriV6(unreach6));
            else if (msg.MpUnreachV4 is { } unreach4)
                result.Add(AttributeHelper.WriteMpUnreachNlriV4(unreach4));
        }

        return result;
    }

    private static int GetNlriLength(List<IpPrefix> prefixes)
    {
        var len = 0;
        foreach (var p in prefixes)
            len += 1 + (p.Length + 7) / 8;
        return len;
    }

    /// <summary>
    /// Whether an attribute is serialized with the two-octet length field. RFC 4271 §4.3 lets the
    /// Extended Length bit select the field width independently of the value length — it is only
    /// <em>required</em> above 255 octets, not forbidden below — so a caller-supplied flag is
    /// honoured rather than ignored.
    /// <para>
    /// The single source of truth for both <see cref="GetAttributesLength"/> and
    /// <see cref="WriteAttribute"/>: deriving it separately from <c>Data.Length &gt; 255</c>
    /// while writing the flags byte through verbatim used to produce a TLV whose flags declared
    /// a two-octet length field followed by a one-octet one, for an attribute arriving with 0x10
    /// already set and a value of 255 octets or fewer.
    /// </para>
    /// </summary>
    private static bool UsesExtendedLength(PathAttribute attr) =>
        attr.Data.Length > 255 || (attr.Flags & BgpConstants.Attribute.FlagExtendedLength) != 0;

    /// <summary>Computes the encoded attribute-section size using normal or extended length for each attribute.</summary>
    private static int GetAttributesLength(List<PathAttribute> attributes)
    {
        var len = 0;
        foreach (var attr in attributes)
        {
            len += 2; // flags + type code
            len += UsesExtendedLength(attr) ? 2 : 1; // length field width
            len += attr.Data.Length;
        }
        return len;
    }

    /// <summary>Encodes one path-attribute TLV, rejecting reserved flag bits and lengths that exceed the selected header form.</summary>
    private static int WriteAttribute(PathAttribute attr, Span<byte> buffer)
    {
        // RFC 4271 §4.3: the lower-order four bits "MUST be zero when sent and MUST be ignored
        // when received". This is the send half, and it is ours to enforce — a caller handing us
        // a reserved bit is a local bug, not peer input. (The receive half belongs to
        // BgpMessageReader.ParseAttribute, which ignores these bits rather than rejecting them.)
        // Checked BEFORE anything is written so a rejected attribute leaves the caller's span
        // untouched, matching WriteOpen's RequireFitsByte guard.
        if ((attr.Flags & BgpConstants.Attribute.FlagReservedMask) != 0)
            throw new ArgumentOutOfRangeException(nameof(attr), attr.Flags,
                $"Path attribute reserved flag bits 0x{BgpConstants.Attribute.FlagReservedMask:X2} must be zero (RFC 4271 §4.3).");

        var extended = UsesExtendedLength(attr);

        var p = 0;
        // Emit the flag that matches the field actually written. Above 255 octets the bit is
        // required, so set it even when the caller left it clear.
        buffer[p++] = extended ? (byte)(attr.Flags | BgpConstants.Attribute.FlagExtendedLength) : attr.Flags;
        buffer[p++] = attr.TypeCode;

        if (extended)
        {
            BinaryPrimitives.WriteUInt16BigEndian(buffer[p..], (ushort)attr.Data.Length);
            p += 2;
        }
        else
        {
            buffer[p++] = (byte)attr.Data.Length;
        }

        attr.Data.AsSpan().CopyTo(buffer[p..]);
        return p + attr.Data.Length;
    }

    #endregion

    #region NOTIFICATION

    private static int WriteNotification(BgpNotificationMessage msg, Span<byte> buffer)
    {
        var totalLength = BgpConstants.MessageHeaderSize + 2 + (msg.Data?.Length ?? 0);
        WriteHeader(BgpMessageType.Notification, totalLength, buffer);

        var p = BgpConstants.MessageHeaderSize;
        buffer[p++] = msg.ErrorCode;
        buffer[p++] = msg.SubErrorCode;

        if (msg.Data is { Length: > 0 })
        {
            msg.Data.AsSpan().CopyTo(buffer[p..]);
        }

        return totalLength;
    }

    private static int WriteRouteRefresh(BgpRouteRefreshMessage msg, Span<byte> buffer)
    {
        var totalLength = BgpConstants.MessageHeaderSize + 4;
        WriteHeader(BgpMessageType.RouteRefresh, totalLength, buffer);
        BinaryPrimitives.WriteUInt16BigEndian(buffer[BgpConstants.MessageHeaderSize..], msg.Afi);
        buffer[BgpConstants.MessageHeaderSize + 2] = msg.Reserved;
        buffer[BgpConstants.MessageHeaderSize + 3] = msg.Safi;
        return totalLength;
    }

    #endregion
}
