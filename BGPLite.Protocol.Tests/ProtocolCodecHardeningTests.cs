using System.Buffers.Binary;
using System.Net;
using BGPLite.Protocol.Transport;

namespace BGPLite.Protocol.Tests;

public class ProtocolCodecHardeningTests
{
    private static byte[] Serialize(BgpMessage msg)
    {
        var buf = new byte[BgpMessageWriter.GetBufferSize(msg)];
        var n = BgpMessageWriter.WriteMessage(msg, buf);
        return buf[..n];
    }

    [Fact]
    public void BgpMessageWriter_RoundTrips_MpReachV4_And_MpUnreachV4()
    {
        var reachPrefix = new IpPrefix(0xC0000200, 24);
        var unreachPrefix = new IpPrefix(0xC6336400, 24);
        var update = new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildV6UpdateAttributes(65001, true, []),
            MpReachV4 = new MpReachCodec.MpReachV4(0xC0000201u, [reachPrefix]),
            MpUnreachV4 = [unreachPrefix],
        };

        var wire = Serialize(update);
        var parsed = Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(wire));

        Assert.NotNull(parsed.MpReachV4);
        var reach = parsed.MpReachV4.Value;
        Assert.Equal(0xC0000201u, reach.NextHop);
        Assert.Equal([reachPrefix], reach.Prefixes);
        Assert.NotNull(parsed.MpUnreachV4);
        Assert.Equal([unreachPrefix], parsed.MpUnreachV4);
    }

    [Fact]
    public void BgpMessageWriter_RoundTrips_MpReachV6_And_MpUnreachV6()
    {
        var nh = BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::1"));
        var reachPrefix = new IpPrefix(IPAddress.Parse("2001:db8:1::"), 48);
        var unreachPrefix = new IpPrefix(IPAddress.Parse("2001:db8:2::"), 48);
        var update = new BgpUpdateMessage
        {
            PathAttributes = UpdateCodec.BuildV6UpdateAttributes(65001, true, []),
            MpReachV6 = new MpReachCodec.MpReachV6(nh, [reachPrefix]),
            MpUnreachV6 = [unreachPrefix],
        };

        var wire = Serialize(update);
        var parsed = Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(wire));

        Assert.NotNull(parsed.MpReachV6);
        var reach = parsed.MpReachV6.Value;
        Assert.Equal(nh, reach.NextHop);
        Assert.Equal([reachPrefix], reach.Prefixes);
        Assert.NotNull(parsed.MpUnreachV6);
        Assert.Equal([unreachPrefix], parsed.MpUnreachV6);
    }

    [Fact]
    public void BgpMessageWriter_DoesNotDuplicateExistingMpAttributes()
    {
        var nh = BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::1"));
        var prefix = new IpPrefix(IPAddress.Parse("2001:db8:1::"), 48);
        var attrs = UpdateCodec.WithMpReachV6Attribute(
            UpdateCodec.BuildV6UpdateAttributes(65001, true, []), nh, [prefix]);
        var update = new BgpUpdateMessage
        {
            PathAttributes = attrs,
            MpReachV6 = new MpReachCodec.MpReachV6(nh, [prefix]),
        };

        var wire = Serialize(update);
        // If duplicated, ReadMessage would throw duplicate MP_REACH_NLRI (3/1).
        var parsed = Assert.IsType<BgpUpdateMessage>(BgpMessageReader.ReadMessage(wire));
        Assert.NotNull(parsed.MpReachV6);
        Assert.Equal([prefix], parsed.MpReachV6.Value.Prefixes);
    }

    [Fact]
    public void BgpMessageReader_MalformedMpReach_FollowedByDuplicateMpReach_ThrowsSessionReset()
    {
        // RFC 7606 §3(g): duplicate MP_REACH_NLRI mandates session reset (3/1) even if the first
        // occurrence had a malformed value (which would otherwise allow RFC 7606 §3(j) disable).
        var malformedMpReach = new PathAttribute
        {
            Flags = BgpConstants.Attribute.FlagOptional,
            TypeCode = MpReachCodec.MpReachNlriType,
            Data = [0x00, 0x02, 0x01, 0x05] // AFI=2/SAFI=1, invalid NH len=5
        };
        var secondMpReach = AttributeHelper.WriteMpReachNlriV6(
            BgpConstants.ToUInt128(IPAddress.Parse("2001:db8::1")),
            [new IpPrefix(IPAddress.Parse("2001:db8::"), 32)]);

        var wire = Serialize(new BgpUpdateMessage
        {
            PathAttributes = [malformedMpReach, secondMpReach],
        });

        var ex = Assert.Throws<BgpParseException>(() => BgpMessageReader.ReadMessage(wire));
        Assert.IsNotType<BgpMpParseException>(ex);
        Assert.True(ex.SessionResetRequired);
        Assert.Equal(BgpConstants.Error.UpdateMessageError, ex.ErrorCode);
        Assert.Equal(BgpConstants.SubError.MalformedAttributeList, ex.SubErrorCode);
    }

    [Fact]
    public void AttributeHelper_WriteAsPath_TwoByte_RejectsFourByteAsn()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            AttributeHelper.WriteAsPath([65536u], fourByteAsn: false));
    }

    [Fact]
    public void AttributeHelper_GuardsLengthAndEnumBounds()
    {
        Assert.Throws<BgpParseException>(() =>
            AttributeHelper.ReadOrigin(new PathAttribute { TypeCode = BgpConstants.Attribute.Origin, Data = [] }));
        Assert.Throws<BgpParseException>(() =>
            AttributeHelper.ReadOrigin(new PathAttribute { TypeCode = BgpConstants.Attribute.Origin, Data = [0, 1] }));
        Assert.Throws<BgpParseException>(() =>
            AttributeHelper.ReadNextHop(new PathAttribute { TypeCode = BgpConstants.Attribute.NextHop, Data = [1, 2, 3] }));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            AttributeHelper.WriteOrigin((BgpOrigin)99));
    }

    [Fact]
    public void IpPrefix_Mask_RejectsOutOfRangeLengths()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => IpPrefix.Mask(33, isIpv4: true));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpPrefix.Mask(129, isIpv4: false));
        Assert.Equal(UInt128.Zero, IpPrefix.Mask(0, isIpv4: true));
        Assert.Equal(UInt128.Zero, IpPrefix.Mask(0, isIpv4: false));
    }

    [Fact]
    public void CommunityCodec_Parse_RejectsNullSignsAndWhitespace()
    {
        Assert.Throws<ArgumentNullException>(() => CommunityCodec.Parse(null!));
        Assert.Throws<FormatException>(() => CommunityCodec.Parse("+65001:100"));
        Assert.Throws<FormatException>(() => CommunityCodec.Parse("65001:+100"));
        Assert.Throws<FormatException>(() => CommunityCodec.Parse(" 65001:100"));
        Assert.Throws<FormatException>(() => CommunityCodec.Parse("65001:100 "));
    }

    [Fact]
    public void BgpCapabilityInfo_ReadAsn_RejectsWrongLength()
    {
        var cap = new BgpCapabilityInfo { Code = BgpConstants.Capability.FourOctetAsn, Data = [1, 2] };
        Assert.Throws<InvalidOperationException>(() => cap.ReadAsn());
    }

    [Fact]
    public void OpenNegotiator_RejectsLocalHoldTimeAboveUshortMax_AndAsTransLocalAsn()
    {
        var open = OpenNegotiator.BuildLocalOpen(65002, 0x0A000002, 90);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OpenNegotiator.Validate(open, null, 0x0A000001, 70000));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            OpenNegotiator.BuildLocalOpen(BgpConstants.AsPath.AsTrans, 0x0A000001, 90));
    }

    [Fact]
    public void UpdateCodec_ValidateNextHopSemantics_RejectsFullZeroSlashEight()
    {
        var ex = Assert.Throws<BgpNotificationException>(() =>
            UpdateCodec.ValidateNextHopSemantics(0x00010203u, localRouterId: null));
        Assert.Equal(BgpConstants.SubError.InvalidNextHopAttribute, ex.SubErrorCode);
    }

    [Fact]
    public void UpdateCodec_BuildPathAttributes_KeepsAscendingTypeCodeOrderWithAdditionalAttributes()
    {
        var attrs = UpdateCodec.BuildPathAttributes(new BgpOutboundPathAttributes
        {
            Origin = BgpOrigin.Igp,
            AsPath = [65001u],
            NextHop = 0xC0000201,
            Communities = [CommunityCodec.Parse("65001:100")],
            AdditionalAttributes =
            [
                new PathAttribute { Flags = BgpConstants.Attribute.FlagTransitive, TypeCode = BgpConstants.Attribute.AtomicAggregate, Data = [] }
            ],
        });

        for (var i = 1; i < attrs.Count; i++)
            Assert.True(attrs[i - 1].TypeCode <= attrs[i].TypeCode,
                $"Expected ascending type codes, got {attrs[i - 1].TypeCode} before {attrs[i].TypeCode}");
    }

    [Fact]
    public void BgpMessageWriter_ShortBuffer_ThrowsWithoutMutatingBuffer()
    {
        var sentinel = new byte[10];
        Array.Fill(sentinel, (byte)0xAA);

        Assert.Throws<ArgumentException>(() =>
            BgpMessageWriter.WriteMessage(BgpKeepaliveMessage.Instance, sentinel));
        Assert.All(sentinel, b => Assert.Equal((byte)0xAA, b));
    }

    [Fact]
    public void TcpMd5_WriteSockaddr_Ipv6_IncludesScopeId_AndValidatesPassword()
    {
        var ep = new IPEndPoint(IPAddress.Parse("fe80::1%42"), BgpConstants.BgpPort);
        Span<byte> storage = stackalloc byte[128];
        TcpMd5.WriteSockaddr(ep, storage);

        Assert.Equal((ushort)10, BinaryPrimitives.ReadUInt16LittleEndian(storage[..2])); // AF_INET6
        Assert.Equal(42u, BitConverter.ToUInt32(storage.Slice(24, 4)));

        Assert.False(TcpMd5.IsValidPassword(null));
        Assert.False(TcpMd5.IsValidPassword(""));
        Assert.True(TcpMd5.IsValidPassword(new string('a', TcpMd5.PasswordMaxBytes)));
        Assert.False(TcpMd5.IsValidPassword(new string('a', TcpMd5.PasswordMaxBytes + 1)));
    }
}
