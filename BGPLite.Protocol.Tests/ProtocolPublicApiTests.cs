using System.Reflection;
using System.Text.RegularExpressions;
using BGPLite.Protocol;

namespace BGPLite.Protocol.Tests;

/// <summary>
/// Pins the public API surface and BCL-only leaf invariant of <c>BGPLite.Protocol</c> as a
/// standalone self-contained NuGet library (#271). Any accidental public type, non-BCL dependency,
/// namespace drift, or app-internal XML doc reference fails loudly here.
/// </summary>
public class ProtocolPublicApiTests
{
    private static readonly Assembly ProtocolAssembly = typeof(BgpConstants).Assembly;

    private static readonly string[] ExpectedPublicTypes =
    [
        "BGPLite.Protocol.AsPathSegment",
        "BGPLite.Protocol.AttributeHelper",
        "BGPLite.Protocol.BgpCapabilityInfo",
        "BGPLite.Protocol.BgpConstants",
        "BGPLite.Protocol.BgpFsmState",
        "BGPLite.Protocol.BgpGracefulRestartCapability",
        "BGPLite.Protocol.BgpKeepaliveMessage",
        "BGPLite.Protocol.BgpLocalCapabilities",
        "BGPLite.Protocol.BgpMessage",
        "BGPLite.Protocol.BgpMessageReader",
        "BGPLite.Protocol.BgpMessageType",
        "BGPLite.Protocol.BgpMessageWriter",
        "BGPLite.Protocol.BgpMpParseException",
        "BGPLite.Protocol.BgpNotificationException",
        "BGPLite.Protocol.BgpNotificationMessage",
        "BGPLite.Protocol.BgpOpenMessage",
        "BGPLite.Protocol.BgpOrigin",
        "BGPLite.Protocol.BgpOutboundPathAttributes",
        "BGPLite.Protocol.BgpParseException",
        "BGPLite.Protocol.BgpProtocolErrorAction",
        "BGPLite.Protocol.BgpProtocolErrorContext",
        "BGPLite.Protocol.BgpProtocolErrorKind",
        "BGPLite.Protocol.BgpProtocolErrorPolicy",
        "BGPLite.Protocol.BgpRouteRefreshMessage",
        "BGPLite.Protocol.BgpSessionRole",
        "BGPLite.Protocol.BgpUpdateMessage",
        "BGPLite.Protocol.BgpUpdateValidationOptions",
        "BGPLite.Protocol.CapabilityHelper",
        "BGPLite.Protocol.CommunityCodec",
        "BGPLite.Protocol.CommunitySetComparer",
        "BGPLite.Protocol.CommunitySetPairComparer",
        "BGPLite.Protocol.IBgpProtocolErrorPolicy",
        "BGPLite.Protocol.IpPrefix",
        "BGPLite.Protocol.LargeCommunitySetComparer",
        "BGPLite.Protocol.MpReachCodec",
        "BGPLite.Protocol.OpenNegotiation",
        "BGPLite.Protocol.OpenNegotiator",
        "BGPLite.Protocol.PathAttribute",
        "BGPLite.Protocol.PrefixCidr",
        "BGPLite.Protocol.PrefixCodec",
        "BGPLite.Protocol.Session.BgpFrameChannel",
        "BGPLite.Protocol.Session.BgpInboundUpdate",
        "BGPLite.Protocol.Session.BgpOutboundRoute",
        "BGPLite.Protocol.Session.BgpOutboundUpdateWriter",
        "BGPLite.Protocol.Session.BgpProtocolSession",
        "BGPLite.Protocol.Session.BgpSessionContext",
        "BGPLite.Protocol.Session.BgpSessionOptions",
        "BGPLite.Protocol.Session.BgpTeardownSummary",
        "BGPLite.Protocol.Session.IBgpSessionDiagnostics",
        "BGPLite.Protocol.Session.IBgpSessionHandler",
        "BGPLite.Protocol.Session.InboundUpdateAction",
        "BGPLite.Protocol.Session.Ipv6SuppressionReason",
        "BGPLite.Protocol.Session.NullBgpSessionDiagnostics",
        "BGPLite.Protocol.Session.NullBgpSessionHandler",
        "BGPLite.Protocol.Session.OutboundReconcileResult",
        "BGPLite.Protocol.Session.OutboundSendResult",
        "BGPLite.Protocol.Session.OutboundWithdrawResult",
        "BGPLite.Protocol.Session.OversizeUpdateDrop",
        "BGPLite.Protocol.Transport.IBgpConnection",
        "BGPLite.Protocol.Transport.SocketBgpConnection",
        "BGPLite.Protocol.Transport.TcpMd5",
        "BGPLite.Protocol.UpdateCodec",
    ];

    [Fact]
    public void ProtocolAssembly_IsPureBclLeaf()
    {
        var referenced = ProtocolAssembly.GetReferencedAssemblies();

        Assert.DoesNotContain(referenced, a => a.Name!.StartsWith("BGPLite", StringComparison.Ordinal));
        Assert.All(referenced, a => Assert.True(
            a.Name!.StartsWith("System", StringComparison.Ordinal)
                || a.Name == "netstandard"
                || a.Name == "Microsoft.NETCore.App",
            $"BGPLite.Protocol must not reference '{a.Name}' — it must stay 100% BCL-only."));
    }

    [Fact]
    public void PublicTopLevelTypes_MatchApprovedSurface()
    {
        var actual = ProtocolAssembly
            .GetExportedTypes()
            .Where(t => !t.IsNested)
            .Select(t => t.FullName!)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(ExpectedPublicTypes, actual);
    }

    [Fact]
    public void PublicTypes_LiveUnderProtocolNamespace()
    {
        var exported = ProtocolAssembly.GetExportedTypes();

        Assert.All(exported, t => Assert.True(
            t.Namespace is not null &&
            (t.Namespace == "BGPLite.Protocol" || t.Namespace.StartsWith("BGPLite.Protocol.", StringComparison.Ordinal)),
            $"Public type '{t.FullName}' must reside in BGPLite.Protocol or a sub-namespace."));
    }

    [Fact]
    public void PublicMemberSignatures_ExposeOnlyBclAndProtocolTypes()
    {
        var violations = new List<string>();
        foreach (var type in ProtocolAssembly.GetExportedTypes())
        {
            foreach (var prop in type.GetProperties(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
                CheckType(prop.PropertyType, $"{type.FullName}.{prop.Name}", violations);

            foreach (var field in type.GetFields(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
                CheckType(field.FieldType, $"{type.FullName}.{field.Name}", violations);

            foreach (var ctor in type.GetConstructors(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
                foreach (var p in ctor.GetParameters())
                    CheckType(p.ParameterType, $"{type.FullName}.ctor({p.Name})", violations);

            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                if (method.IsSpecialName) continue;
                CheckType(method.ReturnType, $"{type.FullName}.{method.Name} return", violations);
                foreach (var p in method.GetParameters())
                    CheckType(p.ParameterType, $"{type.FullName}.{method.Name}({p.Name})", violations);
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void XmlDocumentation_DoesNotReferenceAppInternalTypes()
    {
        var xmlPath = Path.ChangeExtension(ProtocolAssembly.Location, ".xml");
        Assert.True(File.Exists(xmlPath), $"Expected generated XML documentation at '{xmlPath}'.");

        var content = File.ReadAllText(xmlPath);
        string[] forbiddenAppSymbols =
        [
            "BgpSession",
            "RouteAssembler",
            "PeerStore",
            "ManagementApi",
            "RouteTable",
            "BgpConfig",
            "PrefixListParser",
            "ParseCustomPrefix",
            "BGPLite.Server",
            "BGPLite.Api",
            "BGPLite.Providers",
            "BGPLite.Routing",
            "BGPLite.Configuration",
            "BGPLite.Contracts",
        ];

        foreach (var symbol in forbiddenAppSymbols)
        {
            Assert.False(
                Regex.IsMatch(content, $@"\b{Regex.Escape(symbol)}\b", RegexOptions.CultureInvariant),
                $"Protocol XML documentation should not reference app-layer symbol '{symbol}'.");
        }
    }

    private static void CheckType(Type type, string member, List<string> violations)
    {
        if (type.IsByRef || type.IsArray || type.IsPointer)
        {
            CheckType(type.GetElementType()!, member, violations);
            return;
        }

        if (type.IsGenericType && !type.IsGenericTypeDefinition)
        {
            CheckType(type.GetGenericTypeDefinition(), member, violations);
            foreach (var arg in type.GetGenericArguments())
                CheckType(arg, member, violations);
            return;
        }

        if (type.IsGenericParameter)
            return;

        var asmName = type.Assembly.GetName().Name ?? string.Empty;
        var allowed = asmName == "BGPLite.Protocol"
            || asmName.StartsWith("System", StringComparison.Ordinal)
            || asmName == "netstandard"
            || asmName == "Microsoft.NETCore.App";

        if (!allowed)
            violations.Add($"{member} exposes '{type.FullName}' from '{asmName}'");
    }
}
