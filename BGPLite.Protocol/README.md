# BGPLite.Protocol

Zero-dependency, BCL-only BGP-4 protocol library for .NET (`net10.0`).

`BGPLite.Protocol` implements the BGP-4 wire protocol, capability/OPEN negotiation, RFC 7606 error handling, a reusable passive session FSM engine, and transport abstractions without taking any third-party NuGet dependencies (no logging, DI, hosting, or database packages).

## Installation

```bash
dotnet add package BGPLite.Protocol
```

Source repository: https://github.com/ruhex/BGPLite.Protocol

## Supported RFCs

- **RFC 4271** — BGP-4 base protocol (OPEN, UPDATE, KEEPALIVE, NOTIFICATION, Hold/Keepalive timers, FSM)
- **RFC 5492** — Capabilities advertisement
- **RFC 6793** — 4-octet AS numbers (`AS4_PATH`, `AS4_AGGREGATOR`, `AS_TRANS`)
- **RFC 4760 / RFC 2545** — Multiprotocol Extensions (`MP_REACH_NLRI`, `MP_UNREACH_NLRI` for IPv4 & IPv6 Unicast)
- **RFC 7606** — Revised UPDATE error handling (treat-as-withdraw, attribute discard, AFI/SAFI disable, session reset)
- **RFC 7607** — AS 0 rejection
- **RFC 1997 / RFC 8092** — Standard and Large BGP Communities
- **RFC 2918** — Route Refresh
- **RFC 4724** — Graceful Restart capability & End-of-RIB markers
- **RFC 4486** — Cease NOTIFICATION subcodes
- **RFC 2385** — TCP-MD5 (`TCP_MD5SIG` on Linux)

## Namespaces

- `BGPLite.Protocol` — Primitives (`IpPrefix`, `PrefixCidr`, `CommunityCodec`, `LargeCommunityCodec`), wire codecs (`BgpMessageReader`, `BgpMessageWriter`, `UpdateCodec`, `MpReachCodec`, `AttributeHelper`, `OpenNegotiator`), and RFC policy abstractions (`BgpSessionRole`, `IBgpProtocolErrorPolicy`, `BgpUpdateValidationOptions`, `BgpOutboundPathAttributes`).
- `BGPLite.Protocol.Session` — Passive BGP session engine (`BgpProtocolSession`), framing channel (`BgpFrameChannel`), outbound batch writer (`BgpOutboundUpdateWriter`), callbacks (`IBgpSessionHandler`), and diagnostics (`IBgpSessionDiagnostics`).
- `BGPLite.Protocol.Transport` — Stream/socket transport seam (`IBgpConnection`, `SocketBgpConnection`, `TcpMd5`).

## Quick Start

### 1. Encoding and decoding BGP messages

```csharp
using BGPLite.Protocol;

var open = OpenNegotiator.BuildLocalOpen(
    localAsn: 65001,
    localRouterId: 0xC0000201, // 192.0.2.1
    localHoldTime: 90);

var buffer = new byte[BgpMessageWriter.GetBufferSize(open)];
var written = BgpMessageWriter.WriteMessage(open, buffer);
var decoded = (BgpOpenMessage)BgpMessageReader.ReadMessage(buffer.AsSpan(0, written));
```

### 2. Running a passive BGP session

```csharp
using System.Net.Sockets;
using BGPLite.Protocol;
using BGPLite.Protocol.Session;
using BGPLite.Protocol.Transport;

sealed class MyHandler : IBgpSessionHandler
{
    public ValueTask<InboundUpdateAction> OnUpdateReceivedAsync(
        BgpSessionContext context, BgpInboundUpdate update, CancellationToken ct)
    {
        foreach (var prefix in update.ClassicNlri)
            Console.WriteLine($"Learned {prefix} via AS {context.Negotiation.RemoteAsn}");
        return ValueTask.FromResult(InboundUpdateAction.Continue);
    }
}

using var connection = new SocketBgpConnection(acceptedSocket);
using var session = new BgpProtocolSession(
    connection,
    new BgpSessionOptions
    {
        LocalAsn = 65001,
        LocalRouterId = 0xC0000201,
        HoldTimeSeconds = 90,
        Role = BgpSessionRole.Auto, // Infers eBGP vs iBGP from ASN
        ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
    },
    handler: new MyHandler());

await session.RunAsync(cancellationToken);
```

## Policy Customization

By default, `BgpProtocolSession` enforces strict RFC behavior (`BgpProtocolErrorPolicy.RfcStrict`). Applications with specialized operational requirements (such as route servers that prefer session survivability over reset on certain malformed optional/unrecognized attributes) can supply a custom `IBgpProtocolErrorPolicy` via `BgpProtocolErrorPolicy.Create(...)` and hook telemetry/logging via `IBgpSessionDiagnostics`.

## License

MIT
