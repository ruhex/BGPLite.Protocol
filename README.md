# BGPLite.Protocol

[![NuGet](https://img.shields.io/nuget/v/BGPLite.Protocol.svg)](https://www.nuget.org/packages/BGPLite.Protocol)
[![CI](https://github.com/ruhex/BGPLite.Protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/ruhex/BGPLite.Protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency, BCL-only BGP-4 protocol library for .NET (`net10.0`).

`BGPLite.Protocol` provides the BGP-4 wire codecs, OPEN/capability negotiation, RFC 7606 error handling, a reusable passive session FSM engine, and transport abstractions with **zero external NuGet dependencies**.

## Installation

```bash
dotnet add package BGPLite.Protocol
```

NuGet package: https://www.nuget.org/packages/BGPLite.Protocol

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

## Architecture

- `BGPLite.Protocol` — Primitives, wire codecs, OPEN negotiation, and RFC policy seams.
- `BGPLite.Protocol.Session` — Passive session FSM (`BgpProtocolSession`), framing (`BgpFrameChannel`), outbound batching (`BgpOutboundUpdateWriter`), callbacks (`IBgpSessionHandler`), diagnostics (`IBgpSessionDiagnostics`).
- `BGPLite.Protocol.Transport` — Transport abstraction (`IBgpConnection`, `SocketBgpConnection`, `TcpMd5`).

## Quick Start

```csharp
using BGPLite.Protocol;
using BGPLite.Protocol.Session;
using BGPLite.Protocol.Transport;

sealed class LoggingHandler : IBgpSessionHandler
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
        Role = BgpSessionRole.Auto,
        ErrorPolicy = BgpProtocolErrorPolicy.RfcStrict,
    },
    handler: new LoggingHandler());

await session.RunAsync(cancellationToken);
```

## Build, Test, and Pack

```bash
dotnet restore BGPLite.Protocol.sln
dotnet build BGPLite.Protocol.sln -c Release --no-restore
dotnet test BGPLite.Protocol.Tests/BGPLite.Protocol.Tests.csproj -c Release --no-build
dotnet pack BGPLite.Protocol/BGPLite.Protocol.csproj -c Release --no-build -o ./artifacts
```

## License

MIT — see [LICENSE](LICENSE).
