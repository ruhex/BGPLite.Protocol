# BGPLite.Protocol — AI Agent Reference

## Core purpose

`BGPLite.Protocol` is a standalone, zero-dependency, BCL-only BGP-4 protocol library for .NET (`net10.0`). It ships as a self-contained NuGet package providing BGP-4 wire codecs, OPEN/capability negotiation, RFC 7606 error handling, a reusable passive session FSM engine, and transport abstractions.

Treat this document as operational guidance, never as a substitute for inspecting the current source code and tests. When in doubt, current code, executable contract tests (`ProtocolPublicApiTests`), and the governing RFCs win.

---

## Non-negotiable library invariants

Every change to this repository MUST preserve these four invariants:

1. **100% BCL-only leaf (zero NuGet dependencies).** `BGPLite.Protocol.csproj` must NEVER add `<PackageReference>` items — no `Microsoft.Extensions.Logging.Abstractions`, no DI, no Hosting, no JSON/YAML/DB packages. Diagnostics go through `IBgpSessionDiagnostics`; callbacks go through `IBgpSessionHandler`. Enforced by `ProtocolPublicApiTests.ProtocolAssembly_IsPureBclLeaf`.
2. **Strict RFC by default.** Default behavior (`BgpProtocolErrorPolicy.RfcStrict`, `BgpUpdateValidationOptions.Default`, `BgpSessionRole.Auto`) MUST follow the applicable RFCs. Product- or deployment-specific deviations belong in consumer-provided policies (`IBgpProtocolErrorPolicy`, `BgpUpdateValidationOptions`, `IBgpSessionHandler`), never hardcoded into the library.
3. **Application-agnostic public surface and XML docs.** No route-table, config-file, database, HTTP API, or route-server concepts may leak into types, parameters, or XML comments. Enforced by `ProtocolPublicApiTests.XmlDocumentation_DoesNotReferenceAppInternalTypes`.
4. **Pinned public API surface.** Every public top-level type must reside under `BGPLite.Protocol` (or a sub-namespace), expose only BCL and `BGPLite.Protocol` types in its signatures, and be explicitly registered in `ProtocolPublicApiTests.ExpectedPublicTypes`. Never widen visibility casually.

---

## Tech stack & toolchain

- Language / SDK: C# on `.NET 10` (`global.json` is the source of truth)
- Target framework: `net10.0` (nullable enabled, implicit usings, XML doc generation, deterministic builds)
- Tests: xUnit (`BGPLite.Protocol.Tests`, referencing only `BGPLite.Protocol`)
- CI / Release: `.github/workflows/ci.yml` (restore, Release build, test, pack) and `.github/workflows/release.yml` (tag `v*` → pack, GitHub Release, optional NuGet.org push)

---

## Repository layout

| Path | Responsibility |
|---|---|
| `BGPLite.Protocol/` | Main library (NuGet package `BGPLite.Protocol`) |
| `BGPLite.Protocol/BgpConstants.cs` | Wire constants: ports, header/marker sizes, error codes/subcodes, attribute types, AFI/SAFI, capabilities |
| `BGPLite.Protocol/IpPrefix.cs`, `PrefixCidr.cs`, `PrefixCodec.cs` | Canonical IPv4/IPv6 prefix representation (`UInt128` + `IsIpv4`), strict CIDR parsing, wire prefix codec |
| `BGPLite.Protocol/BgpMessage*.cs`, `PathAttribute.cs`, `AsPathSegment.cs`, `BgpOrigin.cs`, `BgpFsmState.cs` | Wire message models, framing/body reader (`BgpMessageReader`), span-based writer (`BgpMessageWriter`) |
| `BGPLite.Protocol/AttributeHelper.cs`, `UpdateCodec.cs`, `MpReachCodec.cs`, `CommunityCodec.cs` | Path attribute codecs (ORIGIN, AS_PATH, AS4_PATH, NEXT_HOP, MED, LOCAL_PREF, COMMUNITY, LARGE_COMMUNITY, AGGREGATOR, MP_REACH/MP_UNREACH v4/v6) and RFC 7606 validation |
| `BGPLite.Protocol/OpenNegotiator.cs`, `CapabilityHelper.cs`, `BgpCapabilityInfo.cs` | OPEN validation, local OPEN builder, capability intersection (4-octet ASN, MP-BGP, Route Refresh, Graceful Restart) |
| `BGPLite.Protocol/BgpSessionRole.cs`, `BgpProtocolErrorPolicy.cs`, `BgpUpdateValidationOptions.cs`, `BgpOutboundPathAttributes.cs`, `BgpNotificationException.cs` | Extensible RFC policy seams and general outbound attribute builder |
| `BGPLite.Protocol/Session/` | Passive BGP FSM engine (`BgpProtocolSession`), serialized framing channel (`BgpFrameChannel`), batched outbound writer (`BgpOutboundUpdateWriter`), options (`BgpSessionOptions`), handler seam (`IBgpSessionHandler`), diagnostics seam (`IBgpSessionDiagnostics`) |
| `BGPLite.Protocol/Transport/` | Transport seam (`IBgpConnection`), socket adapter with send timeout & fault latch (`SocketBgpConnection`), Linux TCP-MD5 helper (`TcpMd5`) |
| `BGPLite.Protocol.Tests/` | Standalone xUnit test suite (public API contracts, codecs, negotiation, framing, outbound writer, FSM, hardening) |

---

## Build, test, format, and pack commands

```bash
# restore (pin public nuget.org if local machine has unreachable private feeds)
dotnet restore BGPLite.Protocol.sln --source https://api.nuget.org/v3/index.json

# build (Release)
dotnet build BGPLite.Protocol.sln -c Release --no-restore

# run full test suite (~250 ms)
dotnet test BGPLite.Protocol.Tests/BGPLite.Protocol.Tests.csproj -c Release --no-build

# run targeted tests
dotnet test BGPLite.Protocol.Tests/BGPLite.Protocol.Tests.csproj -c Release --no-build --filter "FullyQualifiedName~BgpProtocolSessionTests"

# format only changed files
dotnet format BGPLite.Protocol.sln --no-restore --include <changed files>

# verify NuGet package generation (use a temp dir outside the repo)
dotnet pack BGPLite.Protocol/BGPLite.Protocol.csproj -c Release --no-build -o /tmp/bgplite-protocol-nupkg
```

After every code change:
1. Build in Release (`dotnet build BGPLite.Protocol.sln -c Release --no-restore`).
2. Run the full test suite (it takes ~250 ms — always run all tests, not just a subset).
3. If public types, XML docs, or `.csproj` changed, verify `ProtocolPublicApiTests` and `dotnet pack`.
4. Run `dotnet format` on modified `.cs` files only; avoid unrelated formatting churn.

---

## BGP protocol correctness rules

BGP protocol bugs cause route leaks, blackholes, or session flapping. Correctness always beats cleverness.

### Governing RFCs

Consult the applicable RFC before changing wire behavior — never guess from existing code or comments alone:

- **RFC 4271** — BGP-4 base protocol (framing, OPEN, UPDATE, KEEPALIVE, NOTIFICATION, Hold/Keepalive timers, FSM)
- **RFC 5492** — Capabilities advertisement
- **RFC 6793** — 4-octet AS numbers (`AS4_PATH`, `AS4_AGGREGATOR`, `AS_TRANS`)
- **RFC 4760 / RFC 2545** — Multiprotocol Extensions (`MP_REACH_NLRI`, `MP_UNREACH_NLRI`, IPv6 global vs link-local next hop)
- **RFC 7606** — Revised UPDATE error handling (treat-as-withdraw, attribute discard, AFI/SAFI disable, session reset)
- **RFC 7607** — AS 0 rejection
- **RFC 1997 / RFC 8092** — Standard and Large BGP Communities
- **RFC 2918** — Route Refresh
- **RFC 4724** — Graceful Restart capability & End-of-RIB markers
- **RFC 4486** — Cease NOTIFICATION subcodes
- **RFC 2385** — TCP-MD5 (`TCP_MD5SIG`, Linux only)

### Wire & codec invariants

- **Header validation order (RFC 4271 §6.1):** Validate the 16-byte Marker (`1/1` Connection Not Synchronized) **before** Message Length (`1/2` Bad Message Length), and Length **before** Type (`1/3` Bad Message Type).
- **OPEN validation & negotiation (RFC 4271 §4.2/§6.2, RFC 6793 §4.1, RFC 7607):**
  - Reject BGP version != 4 with `2/1` and data `[0x00, 0x04]`.
  - Reject peer ASN 0 (both 16-bit header and 4-octet capability) with `2/2` Bad Peer AS.
  - Reject `AS_TRANS` (23456) and `0` as local ASN in `OpenNegotiator.BuildLocalOpen`.
  - Reject hold time 1–2 s with `2/6` Unacceptable Hold Time; hold time 0 disables hold/keepalive timers; negotiated hold time = `min(local, peer)`, keepalive interval = `max(negotiatedHoldTime / 3, 1)`.
  - Reject non-unicast BGP Identifiers (`0/8`, `127/8`, `224/4`, `240/4`) and local RouterId collisions with `2/3` Bad BGP Identifier.
  - Intersect capabilities between local and remote (`LocalFourByteAsn`, `RemoteRouteRefresh`, `RemoteMpIpv4Unicast`, `RemoteMpIpv6Unicast`) — e.g. 4-octet `AS_PATH` applies **only** when BOTH speakers advertised capability 65.
- **UPDATE & RFC 7606 invariants:**
  - Never assume a fixed inbound path-attribute ordering; outbound writers emit attributes in ascending type-code order (including `AdditionalAttributes` in `UpdateCodec.BuildPathAttributes`).
  - First occurrence wins for duplicate non-MP attributes (RFC 7606 §3); duplicate `MP_REACH_NLRI` or `MP_UNREACH_NLRI` ALWAYS triggers mandatory session reset (`3/1`, RFC 7606 §3(g)) — check for duplicates and flag conflicts BEFORE value decoding so a malformed first MP attribute cannot bypass duplicate-MP session reset.
  - Treat-as-withdraw applies to the **entire UPDATE message** (RFC 7606 §2) — never install classic NLRI from an UPDATE whose `MP_REACH_NLRI` failed semantic validation.
  - Unrecognized well-known attributes (`Optional == false`) reject with `3/2` (`SessionReset` under `RfcStrict`); unrecognized optional attributes are ignored/passed through.
  - `BgpMessageWriter` must round-trip `BgpMessageReader` output losslessly (including `MpReachV4`/`MpUnreachV4`/`MpReachV6`/`MpUnreachV6` without duplicating attributes already present in `PathAttributes`) and validate buffer length before mutating the destination `Span<byte>`.
  - Reject `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, and local router ID in `ValidateNextHopSemantics`.
  - Never accept `NumberStyles` quirks (leading `+`, whitespace) in `CommunityCodec.Parse` or `PrefixCidr.TryParse` — always use `NumberStyles.None` + `CultureInfo.InvariantCulture`.

### Session FSM, concurrency & resource invariants

- **Passive FSM subset:** Normal path is `Idle → Connect → OpenSent → OpenConfirm → Established → Idle`. Receiving an `UPDATE` (even malformed) in `Connect` or `OpenConfirm`, or an `OPEN` (even malformed) in `OpenConfirm` or `Established`, MUST emit `5/0` Finite State Machine Error (RFC 4271 §8.2.2).
- **Single-use & idempotent lifecycle:**
  - `BgpProtocolSession.RunAsync` is single-use (`InvalidOperationException` on second call; `ObjectDisposedException` after `Dispose`).
  - `Dispose()` on `BgpProtocolSession`, `BgpFrameChannel`, and `SocketBgpConnection` MUST be idempotent via `Interlocked.Exchange`.
- **Single NOTIFICATION per teardown (RFC 4271 §8.1):** All terminal notifications go through the atomic `_teardownReason` CAS latch in `BgpProtocolSession`. Peer-initiated NOTIFICATION and `MarkSilentClose()` MUST NOT send a reply NOTIFICATION.
- **No lock held across I/O or unawaited background loops:**
  - `BgpFrameChannel` serializes outbound writes via `_sendLock` and handles concurrent `Dispose()`/`CancellationToken` races cleanly without leaking or double-releasing the semaphore.
  - `RunEstablishedAsync` must ALWAYS await/drain `keepaliveLoop` before disposing `PeriodicTimer`, even when `readLoop` faults with `BgpParseException` or `BgpNotificationException`.
  - `BgpOutboundUpdateWriter` must only record prefixes in `_advertisedPrefixes` when `SendMessageAsync` actually wrote the frame (`true`), keeping `AdvertisedPrefixCount` strictly in sync with the wire.
- **Deterministic time:** All timers, timeouts, and rate limits MUST use the injected `TimeProvider` (default `TimeProvider.System`) so tests never rely on wall-clock sleeps.
- **Implicit withdrawal surfacing:** When protocol-level filtering excludes prefixes from an announcing UPDATE (e.g., non-global IPv6 next hop), surface them via `BgpInboundUpdate.ExcludedPrefixes` so consumers can withdraw stale routes (RFC 4271 §3.2/§9).

---

## Security & defensive coding

All bytes arriving from `IBgpConnection` or passed to parsers are untrusted network input:

- Validate declared section lengths (`withdrawnLen`, `pathAttrLen`, prefix bit-length, attribute length) against remaining slice bounds before reading or allocating.
- Never silently truncate integer casts (`asn > ushort.MaxValue` on 2-byte `WriteAsPath`, `localHoldTime > ushort.MaxValue`, prefix length > 32/128) — throw `ArgumentOutOfRangeException` or `BgpParseException`.
- **TCP-MD5 (`TcpMd5`):** Never log, format, or include passwords/keys in exception messages; build native `tcp_md5sig` buffers on the stack (`stackalloc`) and wipe them with `CryptographicOperations.ZeroMemory` in `finally`; write host-endian struct fields via `BitConverter.TryWriteBytes`, never little-endian byte shifts.
- Distinguish protocol errors (`BgpParseException` / `BgpNotificationException`), transport/network failures (`IOException` / `SocketException`), and caller misuse (`ArgumentException` / `ArgumentOutOfRangeException` / `InvalidOperationException` / `ObjectDisposedException`). Never swallow exceptions silently without documenting why.

---

## Agent constraints & conventions

- Prefer the smallest correct change; avoid drive-by refactors.
- Before modifying codecs, FSM, or transport behavior, inspect the implementation, tests, and call sites together.
- **Breaking public API changes:** Preserve backwards compatibility for existing public types/signatures unless explicitly asked to make a breaking change; when adding or removing a public top-level type, update `ProtocolPublicApiTests.ExpectedPublicTypes` deliberately and document why.
- **Regression tests are mandatory for bug fixes:** Every bug fix should include a test that fails before the fix and passes after it (using `ScriptedConnection` + fake `TimeProvider` for deterministic session tests).
- **Git & GitHub:** Do not run git write commands (commit/push/tag) or `gh` write commands unless explicitly requested. Never commit `bin/`, `obj/`, `*.nupkg`, `*.snupkg`, or temp artifacts.
- **Commit & PR titles:** `<scope>: <imperative summary>` — common scopes: `protocol`, `session`, `transport`, `tests`, `ci`, `docs`, `fix(<area>)`.

---

## Pre-merge / regression checklist

- [ ] Does `ProtocolPublicApiTests` pass (zero non-BCL dependencies, approved public surface, clean XML docs)?
- [ ] Do wire parsers validate bounds before allocating and validate Header Marker before Length?
- [ ] Does every protocol error path emit the exact RFC error code/subcode (and at most one NOTIFICATION per teardown)?
- [ ] Does `treat-as-withdraw` apply to the entire UPDATE (including mixed classic + MP NLRI)?
- [ ] Are concurrent `Dispose()`, cancellation, and timer ticks race-free and leak-free?
- [ ] If any precondition or return-value contract tightened (e.g. `BuildLocalOpen`, `Send*` returning `0`/`false`), are XML docs and callers/tests updated so downstream consumers cannot silently violate it or log unsent writes as sent?
- [ ] Does every `catch` in touched or extracted code either log/propagate or explicitly document why silence is safe, and do refactored test helpers assert on the actual emitted/wire artifact?
- [ ] Do `dotnet build -c Release`, `dotnet test -c Release`, `dotnet pack -c Release`, and `dotnet format` all succeed cleanly?
