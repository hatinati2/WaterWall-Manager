# Installed Core capability profiles

This document records the source audit behind the exact-build capability gate. A profile describes **compile-time node inclusion for one exact official release artifact**. It does not prove that a configuration is accepted, that a service starts, that a tunnel handshake succeeds, or that application traffic works.

## Audited release

- Repository: https://github.com/radkesvat/WaterWall
- Release: https://github.com/radkesvat/WaterWall/releases/tag/v1.6.3
- Published: 2026-12-11
- Release source commit: `68c1046a994925e2dd80c6b7c481aa53867e3316`
- CMake source blob: `98f67be7a25e5551106f078e359f85f4b7aeec4e`
- Top-level CMakePresets blob: `557e371d369aa61e9d85b97cf35eb2afcff2fda7`
- Linux preset blob: `f5fb22e5b7ac845d4a46c45cb798c97c68713d40`
- Base preset blob: `571e27baeabfefe5dcb25c3b5a29407c63107d78`
- Release CI workflow blob: `2ffe82561c80fbeeddd68a7f75da03edddd09772`
- Canonical build-recipe manifest SHA-256: `e2926c28b447879cb82d03e4160249caa67daf490cd005d7632e715e2b7bb20f`

The profile lookup key is the tuple `(version, architecture, release asset name, published release-archive SHA-256)`. The helper separately recalculates the installed binary SHA-256 and compares it with this Manager installation's root-owned ownership record on every probe. The public release digest identifies the exact archive from which the installed executable was extracted; it is not represented as a digital signature.

## Exact Manager-selected Linux artifacts

| Manager architecture | Release asset | Official archive SHA-256 | Release configure preset | Release packaging |
|---|---|---|---|---|
| `amd64` | `Waterwall-linux-clang-x64.zip` | `e9f4e87414934b333838e0a8890c40511f08f859ba9dfb24964f86d08ab90aa7` | `linux-clang-x64` | `WW_PACK_RUNTIME=ON` |
| `arm64` | `Waterwall-linux-gcc-arm64.zip` | `d8cea094b2ddf9dd1789cd2ac60fbd7b6e7033260b296f5531297fe6711894d1` | `linux-gcc-arm64` | `WW_PACK_RUNTIME=OFF` |

These are the first matching assets in the Manager's current architecture preference order for the v1.6.3 release. Other assets, compiler variants, CPU-tuned variants, platforms, future releases and fallback asset choices do not inherit these profiles.

## Build evidence

The official v1.6.3 release workflow builds Linux artifacts from the tagged source tree and packages the resulting job artifacts. Its Linux release matrix uses the two configure presets above. The release configure command adds `WW_PACK_RUNTIME`, `BUILD_TESTING=ON`, and `WATERWALL_ENABLE_TUN_TCP_SPEEDTEST=OFF`; it does not override any per-node `INCLUDE_*` CMake option.

The two Linux presets inherit the shared `default` preset and do not supply a custom node-inclusion list. The v1.6.3 CMake source defaults each of the 93 listed current inventory nodes below to included. On Linux, its platform guards also set `TUNDEVICE_SUPPORTED=TRUE` and `RAWSOCKET_SUPPORTED=TRUE`, so `TunDevice` and `RawSocket` are included. Dependencies that are automatically forced by CMake remain part of the audited configuration, including `StreamFragmenter` for `TlsClient` and `DomainResolver` for the default connector/client/router set.

## Node types included by these two exact Linux artifacts

The profile marks the following 93 current catalog node types as **compiled into the audited release build**:

```text
APIServer, AuthenticationClient, AuthenticationServer, Bgp4Client, Bgp4Server,
BlackHole, Bridge, ConnectionFisherClient, ConnectionFisherServer,
ConnectionStripeClient, ConnectionStripeServer, ConnectionToPackets, Disturber,
DomainResolver, EncryptionClient, EncryptionServer, EnetClient, EnetServer,
FakeTcpHeaderClient, FakeTcpHeaderServer, GnsClient, GnsServer, HalfDuplexClient,
HalfDuplexServer, HeaderClient, HeaderServer, HttpClient, HttpProxyClient,
HttpProxyServer, HttpServer, IpManipulator, IpOverrider, JunkDatagramSender,
KcpClient, KcpServer, KeepAliveClient, KeepAliveServer, LoggerTunnel, MuxClient,
MuxServer, ObfuscatorClient, ObfuscatorServer, PacketCounter, PacketGenerator,
PacketSplitStream, PacketsToConnection, PacketsToStream, Ping6Client, Ping6Server,
PingClient, PingServer, QuicClient, QuicServer, RawSocket, RealityClient,
RealityServer, ReverseClient, ReverseServer, Router, RtmpClient, RtmpServer,
SniffRouter, Socks5Client, Socks5Server, SoftIpLimiter, SpeedLimit,
SpeedTestClient, SpeedTestServer, StreamFragmenter, StreamToPackets, SynReply,
TcpConnector, TcpListener, TcpUdpConnector, TcpUdpListener, TesterClient,
TesterServer, TlsClient, TlsServer, TrojanClient, TrojanServer, TunDevice,
UdpConnector, UdpListener, UdpOverTcpClient, UdpOverTcpServer, UserController,
VlessClient, VlessServer, VmessClient, VmessServer, WireGuardClient,
WireGuardServer
```

## Explicitly blocked types

The same exact profiles classify these types as unsupported for activation:

| Node type | Evidence |
|---|---|
| `Layer3IpRoutingTable` | `INCLUDE_LAYER3_IP_ROUTING_TABLE` defaults to `FALSE` in v1.6.3 CMake. |
| `ProtoBufClient` | `INCLUDE_PROTOBUF_CLIENT` defaults to `FALSE`. |
| `ProtoBufServer` | `INCLUDE_PROTOBUF_SERVER` defaults to `FALSE`. |
| `UdpStatelessSocket` | Removed in v1.6.3; the release notes direct users to migrate to `UdpListener` and/or `UdpConnector` as appropriate. This is not a direct rename. |
| `HintConnectionIN` | An input placeholder; official startup diagnostics require replacing it with a concrete connection input before starting WaterWall. |
| `HintPacketIN` | An input placeholder; official startup diagnostics require replacing it with a concrete packet input before starting WaterWall. |
| `WireGuardDevice` | Legacy node identity replaced in current source references by `WireGuardClient` / `WireGuardServer`; it is not in this release's current compiled node set. |

Any node not in either the supported or unsupported list remains `unknown` and blocks activation.

## Read-only Manager API contract

The Manager exposes `POST /api/core/capabilities/report` with exactly one field:

```json
{"node_types":["TcpListener","TcpConnector"]}
```

The privileged root-helper bridge accepts only the fixed `capabilities` action and this bounded node-name array. It does not accept graphs, arbitrary JSON settings, filesystem paths, command strings, private keys, passwords, PSKs or any other config values. Node names are validated against the WaterWall node-name syntax and capped at 256 unique entries. The API response includes the matching profile ID, exact artifact identity, source commit, configure preset, build recipe digest, and the supported/unsupported/unknown subsets.

Generic graph/pair validation APIs attach this compile-time report for a graph that has passed structural validation. A missing owned Core or an unrecognized artifact produces `unavailable` or `unknown`; structural validation remains available, but Start/Restart and activation remain fail-closed.

The Advanced Graph Editor and guided builders show this capability evidence. It is not a probe of the executable and does not send graph settings to the privileged helper. HTTP panel traffic remains unencrypted as documented elsewhere, so use only a trusted/private network path.

## What this profile does not prove

- It is evidence of compile-time node linkage from the official source, CMake options, release workflow and exact published archive identity.
- It does not prove that every schema field or optional feature is valid for this release.
- It does not prove configuration acceptance by the executable, service startup, tunnel handshake, peer reachability, application-level health, throughput or production readiness.
- It does not authorize starting, stopping, restarting or deploying a Core service.
- It does not probe unmanaged binaries, start a disposable Core process, or use runtime sandboxing.

The exact-build check is a prerequisite gate, not a replacement for graph/pair validation or the separately authorized operational acceptance stages. The runtime sandbox remains frozen and is not part of this profile process.
