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
- Canonical build-recipe manifest SHA-256: `469379dd5f9da3222ebdcf41e3ccf6fdbe239ae3eaf7d35eedb6c0e3290ab9cf`

The profile lookup key is the tuple `(version, architecture, release asset name, published release-archive SHA-256)`. The helper separately recalculates the installed binary SHA-256 and compares it with this Manager installation's root-owned ownership record on every probe. The public release digest identifies the exact archive from which the installed executable was extracted; it is not represented as a digital signature.

## Exact Manager-selectable Linux artifacts (v1.6.3)

| Manager architecture | Release asset | Official archive SHA-256 | Release configure preset | Release packaging |
|---|---|---|---|---|
| `amd64` | `Waterwall-linux-clang-x64.zip` | `e9f4e87414934b333838e0a8890c40511f08f859ba9dfb24964f86d08ab90aa7` | `linux-clang-x64` | `WW_PACK_RUNTIME=ON` |
| `amd64` | `Waterwall-linux-gcc-x64.zip` | `013e27df71452d04180bb6e209a63dba43cc4a9f214abea1c5baf32b1e02ff9d` | `linux-gcc-x64` | `WW_PACK_RUNTIME=ON` |
| `amd64` | `Waterwall-linux-gcc-x64-old-cpu.zip` | `62d6252a255f4431dc3dd43baa3a6b80559db44eadac94d3ad9028293933372d` | `linux-gcc-x64-old-cpu` | `WW_PACK_RUNTIME=ON` |
| `arm64` | `Waterwall-linux-gcc-arm64.zip` | `d8cea094b2ddf9dd1789cd2ac60fbd7b6e7033260b296f5531297fe6711894d1` | `linux-gcc-arm64` | `WW_PACK_RUNTIME=OFF` |
| `arm64` | `Waterwall-linux-gcc-arm64-old-cpu.zip` | `c2f713bdf08c39473a08de9faba52b528ac8b2d1497e3d59a36c8833607fdc31` | `linux-gcc-arm64-old-cpu` | `WW_PACK_RUNTIME=OFF` |

These five exact Linux assets cover every v1.6.3 artifact the Manager's current selector can choose: the two preferred generic assets, the generic amd64 GCC fallback, and the old-CPU x64/arm64 fallback assets. The AVX-512 x64 artifact is intentionally excluded by the Manager selector. Other compiler variants, architectures, platforms, future releases and any asset with a different published digest remain unknown until separately audited. The complete canonical input manifest is [CORE-BUILD-PROFILE-MANIFEST-v1.6.3.json](CORE-BUILD-PROFILE-MANIFEST-v1.6.3.json).

## Build evidence

The official v1.6.3 release workflow builds Linux artifacts from the tagged source tree and packages the resulting job artifacts. Its Linux matrix includes the five configure presets listed above (plus an AVX-512 x64 preset that the Manager deliberately does not select). The release configure command adds `WW_PACK_RUNTIME`, `BUILD_TESTING=ON`, and `WATERWALL_ENABLE_TUN_TCP_SPEEDTEST=OFF` for the published release artifact; it does not override any per-node `INCLUDE_*` CMake option.

All five audited presets inherit the shared `default` preset and do not supply a custom node-inclusion list. The old-CPU presets change CPU baseline/instruction flags only; they do not change node inclusion. The v1.6.3 CMake source defaults each of the 93 listed current inventory nodes below to included. On Linux, its platform guards also set `TUNDEVICE_SUPPORTED=TRUE` and `RAWSOCKET_SUPPORTED=TRUE`, so `TunDevice` and `RawSocket` are included. Dependencies that are automatically forced by CMake remain part of the audited configuration, including `StreamFragmenter` for `TlsClient` and `DomainResolver` for the default connector/client/router set.

## Node types included by these five exact Linux artifacts

Each of the five exact profiles marks the following 93 current catalog node types as **compiled into the audited release build**:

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

## Audited release: v1.6.4 (narrow TCP-encryption profile)

- Repository: https://github.com/radkesvat/WaterWall
- Release: https://github.com/radkesvat/WaterWall/releases/tag/v1.6.4
- Published: 2026-12-15
- Release source commit: 4f9b32653b1aaa7630e86bcb542a2c06dc71e4a4
- CMake source blob: 34c3cd0f3646adc80fc7e0693b1b57bc8ff95f49
- Top-level CMakePresets blob: 557e371d369aa61e9d85b97cf35eb2afcff2fda7
- Linux preset blob: c9d9d1747d47f447c276aef02ff4bee53993f96f
- Base preset blob: 55624722f3a7a65185a8e8b0ddaad4a8116b4371
- Release CI workflow blob: 8a00fd94a12285072be92eb7149bcbb683eb5b15
- Canonical build-recipe manifest SHA-256: 968336ef27d7e3a4dc266f4ffc42b01cadfce8001606d6adce56e7b0804f823c

### Exact artifact covered

| Manager architecture | Release asset | Official archive SHA-256 | Release configure preset | Release packaging |
|---|---|---|---|---|
| amd64 | Waterwall-linux-clang-x64.zip | 5a75f4c002b98b72e75f0c6ca15d8c1847799b3d8633d30b8e97fb5580a369fd | linux-clang-x64 | WW_PACK_RUNTIME=ON |

This is the exact preferred artifact selected by the Manager for the reported amd64 installation. No v1.6.4 GCC fallback, AVX-512 artifact, other architecture, or different archive digest is covered by this profile. The canonical inputs are pinned in [CORE-BUILD-PROFILE-MANIFEST-v1.6.4.json](CORE-BUILD-PROFILE-MANIFEST-v1.6.4.json).

### TCP, TLS, MUX and Half-Duplex node audit

The v1.6.4 official Linux release workflow configures the linux-clang-x64 preset, adds WW_PACK_RUNTIME=ON, BUILD_TESTING=ON, and WATERWALL_ENABLE_TUN_TCP_SPEEDTEST=OFF, and supplies no per-node INCLUDE_* overrides. The preset inherits the shared Linux, Clang, and default presets. The exact v1.6.4 CMake source sets the following node-inclusion options to TRUE:

- INCLUDE_ENCRYPTION_CLIENT and INCLUDE_ENCRYPTION_SERVER; their paired nodes link the shared EncryptionCommon implementation.
- INCLUDE_HALFDUPLEX_CLIENT and INCLUDE_HALFDUPLEX_SERVER.
- INCLUDE_MUX_CLIENT and INCLUDE_MUX_SERVER.
- INCLUDE_TLS_CLIENT and INCLUDE_TLS_SERVER. TlsClient forces INCLUDE_STREAM_FRAGMENTER on when needed. TlsServer sets PROJECT_REQUIRES_OPENSSL, so the exact release build must satisfy its OpenSSL dependency.
- INCLUDE_TCPCONNECTOR and INCLUDE_TCP_LISTENER. TcpConnector forces DomainResolver on when needed and links the shared TCP adapter code.

The profile therefore classifies only DomainResolver, EncryptionClient, EncryptionServer, HalfDuplexClient, HalfDuplexServer, MuxClient, MuxServer, StreamFragmenter, TcpConnector, TcpListener, TlsClient and TlsServer as compiled into this exact artifact. All other node types remain unknown under this v1.6.4 profile and continue to block activation until separately audited. This audit is limited to compile-time inclusion for the exact pinned artifact; it does not prove that a particular combined graph parses, starts, handshakes, reaches the peer, forwards application traffic or performs well.

The profile does not by itself establish the specific Half-Duplex + TCP + MUX + TLS topology as runtime-tested or production-ready.

## What this profile does not prove

- It is evidence of compile-time node linkage from the official source, CMake options, release workflow and exact published archive identity.
- It does not prove that every schema field or optional feature is valid for this release.
- It does not prove configuration acceptance by the executable, service startup, tunnel handshake, peer reachability, application-level health, throughput or production readiness.
- It does not authorize starting, stopping, restarting or deploying a Core service.
- It does not probe unmanaged binaries, start a disposable Core process, or use runtime sandboxing.

The exact-build check is a prerequisite gate, not a replacement for graph/pair validation or the separately authorized operational acceptance stages. The runtime sandbox remains frozen and is not part of this profile process.
