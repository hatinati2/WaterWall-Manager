# Guided WireGuard Account-backed Connection Mode

## Scope and separation from packet mode

The Network family now has a dedicated guided recipe for WaterWall's account-backed `WireGuardServer(mode=connection)`. It is separate from the static-peer packet-mode template and does not add a static `peers` array or PSK.

The recipe generates three downloads:

1. Client `config.json`.
2. Server `config.json`.
3. A dedicated one-account `wireguard-users.json` database file.

The Manager validates only the two redacted endpoint graphs. It does not store the account password, derived Client private key, Server private key, AuthenticationClient secret, or user database. No Core configuration or host file is written; no service, listener, route, forwarding, firewall or TUN interface is changed.

## Source-backed topology

**Client data path**

```
TunDevice -> WireGuardClient -> UdpConnector
```

**Server data path**

```
UdpListener -> WireGuardServer(mode=connection) -> TcpUdpConnector
```

**Server account-control chain**

```
AuthenticationClient -> AuthenticationServer
```

The account-control chain is a separate chain inside the same WaterWall Core config. It is not the UDP data path and this preset does not create a remote AuthenticationServer control connection or an additional listener. `WireGuardServer` references the named `AuthenticationClient` using `auth-client-node-name`. The control client's `name` and `secret` must match one entry in the AuthenticationServer's `auth-clients` array.

In connection mode, WaterWall inserts its own `PacketsToConnection` / account-binding / `UserController` pipeline internally. The public `WireGuardServer.next` is therefore a Layer-4 transition to the configured `TcpUdpConnector`. Do not add a manual TUN, `PacketsToConnection`, Router, or UserController to imitate this internal path.

Official implementation references:

- [WireGuard connection example](https://radkesvat.github.io/WaterWall-Docs/docs/examples/tunnels/wireguard-connection)
- [WireGuardServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/WireGuardServer)
- [WireGuardClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/WireGuardClient)
- [AuthenticationClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/AuthenticationClient)
- [AuthenticationServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/AuthenticationServer)

## Account identity and AllowedIPs

WaterWall derives the Client WireGuard private-key input from the account password:

```
Base64(SHA-256(UTF-8 account password))
```

The wizard calculates that value locally in the browser. The resulting 32-byte digest becomes `WireGuardClient.privatekey`; WaterWall's WireGuard implementation derives the corresponding X25519 public key. It is not a static-peer keypair that the operator supplies independently, and no server static peer public-key entry is generated.

The account database contains a plaintext password because this is the documented AuthenticationServer user format. The Client config contains the password-derived WireGuard key. Protect both files as secrets.

The two AllowedIPs settings serve different purposes:

- Client peer `allowedips` chooses the remote IPv4 destinations sent through the configured WireGuard peer. The default `0.0.0.0/0` sends all IPv4 destinations into that peer within the Core path; this builder sets `route-table: "off"` and `system-route: false`, so it does not install operating-system routes.
- The user record's `wireguard-allowed-ips` identifies the account's own inner IPv4 source range. It must include the Client TUN address. Use a unique, non-overlapping account range for every account in the same users database.

This first guided recipe creates one account with ID `71`, an IPv4 CIDR, and a one-IP limit. It does not manage existing user databases, merge account lists, allocate IDs from another database, or prove that a filename is unused. Use a new dedicated database file and check that `wireguard-users.json` will not overwrite an existing file. Before adding more users, assign unique IDs and non-overlapping `wireguard-allowed-ips` ranges.

## Credentials and API redaction

The browser generates a high-entropy account password and an independent AuthenticationClient control secret. The Server private key is supplied as a canonical Base64 key; its matching public key is placed into the Client peer.

Before sending either graph to `POST /api/validate/config`, the builder redacts:

- Client `WireGuardClient.privatekey`.
- Server `WireGuardServer.privatekey`.
- `AuthenticationClient.secret`.
- Every `AuthenticationServer.auth-clients[].secret`.

The account password, Client derived key and downloaded `users.json` are never sent to the Manager API. The validator checks only the structural endpoint graphs; it does not read or validate the downloaded users database or independently verify the account table.

The three downloads contain sensitive values:

| File | Sensitive values |
|---|---|
| Client config | Password-derived WireGuard private key |
| Server config | Server WireGuard private key and AuthenticationClient control secret |
| `wireguard-users.json` | Plaintext account password |

Do not put these downloads in source control, public issues, screenshots, logs or unprotected shared folders. The AuthenticationClient control secret is not the end-user account password. In this preset it is local to the same Core config; no remote control transport is created.

## Traffic and host boundaries

This documented connection-mode path serves unfragmented IPv4 TCP and UDP flows. It does not provide IPv6, ICMP, or IP fragment reassembly. The Server does not need a TUN device, IP forwarding, or NAT for this connection-mode data path. The Client does use a Linux TUN device; review the existing TunDevice startup `rp_filter` behavior before any separately authorized activation.

The panel remains HTTP-only. HTTP does not encrypt browser traffic and the secret URL path is not encryption. Use the panel only over a trusted private network path. The password, Server key and AuthenticationClient secret are entered into the browser and appear in their respective downloaded files.

The wizard does not:

- Write Client or Server config files to a host.
- Create or install the AuthenticationServer database.
- Start, stop, restart, register or activate WaterWall Core.
- Open the UDP port or change a firewall.
- Create TUN interfaces or add operating-system routes.
- Change forwarding, NAT, `rp_filter`, sysctls, packages or services.
- Test a WireGuard handshake, application connectivity or throughput.

The operator must place the three reviewed files on their intended hosts and verify that the account database path resolves to the dedicated file from the Server Core's working directory. Do not overwrite or merge with an existing user database without a separate reviewed migration plan.

## Validation boundary and release gate

The builder performs local input checks and asks each Manager API to validate a redacted Client/Server graph against the checked-in node schemas and graph/layer contracts. A passing result is static schema/graph validation only. It does not prove that the exact installed Core binary supports this connection-mode build, that the account database loads, that the AuthenticationClient/AuthenticationServer chain authenticates, or that a WireGuard handshake and end-to-end traffic succeed.

Exact installed-Core version and binary compatibility, file/database acceptance, staging, runtime connectivity and performance remain separate gates. Do not activate on production as a validation shortcut. This recipe does not use a sandbox, disposable Core process or isolated runtime validation.
