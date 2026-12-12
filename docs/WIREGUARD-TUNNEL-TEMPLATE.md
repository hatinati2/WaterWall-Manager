# Guided WireGuard Tunnel Templates

## Scope

The guided Network family includes two distinct WireGuard recipes: a **static-peer packet-mode** template and a separate **account-backed connection-mode** template. They use different WaterWall topologies and identity models; neither is forced into the linear TCP stream composer.

This first guided slice generates one Client endpoint and one Server endpoint using these source-backed topologies:

**Client**

\`TunDevice -> WireGuardClient -> UdpConnector\`

**Server**

\`UdpListener -> WireGuardServer(mode=packet) -> TunDevice\`

The template supports one static peer pair in the guided UI. The underlying WaterWall node supports additional documented behavior, but the wizard does not claim to expose every topology or all possible peer arrangements.

Official references:

- [WireGuardClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/WireGuardClient)
- [WireGuardServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/WireGuardServer)
- [TunDevice](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TunDevice)

## Packet mode and connection mode are different products

### Packet mode — implemented by this guided template

Packet mode uses static peer records on the Server. The Client identifies the Server using its public key and endpoint; the Server identifies the Client using its public key and its allowed inner source range. A shared optional WireGuard preshared key must match on both static peer records.

The wizard creates:

- Client \`WireGuardClient.privatekey\` and its peer reference to the Server public key.
- Server \`WireGuardServer(mode=packet).privatekey\` and its static peer reference to the Client public key.
- The same optional PSK on both static peer records, only when the operator explicitly supplies one.
- One Client TUN interface and one Server TUN interface.
- A direct UDP carrier using \`UdpConnector\` and \`UdpListener\`.

The Client's \`AllowedIPs\` selects the inner destinations sent to the configured peer and also participates in validating returned inner source addresses. The Server's static peer \`AllowedIPs\` is set by the wizard to the Client TUN address as a /32.

The wizard uses IPv4 TUN interface addresses and IPv4 destination CIDRs in this first guided recipe. The broader WaterWall WireGuard node references support IPv4 and IPv6 peer AllowedIPs, but the current TunDevice schema is IPv4-only.

### Connection mode — implemented by the separate guided account-backed recipe

WaterWall \`WireGuardServer(mode=connection)\` is an account-backed TCP/UDP exit design, not a static-peer packet tunnel.

It requires:

- A named \`AuthenticationClient\` node referenced by \`auth-client-node-name\`.
- That AuthenticationClient's separate control connection to an AuthenticationServer.
- An existing account table supplied by the AuthenticationServer.
- The documented password-derived client identity and the account's \`wireguard-allowed-ips\`.
- No static Server \`peers\` array and no static peer PSK.

The account password is transformed using SHA-256 to form the 32-byte WireGuard Client private-key input; the X25519 public key is derived from it. The generated UserController/PacketsToConnection path is internal to the WaterWall Server implementation. Connection mode supports unfragmented IPv4 TCP/UDP in this documented path; it does not provide IPv6, ICMP, or fragment reassembly.

The Network family now includes a dedicated account-backed connection-mode builder. It generates the Client graph, a Server graph with the official in-process AuthenticationClient → AuthenticationServer control chain, and a separate one-account `wireguard-users.json` download. The account password is hashed in the browser to derive the Client key; account password, derived key, Server private key and control secret are redacted before either endpoint graph is sent to the Manager API. The user database is not sent to or stored by the Manager. See [Guided WireGuard Account-backed Connection Mode](WIREGUARD-CONNECTION-MODE-TEMPLATE.md) for the topology, credentials, AllowedIPs semantics and validation boundaries.

## Key handling and validation

WireGuard private/public keys and optional preshared keys are canonical Base64 encodings of exactly 32 bytes (44 characters, ending in one \`=\`).

The operator supplies separate Client and Server keypairs. Do not copy one endpoint's private key to the other endpoint. Only public keys are peer references. If an optional PSK is used, the same PSK is required on both static peer records and must be transferred through a trusted channel.

The browser:

1. Checks key lengths and canonical Base64 shape.
2. Checks the endpoint network fields and builds both endpoint graphs.
3. When browser X25519 is available, derives each public key from its private key locally and checks the match.
4. Otherwise, requires the operator to confirm that both pairs were verified with trusted local WireGuard tooling.
5. Sends each endpoint graph to \`/api/validate/config\` only after replacing the private key with a fixed structural placeholder and removing the optional PSK. The actual private keys and PSK are not sent to the Manager validation API.
6. Keeps the real private keys and optional PSK only in the browser state and generated/downloaded endpoint JSON files.

The API therefore validates each **redacted** endpoint schema and graph. The wizard does not claim that the backend ran the WireGuard cross-endpoint private/public derivation check. If the browser lacks X25519 support, the keypair match is an operator attestation, not a cryptographic browser check.

The connection-mode wizard is documented separately in [Guided WireGuard Account-backed Connection Mode](WIREGUARD-CONNECTION-MODE-TEMPLATE.md). It is not a static-peer template: no Server peer list or PSK is generated, and the AuthenticationClient/AuthenticationServer account-control chain is a separate in-process chain.

## Browser-only Client handoff

The packet-mode builder exposes a separate `WWM-WGCLIENT1:` browser-only code. It carries only the Client graph, including the Client private key and optional PSK; it excludes the Server graph and Server private key. Code generation and in-memory import do not save a Manager design or call a secret-bearing API. The receiving Manager sees only the redacted Client graph for schema/graph validation, with the private key replaced and PSK removed. The imported full config remains in browser memory until it is downloaded or the page is closed/refreshed. The code is readable, unsigned, reusable and has no expiry/replay protection. See [Browser-only WireGuard Client handoff](WIREGUARD-CLIENT-TRANSFER.md) for the exact envelope and security boundaries.

**HTTP warning:** RED LINE A keeps the existing panel HTTP-only. HTTP does not encrypt browser traffic; the secret URL path does not provide encryption. Although the validation API receives redacted configs, private keys are entered into the panel page and appear in the generated files. Use the existing panel only over a trusted/private network path. This feature does not change the panel's HTTP configuration or require HTTPS.

Generate each endpoint keypair separately with trusted local WireGuard tooling, for example:

\`\`\`sh
umask 077
wg genkey | tee client-private.key | wg pubkey > client-public.key
\`\`\`

Run the operation separately for the Server keypair (using Server-specific filenames). Do not send the private-key files to the other endpoint. The optional PSK can be generated with trusted local tooling and entered once into the wizard so the same value is placed into both static peer records.

Protect both downloaded JSON files as secrets. Do not commit them, paste them into public issues, or store them in an unprotected shared location.

## TUN and host-network boundary

The wizard sets:

- \`route-table: "off"\`
- \`system-route: false\`
- \`gso: false\`

This avoids asking the generated TunDevice config to install native system routes. The Manager does not create interfaces, add routes, change policy routing, enable forwarding, configure NAT, install packages, open firewall ports, write Core configuration, or start/stop services.

**Important Linux caveat:** the source-derived TunDevice schema documents that Linux startup writes \`0\` to \`rp_filter\` for all interfaces and the TUN interface, and that this setting is not restored on stop. Setting \`route-table: off\` does not remove that TunDevice startup behavior. Review it before any separately authorized Core activation.

The operator remains responsible for:

- Confirming that the proposed TUN interface names are unused and compatible with the host.
- Planning and applying appropriate OS routes outside this Manager feature.
- Keeping the outer UDP peer endpoint reachable outside any route directed into the TUN.
- Configuring forwarding and NAT where the chosen network topology requires them.
- Reviewing MTU/path overhead and both endpoints' installed WaterWall Core support.

The wizard's downloads are configuration drafts only. They are not written to a Core directory, registered, deployed, or activated.

## Validation boundary

The guided template performs local input checks and API schema/graph checks on redacted endpoint configs. It does not:

- Probe the installed WaterWall binary for WireGuard support.
- Run a WireGuard handshake.
- Create or open a TUN device.
- Change host routes, forwarding, NAT, \`rp_filter\`, firewall rules, services, or packages.
- Test end-to-end network traffic or throughput.
- Use Sandbox, Bubblewrap, namespace isolation, or isolated runtime validation.

The exact installed-Core compatibility gate and any separately authorized operational acceptance remain distinct release requirements. Deferred Sandbox/Bubblewrap and isolated runtime-validation work stays shelved under RED LINE C and is not a prerequisite for this template.
