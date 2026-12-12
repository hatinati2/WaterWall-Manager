# Secure Client endpoint transfer over paired Managers

## Status and scope

This feature transfers one generated Client endpoint from a saved Server-side
tunnel design to its already paired remote Manager. It reuses the established
Agent identity, approved-peer registry, outbound peer profile and TLS 1.3 mTLS
Agent listener. It does not create, encode, exchange or modify any Pairing
invitation, Pairing key, identity or handshake.

The allowlist now covers the generated TCP-forward preset, four remote-exit
proxy Client layouts, and five UDP/datagram Client layouts. It remains a
protocol-specific transfer mechanism, not a general-purpose Advanced Graph
transfer. Each family has an exact node-order, settings and local-listener
validator; arbitrary graphs remain rejected.

## Transfer flow

For VLESS/TLS, VMess/TLS, Trojan/TLS, VMess/WebSocket/TLS, QUIC, KCP,
UDP-over-TCP, ENet and GNS, generate and validate the pair in its dedicated
builder, then choose **Save for secure paired transfer**. This saves the
complete draft only in the current Manager's private tunnel library, with its
local role set to Server. It does not register or start Core.
Server. It does not register or start Core.

Open Advanced Graph Editor, refresh the saved tunnel library and select that
Server-side draft. The transfer panel lists only fixed outbound peer profiles
whose remote role is Client. Select the destination and enter a loopback
listener address and unused port for that receiving Manager. The UI asks for
confirmation before sending the selected Client endpoint.

The backend route is `POST /api/core/tunnels/transfer-client`; it accepts only
the saved draft ID, selected outbound peer profile ID and the receiving
loopback listener address/port. It does not accept a caller-supplied raw graph,
host destination or arbitrary command.

1. The source Manager selects a saved design whose local role is Server.
2. It loads a fixed outbound peer profile configured for the remote Manager's
   Client role.
3. It validates and compiles both saved endpoint graphs and their declared
   node pairs locally.
4. It projects only the generated Client graph into a bounded transfer request.
   The Server graph is not serialized into the request.
5. The request travels over the existing authenticated Agent mTLS channel,
   using the existing Agent request-ID replay protection.
6. The receiving Manager checks the approved peer and its explicit local
   \`client\` deployment permission. It requires the requested local Client
   listener to be a canonical loopback address.
7. The receiver validates the exact allowlisted Client topology and local
   graph, checks the selected TCP/UDP listener against the matching kernel
   socket tables, confirms the transfer ID is not already registered, and
   registers one Client tunnel in its Manager-owned multi-tunnel generation.
8. The Core service must already be stopped for registration. The transfer
   never starts or stops the service. An unavailable port check, conflict,
   missing role grant, duplicate tunnel ID or active-service registration
   failure is rejected.

## Data boundary

The request may contain the Client graph's shared tunnel credential because
the peer needs the matching credential to connect. That value is sent only
inside the already authenticated and encrypted mTLS channel; it is not returned
in the receipt or copied into application logs by this implementation.

The request does not contain:
- the complete Server graph;
- the Server's final local-service destination;
- Manager private identities, private keys or certificates;
- another peer profile or unrelated Manager configuration;
- unrelated tunnel definitions.

The Client connector still contains the public remote Server address and port
needed by the Client endpoint. The receiving Manager chooses its own local
Client listener address and port; only loopback listeners are accepted by this
transfer operation.

## Protocol bounds

The strict transfer contract:
- uses \`tunnel_transfer_protocol_version: 1\`;
- accepts one operation, \`waterwall.tunnel.client.transfer\`;
- is limited to 32 KiB;
- rejects duplicate JSON keys, unknown fields, noncanonical UUIDs and invalid
  roles;
- has a request expiry no longer than 60 seconds;
- binds the tunnel transfer ID to the replay-protected request ID;
- relies on the existing durable Agent request replay check.

The receiver checks its existing tunnel inventory before registration. A
request cannot reuse an ID to replace an already registered local tunnel.

## Non-goals and remaining work

The remote-exit allowlist accepts only these exact Client chains:

- `TcpUdpListener → Socks5Server → VlessClient → TlsClient → TcpConnector`
- `TcpUdpListener → Socks5Server → VmessClient → TlsClient → TcpConnector`
- `TcpUdpListener → Socks5Server → TrojanClient → TlsClient → TcpConnector`
- `TcpUdpListener → Socks5Server → VmessClient → HttpClient → TlsClient → TcpConnector`

The SOCKS5 listener must remain loopback-only, SOCKS5 TCP CONNECT and UDP
ASSOCIATE must remain enabled, destination-context forwarding and DNS behavior
must match the generated templates, TLS verification must remain enabled, and
the WebSocket Host/SNI/ALPN/path must remain consistent. Any additional node,
branch, changed order or unsupported setting is rejected. The receiver changes
only the local loopback listener address and port. The receiver adds the
fixed Manager metadata required by the local registry and normalizes an
omitted empty node-settings object in its private received copy; remote
endpoint settings are not changed.

The datagram allowlist accepts only these exact Client chains:

- TcpListener → QuicClient → UdpConnector (QUIC over UDP)
- TcpListener → KcpClient → UdpConnector (KCP over UDP)
- UdpListener → UdpOverTcpClient → TcpConnector (UDP-over-TCP)
- TcpListener → EnetClient → UdpConnector (ENet over UDP)
- TcpListener → GnsClient → UdpConnector (GNS over UDP)

Every datagram listener is loopback-only at source and receiver. QUIC requires
the generated h3/SNI/CA configuration with certificate verification enabled.
KCP accepts only the generated FEC-off or bounded FEC settings. UDP-over-TCP
uses its documented empty settings and fixed framing. ENet uses generated
defaults; GNS accepts only its bounded Client-local MTU and send-rate fields.
The receiver rewrites only the selected local listener and then checks TCP and
UDP port conflicts independently. The Server-side destination never enters
the transfer request.

RTMP, Reality, WireGuard/TUN, RawSocket, reverse, multipath, Router and
arbitrary Advanced Graph layouts remain unsupported. Those designs need their
own protocol-family projections and failure tests.
Those designs need their own protocol-family projections and failure tests.

Graph and schema validation do not prove runtime compatibility with the
installed WaterWall Core build, network reachability, firewall access or
end-to-end data flow. Registration is not activation. The Core stays stopped
and the user must review the receiving Manager's tunnel inventory before
taking any separate activation action.
