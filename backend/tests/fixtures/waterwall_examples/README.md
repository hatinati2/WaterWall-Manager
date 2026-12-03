# Official WaterWall configuration examples

These JSON files are frozen copies of complete configuration examples from the
public WaterWall repository. They are used only as offline fixtures for the
Manager's JSON Schema and graph validators; the test suite does not execute
WaterWall or open sockets.

Upstream repository: https://github.com/radkesvat/WaterWall
Pinned source commit: `9ed31cd11554fdef73b4198413da3baebc951a83`

Source files:
- `wireguard-client.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/WireGuardClient/examples/client/config.json
- `wireguard-packet-server.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/WireGuardClient/examples/packet-server/config.json
- `wireguard-connection-server.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/WireGuardClient/examples/connection-server/config.json
- `wireguard-tcp-relay.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/WireGuardClient/examples/relay-tcp/config.json
- `quic-datagram-client.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/QuicClient/examples/datagram/client/config.json
- `quic-datagram-server.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/QuicClient/examples/datagram/server/config.json
- `quic-stream-client.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/QuicClient/examples/stream/client/config.json
- `quic-stream-server.json`: https://github.com/radkesvat/WaterWall/blob/9ed31cd11554fdef73b4198413da3baebc951a83/tunnels/QuicClient/examples/stream/server/config.json

The credentials and private keys in the upstream examples are public test
values. They must never be reused in production.

When refreshing these fixtures, update the pinned commit and source links in
the same change, and review any differences before accepting the new snapshots.
