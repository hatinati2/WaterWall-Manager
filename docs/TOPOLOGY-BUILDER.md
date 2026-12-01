# Generic tunnel topology builder

The topology API turns a small, user-authored blueprint into two WaterWall
`nodes[]` graphs and passes them through the existing pair compiler.
It is geography-independent: endpoint IDs and labels are chosen by the operator.
`client` and `server` describe WaterWall protocol roles only.

## Supported templates

- `tcp-forward`: TCP listener on the client endpoint, TCP transport to
  the server endpoint, then a TCP connector to the destination service. The stream
  between endpoints is not encrypted; the API adds an explicit warning.
- `tcp-encrypted`: the same path with an `EncryptionClient` /
  `EncryptionServer` pair using AEAD stream mode. The first release
  supports `chacha20-poly1305` only; additional algorithms require
  installed-build capability checks.

## Example request

```json
{
  "template": "tcp-encrypted",
  "client_endpoint": {"id": "edge-a", "label": "Source edge"},
  "server_endpoint": {"id": "edge-b", "label": "Destination edge"},
  "client": {
    "listen_address": "127.0.0.1",
    "listen_port": 1080,
    "remote_address": "203.0.113.10",
    "remote_port": 9443
  },
  "server": {
    "listen_address": "0.0.0.0",
    "listen_port": 9443,
    "destination_address": "127.0.0.1",
    "destination_port": 443
  },
  "encryption": {
    "password": "REPLACE_WITH_A_RANDOM_SECRET",
    "salt": "tunnel-alpha",
    "kdf_iterations": 12000,
    "algorithm": "chacha20-poly1305"
  }
}
```

The `client.remote_address` is the address the client endpoint uses to reach
the other endpoint. The `server.listen_address` is the local bind address
on that server; they are intentionally separate fields.

The TCP port fields must also line up: `client.remote_port` is the port the
client-side `TcpConnector` dials, so it must equal `server.listen_port`, the
port opened by the server-side `TcpListener`. The builder rejects a mismatch.

Address roles are validated separately:

- `client.listen_address` and `server.listen_address` are local
  `TcpListener` bind addresses. Wildcards such as `0.0.0.0` (all local IPv4
  interfaces) and `::` (IPv6 wildcard) are valid here.
- `client.remote_address` and `server.destination_address` are outbound
  `TcpConnector` destinations. They must identify a concrete reachable host;
  `0.0.0.0` and `::` are rejected here because they are bind addresses, not
  remote destinations. Use the remote WaterWall host's reachable IP or
  hostname, and use `127.0.0.1` or the service's actual local address when the
  final service runs on the same server.

## Output and safety boundaries

The response contains the two compiled JSON artifacts, SHA-256 digests, the node
pair manifest, a readable flow summary and any validation warnings. Secrets are
present in the downloadable encrypted configs, so keep those files private.
The builder does not persist the blueprint, write to disk, connect to an Agent,
probe a WaterWall binary, change firewall rules, restart a service or deploy.

Every generated config still requires validation against the exact WaterWall
binary installed on its target endpoint. Do not treat manager-side schema and
graph validation as runtime validation.
