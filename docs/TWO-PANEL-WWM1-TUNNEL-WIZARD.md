# Two-panel WWM1 tunnel wizard

## Operator flow

The normal tunnel setup does not require the two Manager panels to connect to one another.

1. On the Manager installed on the foreign Server host, select **This panel is the Server**, enter the public address and listening port, and enter the final service address and port reachable from that host.
2. The Server Manager generates an encrypted TCP topology using a fresh random shared credential, validates the paired graphs and local listener port, registers only its own Server config, starts only its own Manager-owned Core service, and displays a WWM1 text code.
3. Copy the complete code and send it privately to the Client operator.
4. On the Iran-side Manager, select **This panel is the Client**, paste the code, choose the local Client listener address and port, and import it.
5. The Client Manager verifies the WWM1 envelope and checksum, validates the imported graph locally, checks the local listener port, registers only its own Client config and starts only its own Core service.

The Client operator can paste the code from Windows, a phone or a terminal. The Base64URL representation has no line-wrap requirements; whitespace inserted while copying is ignored.

## WWM1 envelope

The visible representation is:

    WWM1:<base64url(canonical-json-envelope)>

Version 1 contains:
- format identifier, version, Client role and creation timestamp;
- public Server connector address and port;
- the generated Client WaterWall config graph;
- SHA-256 checksum over the canonical JSON envelope before the checksum field is added.

The bundle deliberately does not contain:
- the Server WaterWall graph;
- the Server's final local-service address or port;
- a Manager URL, SSH destination, Agent ID, CA, TLS private key or shell instruction.

The Server graph and its final destination stay on the foreign Server Manager. On Client import, the receiving Manager only overrides the Client graph's local TcpListener address and port. The remote connector must still match the Server address and port embedded in the code.

## Security model and limitations

Base64URL is an encoding, not encryption. A WWM1 code contains the shared AEAD tunnel credential in readable form because the Client needs that credential to connect. Treat the full code like a password and transfer it only to the intended Client operator over a private channel. Never paste it into public issue trackers, logs or chat rooms.

The SHA-256 checksum detects accidental transfer corruption. It is not a digital signature and does not authenticate the sender; a person who can edit the code can also recompute its checksum. WWM1 v1 therefore relies on the operator's private copy/paste channel and should not be described as a signed identity credential.

The server-side UI generates the shared secret with the browser's cryptographically secure random-number generator. It is not sent to another Manager over a network connection. The Server Manager registers only its own Server graph; the Client Manager registers only its own Client graph. Neither Manager has a remote control API for the opposite host.

The setup validates generated endpoint pair compatibility before export, validates the imported Client graph shape on the Client panel, and performs a local listener-port preflight before each Manager registers its local graph. This initial wizard explicitly skips the isolated two-graph runtime startup test during local registration/import. Core startup is requested locally and does not establish end-to-end remote connectivity. Operators must separately ensure the Server data port is allowed by the host/provider firewall and confirm actual traffic through the tunnel.

No firewall rule is created or changed by the wizard. It does not expose an extra Manager control port. Existing advanced peer-based two-host deployment APIs remain available for operators who intentionally use that separate mechanism; they are not part of this default WWM1 flow.