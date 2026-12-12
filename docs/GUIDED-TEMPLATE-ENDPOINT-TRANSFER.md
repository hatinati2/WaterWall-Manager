# Guided Client Endpoint Transfer

## Purpose

The guided paired tunnel builders expose the reusable `WWM-TEMPLATE1:` Client-only draft-transfer workflow directly beside their own generated configurations. Operators do not need to convert a guided design manually in the Advanced Graph Editor.

The feature is a configuration-draft transfer path, not a deployment path.

## Supported paired templates

The direct panel is present in:

- Generic guided linear TCP stream composer.
- VLESS over TLS.
- VMess over TLS.
- VMess over WebSocket and TLS.
- Trojan over TLS.
- QUIC over UDP.
- KCP over UDP.
- UDP-over-TCP.
- ENet over UDP.
- GNS over UDP.
- RTMP and RTMPS.
- TCP Reverse with its configured plain/TLS/Reality V2/Mux carrier choices.
- ConnectionStripe multi-path TCP with its configured plain/TLS carrier.

The importer remains available when the selected template has not yet been generated. Issuing a new code is enabled only after that template's Client graph, Server graph and declared pair mappings pass its existing pair-validation path.

## Issuing a Client-only code

1. Open the required paired guided template on the source Manager.
2. Enter the endpoint parameters and validate/generate both configurations.
3. Review the warnings and the actual Client and Server graph previews.
4. Choose **Create Client-only code** in that same template's transfer panel.
5. The source Manager stores the complete validated pair as a private local Server-role design draft, then calls the existing `WWM-TEMPLATE1:` export endpoint with that draft ID.
6. The export path validates the stored pair again and returns only the Client endpoint graph in the code.

The complete Server graph, its final local-service destination, and Manager private identities are not included in the exported Client code. The source Manager's private draft library retains the complete pair, including any credentials in the stored design. Protect that private state directory as sensitive data.

The source UI does not write or register a Core config, start/stop a service, change a host port, edit a firewall, or alter routes.

## Importing on the receiving Manager

1. Open the same paired guided template family on the receiving Manager. The import panel can be used before generating a local pair.
2. Paste the complete `WWM-TEMPLATE1:` code and choose **Validate and import Client endpoint**.
3. The receiving Manager checks the format and local Client graph against its documented schemas and graph/layer contracts, then atomically stores a private local Client endpoint draft and its nonce record.
4. The panel fetches only that selected draft and offers its Client JSON as a download. The draft is also listed in the Advanced Graph Editor's imported local Client drafts, where it can be loaded into the Client graph editor or deleted by exact ID.

Import does not load a Server graph, replace a local Server graph, register Core configuration, start/stop Core, or alter network/host resources. The operator must review the downloaded Client file and use any later Core registration/deployment flow as a separate, explicitly authorized operation.

The receiver does not possess the Server graph or pair manifest, so its import validation is limited to the Client graph. Cross-endpoint pair compatibility was validated on the source Manager before issuance; it is not re-run at the receiver.

## Security limits

Treat the code and both endpoint designs as secrets. Client-side credentials can be embedded in the code.

- Base64URL is encoding, not encryption.
- SHA-256 is an unkeyed checksum, not a signature or MAC. It can detect accidental corruption but does not authenticate the issuing Manager or stop a code holder from changing the payload and recomputing the checksum.
- The receiver checks the declared five-minute expiry against its local clock, but the code is unsigned and a holder can change the declared expiry. This is not a tamper-proof expiry boundary.
- The random nonce ledger rejects a second import on the same receiving Manager. There is no global one-time-use guarantee or sender/recipient binding across different Managers.
- The code does not replace Agent pairing, the authenticated TLS 1.3 mTLS peer channel, or an authenticated invitation protocol.
- The product's existing panel is HTTP-only. Code export/import therefore travels over unencrypted HTTP. Use only a trusted private network path. A random URL path is not encryption. This feature does not change the panel's HTTP model.

Do not put the code or generated endpoint configs in public issues, screenshots, public chat, source control, or logs.

## Explicit exclusions

### WireGuard

The static-peer WireGuard packet template is intentionally excluded from this Manager-stored workflow. Its real Client private key and optional PSK must remain browser-only and must not be sent to the issuing Manager API or stored in that Manager's private tunnel library. A separate browser-only Client transfer design is still required before adding equivalent one-sided distribution for WireGuard. The existing per-endpoint redaction during graph validation is unchanged.

WireGuard connection mode is a separate account-backed AuthenticationClient/AuthenticationServer topology and is not approximated by this static-peer workflow.

### Single-host templates and advanced graphs

Local SOCKS5/HTTP proxy templates and the single-host TUN/RawSocket packet gateway are not paired endpoint templates and therefore do not expose this transfer panel. Their configuration remains local to the host on which they are built.

The general-purpose Advanced Graph Editor retains the original export/import panel. The paired guided templates use the same validated transfer primitive without claiming support for arbitrary graph layouts outside their own source-derived template validators.

## Verification boundary

Backend and browser tests cover the local draft/transfer behavior and assert that this workflow does not call Core-mutating endpoints. CI does not prove exact installed-Core runtime compatibility, service startup, end-to-end application connectivity, throughput, or production readiness. Those remain separate release and staging gates.

No live VPS operation is performed by creating, exporting, importing, or downloading one of these drafts.
