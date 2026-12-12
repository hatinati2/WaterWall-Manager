# Browser-only WireGuard Client Handoff

## Scope

The static-peer WireGuard packet-mode builder now supports a browser-only `WWM-WGCLIENT1:` handoff. It is deliberately separate from the Manager-backed `WWM-TEMPLATE1:` workflow.

The code contains exactly one supported static-peer Client graph. It includes the Client private key and, when configured, the shared preshared key (PSK). It excludes the Server graph and Server private key. The Server public key and peer endpoint are necessarily present in the Client config.

This is a manual configuration handoff only. It does not create a Manager tunnel draft, register Core configuration, write files on a host, start/stop services, change routes, or alter firewall rules.

## Export on the source browser

1. Open Network / Reverse and select **Packet mode (static peers)**.
2. Enter both endpoint keypairs and any optional PSK. Keep the existing local X25519 verification or operator-attestation requirement.
3. Validate/generate the two graphs. The existing Manager API validation receives redacted graphs only.
4. Choose **Create browser-only Client code**.
5. Copy the displayed `WWM-WGCLIENT1:` text manually and transfer it through a trusted out-of-band channel.

Code generation serializes the already-generated Client config in browser memory. It does not call an export API or save a design to the Manager library. The source Server private key is not part of the Client config and is not included in the envelope.

## Import on the receiving browser

1. Open the same static-peer WireGuard builder on the receiving Manager.
2. Paste the complete `WWM-WGCLIENT1:` code into **Import a WireGuard Client code**. Import works before generating a local tunnel.
3. The browser decodes a bounded, versioned envelope and accepts only the expected three-node topology: `TunDevice -> WireGuardClient -> UdpConnector`. It checks required key encodings, peer shape, interface/MTU fields, IPv4 CIDRs and consistency between the peer endpoint and UDP carrier.
4. The receiving page sends a redacted copy to its own `/api/validate/config` endpoint. The WireGuard Client private key is replaced with the structural placeholder and any peer `presharedkey` is removed. No real private key or PSK is sent to either Manager API.
5. On successful schema/graph validation, the full imported Client graph remains in the current page's React memory and can be downloaded as `waterwall-wireguard-client-imported.json`.

The imported graph is not written to localStorage, sessionStorage, the Manager database, the saved design library, Core configuration, or any persistent host file. Closing or refreshing the page clears the in-memory imported copy; download the Client JSON before leaving the page.

## Format and security limits

- Prefix: `WWM-WGCLIENT1:`; envelope version: `1`.
- The payload is Base64URL-encoded JSON. Base64URL is encoding, not encryption. Anyone holding the code can decode and read the Client private key and optional PSK.
- There is no checksum, digital signature, MAC, sender authentication, recipient binding, expiry, nonce ledger, or replay protection. A holder can edit the configuration and produce a different valid code. Review the endpoint, AllowedIPs, keys and topology before downloading or using the file.
- The code is not an invitation and does not replace Agent enrollment or TLS 1.3 mTLS.
- The Manager panel remains HTTP-only. HTTP does not encrypt the page or the code displayed in it; a random URL path is not encryption. Use the panel only over a trusted private network path. Transfer the code out-of-band using a trusted channel, and do not paste it into public chat, tickets, screenshots or logs.
- Protect the downloaded Client JSON as a secret. The Server private key is not included, but the Client private key and optional PSK are.

## Validation boundary

The receiver's API sees only the redacted Client graph and performs local schema/graph validation. This does not prove that the installed WaterWall Core binary on either host supports the graph, that a WireGuard handshake succeeds, or that end-to-end traffic/throughput works. Exact installed-Core checks, staging acceptance and any separately authorized activation remain distinct release gates.

The feature does not use a sandbox, disposable Core process, or runtime isolation. It does not mutate any existing WaterWall installation or host network state.
