# Guided TUN / RawSocket Packet Gateway and Router

## Scope and topology

The Network family includes a single-host IPv4 packet-to-connection gateway. It is not a two-endpoint encrypted tunnel and does not replace the Advanced Graph Editor.

Supported guided topologies:

**TunDevice ingress**

\`\`\`
TunDevice (Layer 3)
    -> PacketsToConnection (Layer 3 packet / Layer 4 connection bridge)
    -> [optional Router (Layer 4)]
    -> TcpUdpConnector
\`\`\`

**RawSocket capture ingress**

\`\`\`
RawSocket (Layer 3 capture / raw injection)
    -> PacketsToConnection
    -> [optional Router]
    -> TcpUdpConnector
\`\`\`

These boundaries are source-derived:

- \`TunDevice\` and \`RawSocket\` are Layer-3 packet adapters, not TCP stream nodes.
- \`PacketsToConnection\` accepts complete IPv4 datagrams, feeds them into its lwIP transport bridge, and exposes supported TCP/UDP flows as normal WaterWall connection lines.
- \`Router\` is a Layer-4 connection branch selector. It does not route raw packets directly. The optional Router is therefore placed only after \`PacketsToConnection\`.
- The default egress uses \`TcpUdpConnector\` with \`dest_context->address\` and \`dest_context->port\`, preserving each packet-derived connection's original destination.

Official references:

- [TunDevice](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TunDevice)
- [RawSocket](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/RawSocket)
- [PacketsToConnection](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/PacketsToConnection)
- [Router](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/Router)
- [TcpUdpConnector](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TcpUdpConnector)

## Guided Router rule

The optional Router configuration is deliberately limited to one metadata-only rule:

- Match a selected destination network: TCP, UDP, or TCP+UDP.
- Match one exact destination port.
- Send that connection to one separately named \`TcpUdpConnector\` branch with a fixed destination host and port.
- All unmatched connections follow the Router's top-level \`next\` default branch, whose connector uses the original \`dest_context\` address and port.

The rule contains both \`network\` and \`destination-port\`; WaterWall AND-combines different conditions in one rule. The first matching rule wins. No root sniffing, payload protocol inspection, GeoIP/GeoSite lookup, credentials, DNS resolution, or arbitrary route expression is generated.

This is a fixed redirect rule, not a generic policy editor. More complex routing remains in the Advanced Graph Editor.

## TunDevice mode

The builder creates a \`TunDevice\` with:

- Operator-supplied interface name and IPv4 address/CIDR.
- Operator-supplied device MTU.
- \`gso: false\`.
- \`route-table: "off"\`.
- \`system-route: false\`.
- \`fragment-policy: "reassemble"\`.

The Manager does not create the TUN device, add OS routes, install policy routes, enable forwarding, configure NAT, change DNS, or write shell hooks.

The operator must separately plan and apply the OS-side route that directs the intended IPv4 traffic into the TUN. The outer destinations used by the connector must remain reachable without being recursively routed into the same TUN. The generated JSON is only a draft.

### Linux reverse-path-filter side effect

The official TunDevice schema and implementation document that when WaterWall Core starts a Linux TunDevice, it writes \`0\` to both:

- \`/proc/sys/net/ipv4/conf/all/rp_filter\`
- \`/proc/sys/net/ipv4/conf/<device-name>/rp_filter\`

This happens even when \`route-table: off\`. The setting is not restored when the TUN device stops.

The Manager builder does not start Core or write sysctls. Nevertheless, an operator must review this global Linux side effect before any separately authorized activation. Do not describe \`route-table: off\` as preventing the \`rp_filter\` change.

## RawSocket capture mode

The guided RawSocket mode uses:

- \`capture-filter-mode: "source-ip"\` only.
- Operator-supplied IPv4 source address/CIDR ranges.
- \`capture-protocols: [6, 17]\` to limit capture to TCP (IPv4 protocol 6) and UDP (protocol 17), the transport protocols supported by this PTC gateway.
- \`fragment-policy: "reassemble"\`.
- \`skip-sysctl: true\`.
- \`kernel-queue-tune: false\`.
- No explicitly assigned \`mark\`; WaterWall's own documented automatic behavior remains in effect.

The builder does not generate \`dest-ip\` capture mode: the current source-derived schema states that only \`source-ip\` is implemented and \`dest-ip\` fails. For outgoing destination capture use a TunDevice design instead.

### RawSocket is an explicit host-impact choice

When capture is enabled, RawSocket captures matching IPv4 packets from the host networking stack and drops them from the normal kernel path so that WaterWall receives them. Its raw output injects IP packets back into the system and bypasses conntrack.

On Linux, capture uses NFQUEUE/iptables rules and requires \`CAP_NET_ADMIN\`. The selected TCP/UDP protocol allowlist additionally requires the iptables BPF match (\`xt_bpf\`). Raw output also uses the documented raw-socket/conntrack-bypass behavior. Windows uses WinDivert.

The settings \`skip-sysctl: true\` and \`kernel-queue-tune: false\` skip the documented best-effort sysctl performance tuning and kernel queue tuning; **they do not disable RawSocket's NFQUEUE/iptables setup or raw-output conntrack bypass**.

The UI requires an explicit acknowledgement before it will generate a RawSocket configuration. This acknowledgement is informational and does not authorize or perform live activation.

**RED LINE D compatibility:** the Manager builder, installer, upgrade scripts, and deployment workflow do not create or alter UFW/iptables rules. The Core configuration is only downloaded. Do not activate a RawSocket capture configuration as part of this guided builder or an upgrade. Any future activation workflow must be separately reviewed and explicitly authorized by the project owner.

Capture ranges match source IPv4 addresses of packets destined for local host addresses. This template does not pretend that destination-IP capture is supported. Keep ranges narrow and review which traffic will be intercepted before using the configuration.

## Protocol, MTU and fragment limitations

\`PacketsToConnection\` currently supports:

- IPv4.
- TCP.
- UDP, as per-flow WaterWall connection lines.

It does not support IPv6 or ICMP. Unsupported packets are conservatively dropped. Upstream input must be a complete IPv4 datagram: IPv4 fragments must be reassembled before PTC. The template explicitly selects \`fragment-policy: "reassemble"\` on the packet adapter.

The PTC \`mtu\` is omitted so WaterWall uses the documented Core \`misc.mtu\` value (fallback 1500). This is an instance construction default, not path-MTU discovery or negotiation. UDP pause is lossy: datagrams arriving while paused can be dropped.

This gateway is not a full IP router, does not implement IPv6, does not preserve ICMP, and does not promise generic packet transparency.

## Validation and operational boundary

The builder:

1. Validates interface/CIDR/MTU or RawSocket source-capture inputs locally.
2. Requires explicit RawSocket host-impact acknowledgement when that ingress is selected.
3. Generates the source-backed node graph.
4. Submits the graph to \`/api/validate/config\` for documented node-schema and graph/layer validation.
5. Allows a JSON download only when static validation succeeds.

It does **not**:

- Probe the installed WaterWall binary for exact node support.
- Create TUN or RawSocket devices.
- Start or stop the Manager-owned Core.
- Install routes or policy rules.
- Change sysctls, forwarding, NAT, DNS or firewall rules.
- Install packages or grant capabilities.
- Perform a Router live traffic test, PTC connection test, WireGuard handshake, throughput test, or packet capture.
- Use Sandbox, Bubblewrap, namespace isolation, or isolated runtime validation.

The exact installed-build capability profile remains a separate release gate and is enforced before activation. The historical Sandbox/Bubblewrap path is disabled and archived; it is not required for this feature.
