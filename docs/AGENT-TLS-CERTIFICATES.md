# Manager and Agent TLS certificates

This document covers only the encrypted Manager-to-Agent control channel. It
does not define or modify WaterWall tunnel node settings.

## Two supported Manager server-certificate choices

The Manager server identity is separate from the Agent client identity. Both
choices use TLS 1.3, require an Agent client certificate, and still apply the
Manager's per-Agent approval, certificate URI binding, and replay checks after
the TLS handshake.

### 1. Private Manager CA (self-signed)

The Manager creates a private Ed25519 root CA and a short-lived Manager server
leaf certificate. The private key and certificate are held in the existing
Manager state directory with owner-only permissions.

The Agent must receive and trust the Manager CA's **public certificate** over
a separately authenticated provisioning process before connecting. The CA
private key must never be copied to an Agent. This repository currently stores
the public trust certificate locally but does not yet distribute it to Agents.

Use this mode for private networks or controlled deployments where the Manager
CA can be securely pinned on every Agent.

### 2. Public domain certificate

The Manager can import an externally issued server certificate chain and its
matching private key. A typical source is an existing ACME/Certbot-managed
fullchain.pem and privkey.pem.

The import checks the requested DNS and/or IP Subject Alternative Names (SANs),
key/certificate match, leaf server-auth usage, chain order and signatures,
certificate validity, CA constraints, and termination at a CA in the Manager
host's operating-system trust store. The files are then held in a private
Manager-owned directory. Renewal or replacement is not automatic: changed
material is rejected until a deliberate renewal/rotation process is designed.

Both DNS names and IP addresses are valid Manager endpoint identities. For an
IP endpoint in public-certificate mode, the issuing CA must provide a trusted
certificate with that exact address encoded as an IP SAN; an IP written only
as a DNS SAN or Common Name is not sufficient. Private-CA mode can issue the
Manager's own certificate with either DNS SANs, IP SANs, or both.

No certificate authority is contacted by this Manager code. It does not run
ACME challenges, open port 80/443, modify DNS, install Certbot, or change any
firewall rule. The certificate must already exist and be supplied by an
authorized operator.

Agents connecting in this mode validate the Manager domain certificate using
their operating-system CA trust store and must still check the expected
hostname. Public domain trust does **not** replace the private Manager CA used
to validate Agent client certificates.

## Local certificate preparation command

The package provides a local-only command named `waterwall-manager-agent-cert`.
Run it as the `waterwall-manager` service account with access to the private
Manager state directory. It supports DNS names, IPv4 addresses, IPv6 addresses,
or a combination of them.

For a private self-signed Manager CA:

```sh
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-cert configure \
  --mode private-ca \
  --dns-name manager.example.com \
  --ip-address 203.0.113.10
```

For an already-issued public certificate, first place copies of the full chain
and private key in a service-owned directory with mode 0700. The certificate
file must have mode 0644 and the private key mode 0600. For example, an
operator may copy existing Certbot output into the Manager state directory:

```sh
sudo install -d -o waterwall-manager -g waterwall-manager -m 0700 \
  /var/lib/waterwall-manager/certificate-import
sudo install -o waterwall-manager -g waterwall-manager -m 0644 \
  /etc/letsencrypt/live/manager.example.com/fullchain.pem \
  /var/lib/waterwall-manager/certificate-import/fullchain.pem
sudo install -o waterwall-manager -g waterwall-manager -m 0600 \
  /etc/letsencrypt/live/manager.example.com/privkey.pem \
  /var/lib/waterwall-manager/certificate-import/privkey.pem
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-cert configure \
  --mode public-certificate \
  --dns-name manager.example.com \
  --fullchain-file /var/lib/waterwall-manager/certificate-import/fullchain.pem \
  --private-key-file /var/lib/waterwall-manager/certificate-import/privkey.pem
```

Use `--ip-address` instead of, or alongside, `--dns-name` when the selected
Manager endpoint is an IP address. Public-certificate mode requires that the
issued certificate contain the exact IP as an IP SAN and chain to a trusted
system CA.

The command validates the material, creates the TLS 1.3 mutual-authentication
context, and stores non-secret selection metadata in
`manager-agent-tls.json` with mode 0600. It reports public certificate
fingerprints and expiry only. It never prints or exports a private key, starts
a listener, opens a socket, changes firewall/DNS settings, or edits WaterWall
tunnel files. It does not issue or renew public certificates.

Configuration is deliberately one-time: it will not silently replace an
existing identity or metadata file. Automated certificate renewal, CA rotation,
private-CA trust distribution, and the live Agent listener/connector remain
separate future work. For private-CA mode, transfer only the Manager CA public
certificate to Agents through a separately authenticated process; never copy
the CA private key.

## Trust direction is intentionally separate

There are two independent checks:

- Agent verifies the Manager's server certificate: private Manager CA trust
  in self-signed mode, or the operating-system public CA store in domain mode.
- Manager verifies the Agent's client certificate: the private Manager Agent
  CA, followed by registry approval, exact Agent URI SAN binding, and replay
  protection.

The public domain certificate's CA does not issue Agent client certificates.
The Manager's private Agent CA is not a public web certificate authority.

## WaterWall tunnel compatibility

Do not copy the Manager/Agent TLS settings into a WaterWall tunnel config.
They are separate protocols and separate certificate roles.

For WaterWall tunnel configurations, follow the exact documentation and
schemas of the installed WaterWall version:

- TlsServer requires settings.cert-file and settings.key-file. It terminates
  TLS in a WaterWall node chain. The next node receives decrypted application
  data.
- TlsClient uses settings.sni and settings.verify; with verification enabled
  it validates against the CA certificates compiled into the WaterWall
  project (utils/cacert.h). It is not configured by adding the Manager's
  private CA path to an undocumented field.
- A public certificate may be appropriate for a WaterWall tunnel endpoint
  when its issuing chain is trusted by that WaterWall build. A private
  self-signed certificate will not pass normal certificate verification unless
  that root is deliberately included in the trust bundle used by that client.
  Disabling verification is not a safe substitute.

Official WaterWall references:

- https://radkesvat.github.io/WaterWall-Docs/fa/docs/noderefs/TlsServer
- https://radkesvat.github.io/WaterWall-Docs/fa/docs/noderefs/TlsClient

No WaterWall tunnel core.json, node names, settings, links, or runtime
services are changed by the Manager/Agent certificate helpers.
