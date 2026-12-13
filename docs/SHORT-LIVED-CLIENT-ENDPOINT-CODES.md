# Short-Lived Client Endpoint Transfer Codes

## Purpose and format separation

The saved Advanced Graph Editor can create a **Client-only** copy/paste transfer code from a locally saved design whose local role is Server.

The code uses the distinct prefix:

`WWM-TEMPLATE1:`

It is deliberately separate from:

- `WWM1:` — the legacy encrypted TCP tunnel wizard code. Its format and behavior remain unchanged.
- `WWM-ADVANCED1:` — the complete advanced design transfer code, which includes both endpoint graphs and pair mappings.

No legacy WWM1 parser, endpoint rewrite, import route, invitation code, or pairing protocol is modified by this feature.

## Issuance

To issue a code:

1. Build and save a complete two-endpoint design in the Advanced Graph Editor.
2. Select that saved design with local role **Server**.
3. Choose **Generate 5-minute Client code**.
4. The Manager validates and compiles both endpoint graphs and the declared node-pair mappings using its existing source-derived validation path.
5. The generated envelope contains only the compiled Client endpoint graph and the Client draft's display name.

The code does not include:

- The Server endpoint graph.
- The Server's final local-service destination.
- Manager private identities or private Manager keys.
- Pairing invitations or Agent credentials.
- Other unrelated Manager configuration.

The Client graph can legitimately contain Client-side passwords, private keys or shared tunnel credentials required by that tunnel. The whole code must therefore be treated as a secret.

## Code lifetime and replay behavior

- The format version is 1.
- The envelope declares a five-minute lifetime from issuance, and the receiver checks that declared time window.
- The envelope is not digitally signed. Its SHA-256 checksum is unkeyed, so it detects accidental corruption but does **not** prevent a person who can edit the code from changing its contents, timestamps or checksum. The five-minute lifetime is therefore not a cryptographically enforced expiry against a deliberate editor.
- The receiver rejects malformed, oversized, checksum-mismatched, duplicate-key, future-dated or unsupported-field envelopes, and rejects codes whose declared expiry has passed.
- The receiver validates the Client graph against its local WaterWall node schemas and graph/layer contracts before saving it.
- A random 192-bit nonce is stored as a SHA-256 digest in the receiving Manager's private SQLite database.
- The code can be imported only once **on each receiving Manager** while accepted by that Manager. Re-import on that same Manager is rejected.
- Expired nonce records are pruned on later imports.

**Scope of the one-use guarantee:** this is an offline copy/paste format with no online sender and no recipient-specific binding. The nonce ledger therefore guarantees one use per receiving Manager, not global one-time use across multiple different Managers. A copied code could be accepted once by another Manager. Share it privately only with the intended receiver.

**Security boundary:** do not rely on this unsigned format's checksum, declared expiry or nonce as proof of authenticity, proof of sender identity, or protection against a malicious recipient/code editor. The feature currently provides a bounded, local draft-transfer workflow, not an authenticated invitation protocol.

## Integrity is not encryption or sender authentication

The code uses Base64URL and a SHA-256 checksum:

- Base64URL is encoding, not encryption.
- The unkeyed checksum can detect accidental corruption but is not a digital signature or a keyed message authentication code.
- It does not cryptographically authenticate the sender or prove which Manager issued the code.
- Anyone who obtains a code can read the Client configuration and any credentials it contains.

Use a private, trusted transfer channel. **The existing Manager panel is HTTP-only under RED LINE A.** The export response and import request therefore carry the code over unencrypted HTTP. Use this feature only through a trusted private network path; the random panel path is not encryption. This is a warning, not permission to migrate the panel to HTTPS. Never paste the code into public issues, chat rooms, screenshots, source code, or logs.

This format does not replace Manager-to-Manager Agent pairing or TLS 1.3 mTLS. RED LINE B remains unchanged.

## Import and local storage

On the receiving Manager:

1. Paste the complete `WWM-TEMPLATE1:` code into the Advanced Graph Editor's Client endpoint import section.
2. The Manager checks the prefix, strict JSON envelope, exact fields, declared issue/expiry window, unkeyed checksum, nonce shape, Client graph shape and local schema/graph validity. These checks do not authenticate the issuing Manager or make the declared expiry tamper-proof.
3. The code nonce and the Client endpoint draft are stored atomically in that Manager's private tunnel database.
4. The imported item appears in the **Imported local Client endpoint drafts** list.
5. The operator can load only that Client graph into the Client side of the Advanced Graph Editor or delete only that local endpoint draft.

The private database is owner-only. Imported endpoint-draft listings return metadata only; they do not return graph settings or secrets. The graph is returned only when the operator explicitly loads the selected draft.

Import does not:

- Import or replace a Server graph.
- Change the current local Server graph.
- Register, overwrite or remove any Core configuration.
- Start, stop, restart or activate a service.
- Change ports, routes, firewall rules, sysctls, packages or unrelated services.
- Contact or modify the issuing Manager.

The imported Client configuration may contain secrets. Protect the Manager database and the downloaded/exported code accordingly.

## Validation boundary

The issuing Manager validates both endpoint graphs and pair mappings before issuing a code.

The receiving Manager validates only the Client endpoint graph because the Server graph and pair manifest are intentionally not transferred. This local validation does not independently re-run cross-endpoint pair validation.

This feature does not yet prove exact installed-Core version compatibility. The separate Roadmap gate remains: bind each template to the exact installed Core version on each selected Manager and block unknown support before activation.

Importing a code stores a draft only. It is not a deployment or runtime acceptance test.

## Frozen-rule impact

- RED LINE A: the existing HTTP-only panel, configured port, random base path, login/session/cookie/CSRF behavior, API routing, authentication, authorization and access method are unchanged.
- RED LINE B: the `WWM1.` Noise-PSK onboarding, `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`, HKDF-SHA256, TCP/WebSocket fallback, local Ed25519 identities and ongoing TLS 1.3 mTLS Agent channel are untouched.
- RED LINE C: no Sandbox, Bubblewrap, namespace isolation or isolated runtime validation is implemented, run, expanded or made a prerequisite.
- RED LINE D: no upgrade script, `manager.env`, admin credential, panel port/base path, paired Agent identity, unrelated package/service, firewall rule or pre-existing manual WaterWall resource is changed.

The feature modifies only repository code and the receiving Manager's private draft database when an operator explicitly imports a code. It does not perform any live server operation as part of development or CI.
