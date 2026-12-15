# Ecosystem trust boundary

PECS separates the trust decision from the transport that carries bytes. This
page states where the trust anchors live, what the optional ecosystem
infrastructure can and cannot do, and how the current Mobile Profile v0.3
binary-credential alignment stands.

## Where the trust anchors live

- **Device identity** — a 32-byte Ed25519 seed on the device derives its
  identity key; the seed never leaves the device (or its secure element).
  Possession of the key is the identity; there is no CA, account or cloud.
- **Issuer authority** — the issuer's 32-byte seed lives only on the
  provisioning station. Devices pin the derived 32-byte Ed25519 public key as
  their trust anchor (`popopx_config.trust_anchor`, or
  `APP_MOBILE_AUTHORITY_PUB_HEX` / `CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX` on
  the BLE bridge). With no anchor no peer credential and no pairing is
  accepted.
- **OTA publishers** — up to four Ed25519 publisher public keys are pinned in
  firmware at build time; the publisher seed stays on the signing host and
  never enters an image or a device.
- **Pairing replay state** — accepted offers are recorded on the device in
  the CRC-protected `pair_used` ring before pairing succeeds.

The trust anchor is always pinned in the device and the issuer's 32-byte
seed; nothing on the wire can replace it.

## Optional relay and Mac node

The Edge relay and a Mac node are **optional** infrastructure, never trust
anchors. A direct D2D, UART or BLE link needs neither. A relay forwards
ciphertext under the TTL contract and sees routing metadata and ciphertext
length only; header-bound AEAD prevents it from altering frames undetected.
A Mac node or a phone is just another endpoint: it must present a credential
that verifies against the device's pinned issuer anchor like any peer. Signed
v2 route adverts pin the issuer key; unsigned v1 adverts remain notice-level.
Removing, replacing or compromising optional infrastructure does not change
the device or issuer anchors. See [Security](security.md) and
[Architecture](architecture.md).

## Mobile Profile v0.3 credential alignment

The firmware speaks the binary Mobile Profile v0.3 credential and CRL
dialect only (see [Mobile profile](mobile-profile.md)):

- `0005` Auth accepts one binary PC credential write — 97-byte header plus
  64-byte signature, 193 bytes with the label, at offset 0, ceiling
  `PECS_CRED_MAX_SIZE` (193 bytes), reachable from ATT MTU 247 up. At MTU 23
  the write does not fit and the Auth status reads `FAILED`.
- `0006` CRL accepts the legacy whole `'P'` list (120 bytes with zero
  entries, 760 at 16 entries) in one write at MTU >= 123, or the v0.3
  BEGIN/CHUNK/COMPLETE fragments at every MTU, committed through the A/B
  slots.
- The Offer characteristic `0004` serves `popopx://pair?v=1&d=` with the
  121-byte `0xB8` offer embedded.

Client alignment status: the released iOS app still writes the 14-key JSON
grant and JSON CRL, which current firmware rejects (`FAILED`, zero D2D
frames) — this is an asserted rejection, not a passing lane. Feature branches
Android `23003e3b1` and iOS `6d97c67e2` implement the binary credential in one
write, the B/K/E fragments and the binary Auth status; the Android branch
reads the offer URI from `0004` and the iOS branch accepts the firmware URI.
Both branches are unreleased and no client/board combination has run on real
hardware: `evidence.hardware_runs` stays empty and every hardware row remains
`hardware_pending`. Details are in [Interop evidence](interop-evidence.md).

## Boundary rules for deployers

- Treat the issuer 32-byte seed as the root of trust: back it up offline and
  keep it on the provisioning station only.
- Never ship a seed, Wi-Fi PSK or private key in firmware, bundles or images;
  provision secrets out of band.
- Pin keys at build or provisioning time; never accept an anchor from a
  network or phone at runtime.
- Read any connectivity or cloud-adjacent component (relay, Mac node, phone)
  as transport only; it cannot grant capabilities or revoke trust.
