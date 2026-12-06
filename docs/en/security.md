# Security

## Guarantees

- **Confidentiality and integrity in transit** — transport records are
  ChaCha20-Poly1305 under per-direction keys derived by Noise XX; the D2D
  header (TTL zeroed) is authenticated as associated data.
- **Mutual authentication** — XX proves possession of the static keys; the
  Ed25519 bind proves the static key belongs to the claimed identity.
- **Replay resistance** — explicit sequence numbers plus a 64-entry sliding
  window checked before decryption.
- **Relay blindness** — forwarding nodes never see plaintext or keys; they
  can drop frames but cannot read, redirect or alter them undetected.
- **Firmware authenticity** — OTA envelopes are Ed25519-signed; devices pin
  the publisher key and enforce anti-rollback.
- **Revocable authorization** — signed CRLs let an issuer retire a
  credential before its validity window ends; see [Revocation](revocation.md).
- **Key isolation** — signing can stay behind the signer vtable, so an
  Ed25519 private key never has to enter the host address space; see
  [Secure storage](secure-storage.md).

## Out of scope / non-goals

- **Traffic analysis** — a network observer sees node ids, frame types,
  sizes and timing. PECS does not pad or shape traffic.
- **Denial of service** — a relay can drop frames. Availability requires
  redundant paths at the application level.
- **Endpoint compromise** — if the seed is extracted, the identity is
  compromised; use read-protected storage or a secure element.
- **Physical Wi-Fi provisioning** — signed bundles do not hide secrets;
  Wi-Fi PSKs are delivered inside an encrypted session instead.
- **Forward secrecy across device compromise** — session keys are ephemeral
  per handshake, but a stolen long-term seed allows impersonation in new
  sessions.

## Threat model summary

| Adversary | Can do | Cannot do |
|-----------|--------|-----------|
| Passive radio observer | see metadata | decrypt payloads |
| On-path relay | drop traffic | modify frames undetected |
| Rogue device | present its own keys | forge the bind of another identity |
| Stolen credential | assert granted caps until expiry or revocation | change its caps or subject |
| Extracted seed | impersonate the device | decrypt old sessions (ephemeral DH) |

## Implementation notes

- Constant-time comparisons for tags, hashes and pinning checks; no early
  exits on secret-dependent paths in the primitives.
- The anti-replay window is updated only after the AEAD tag verifies, so
  forged records cannot advance it.
- The OTA verifier wipes its state on every exit path, success or failure.
- Entropy comes exclusively from the PAL hook; on MCUs this must be a
  hardware CSPRNG. A missing/failed RNG aborts instead of degrading.

## Key management checklist

1. Generate the authority seed once on the provisioning station; back it up
   offline (it is the root of fab trust).
2. Inject device seeds in the factory; never reuse a seed across units.
3. Pin the OTA publisher public key in firmware at build time; keep the
   seed on the signing host only.
4. Enable flash/NVS encryption where the platform offers it.
5. Rotate credentials before their validity window ends; rotate the
   authority only with a planned re-provisioning campaign.

## Reporting

Security reports: security@popopx.chat. Do not open public issues for
embargoed findings.
