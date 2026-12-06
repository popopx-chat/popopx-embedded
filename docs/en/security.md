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

## Entropy fail-closed

Every random byte PECS consumes — device seeds, handshake ephemerals, rekey
salts, pairing nonces — comes from the PAL entropy hook through
`popopx_random()`, which fails closed:

- a NULL buffer is `POPOPX_ERR_ARG`;
- no installed PAL, no `random` hook, or a failing callback is
  `POPOPX_ERR_CRYPTO`;
- an "all zeros" success is treated as a dead source: the buffer is wiped and
  `POPOPX_ERR_CRYPTO` is returned, because an all-zero ephemeral or salt is
  never usable key material.

Callers abort rather than downgrade. A failing entropy source fails
`popopx_session_init()` and the rekey start/respond calls, so a handshake or
rotation never proceeds with a predictable ephemeral. X25519 speaks the same
language: a low-order point that yields an all-zero shared secret is
`POPOPX_ERR_CRYPTO`, not a session.

## Route advert trust

Route advertisements (see [D2D frames and routing](d2d.md)) are
**unauthenticated** control traffic: they carry no signature and no session
tag, because a relay must be able to re-originate them without keys. A
neighbour can therefore claim reachability it does not have, inflate metrics
to steer traffic away, deflate them to attract it, or replay an old advert.

What the router does about it: an advert is accepted only on a real ingress
link (locally injected adverts are refused), relayed adverts have their
metrics recomputed per hop instead of trusted verbatim, `0xFF` means
unreachable and is never learned, and advert entries never become unicast
facts beyond a best-metric next hop. What it cannot do is authenticate the
claim. Treat advert-derived routes as hints, not authenticated facts: the
session layer still decides whether a data frame is genuine, and
availability still needs redundant paths.

## Poison and the DoS trade-off

A session that sees an authentication failure poisons itself: key material
is wiped and the link is dead until a new handshake (see
[Sessions](sessions.md)). This is a deliberate fail-closed trade-off, not an
accident. An attacker who can inject ciphertext toward a device can flip one
bit in a record and force that peer slot to be poisoned; the cost is a new
handshake, and the attacker never obtains plaintext, a key, or a downgrade.

Decisions that follow from it:

- replay of a record the receiver has already seen is rejected *without*
  poisoning, so a passive replayer cannot kill a healthy link;
- handshake-stage deaths are silent in the high-level API — no
  `POPOPX_EVENT_PEER_DOWN` is emitted for a peer that was never ACTIVE — so a
  half-open handshake cannot be turned into an event storm;
- a failed slot is re-armable with `popopx_connect()`; recovery is always a
  new handshake, never a reset of the old keys;
- deployments that worry about forced-handshake load should rate-limit at
  the link layer and keep the credential capability layer strict, because
  PECS will not trade integrity for availability.

## Rekey hygiene

Online rekey (`popopx_rekey()` at the high level, the
`popopx_session_rekey_*` calls at the session layer) replaces transport keys
without re-authenticating, so it inherits the handshake's trust and adds
these rules:

- the round is role-locked to the Noise initiator, and the salt exchange is
  sealed under the **old** keys; a party that cannot read and write the old
  keys cannot join the round;
- the responder commits only after the reply is actually sent, and the
  initiator only after the echoed `SHA256(salt_A)` verifies — the key switch
  never races ahead of the wire;
- after a switch the old rx key survives for at most
  `PECS_REKEY_TOMBSTONE_FRAMES` (16) in-flight frames, then it is wiped; the
  window is bounded on purpose so a leaked old key dies quickly;
- an aborted round leaves the session on the old keys and consumes one tx
  sequence number; retry from scratch rather than reuse the record.

The phone-initiated rekey policy — who may request a rotation and how often —
is defined in the [Mobile Profile](mobile-profile.md).

## Authorization gate and time trust

v1.2 routes every credential decision through one gate,
`popopx_authorization_check()`. It verifies the credential against the
pinned anchor, binds `subject` to the expected key in constant time and then
consults the loaded CRL; the same call backs the peer-credential handshake
path, the local credential presented by `popopx_connect()` and the adoption
of the persisted credential inside `popopx_init()`. A revoked
`(subject, serial)` pair is `POPOPX_ERR_CREDENTIAL` in every configuration.
`cfg.fail_closed` governs CRL availability only: without a verified list a
closed node refuses with `POPOPX_ERR_NOTFOUND`, an open node proceeds, and
revocation of a known subject is never forgiven. Refusals are counted in
`authz_denied` by `popopx_stats()`.

- **No-RTC rule** — a credential carrying any nonzero validity window
  (`not_before` or `not_after`) is denied `POPOPX_ERR_TIME` when the handle
  has no wall clock (`cfg.time` is NULL). The window is never silently
  extended by reading "now" as zero.
- **Signer binding at init** — with `cfg.signer` set, `popopx_init()`
  compares the signer's `pubkey()` output with `identity.pub` in constant
  time; a mismatch is `POPOPX_ERR_BINDING`, a missing callback is
  `POPOPX_ERR_ARG`, and a failing callback propagates its error. The
  reserved `popopx_identity_provider` ABI (`POPOPX_IDENTITY_PROVIDER_ABI`
  1) is header-only in v1.2 and is never called by the core.
- **CRL load taxonomy** — startup classifies the stored list as
  `POPOPX_ERR_NOTFOUND` (absent), `POPOPX_ERR_CORRUPT` (a malformed epoch
  key, or a blob that fails decode/verify) or `POPOPX_ERR_IO` (backend
  failure). Backend I/O propagates even with `fail_closed = 0`; freshness
  failures stay `POPOPX_ERR_TIME`. `fail_closed` relaxes only the taxonomy:
  at `0` every non-I/O outcome becomes "no valid list" and the gate above
  makes the decision.
- **Epoch anti-rollback at load** — the stored blob is checked against
  `PECS_STORE_KEY_CRL_EPOCH`, so an image restored to an older list under a
  newer counter is rejected instead of trusted. `popopx_crl_store()` keeps
  the pair consistent by erasing the blob when the epoch write fails; the
  storage erase contract returns `POPOPX_OK` only when the key is gone and
  `POPOPX_ERR_NOTFOUND` when it was already absent, and both mean success.
- **Re-attenuation at verify time** — `popopx_credential_verify_chain()`
  (depth 1..`PECS_CRED_MAX_CHAIN`, currently 4) anchors the root at the
  pinned key, verifies every link signature, and re-checks the attenuation
  issuance enforced: capabilities are a subset of the parent's, the validity
  window lies inside the parent's, and `SELF_ISSUED` is accepted only at the
  root. Without a wall clock — `popopx_time_info` NULL or
  `POPOPX_TIME_UNTRUSTED` — any windowed link is `POPOPX_ERR_TIME`; with
  `POPOPX_TIME_WALL` the windows are enforced.

Revocation mechanics stay in [Revocation](revocation.md) and the release
history in the [changelog](changelog.md).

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
