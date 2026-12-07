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
- **Replay-resistant pairing** — every offer carries a fresh nonce, and
  accepted offers are recorded across reboots, so a captured offer cannot
  re-pair a device; see [Pairing](pairing.md).
- **Authenticated route origins (opt-in)** — v1.2.1 adverts can be
  Ed25519-signed and pinned, turning a pinned origin's routes into trusted
  facts while unsigned adverts stay notice-level; see
  [D2D frames and routing](d2d.md).

## CRC-32 is a corruption detector, not a MAC

Persisted protocol records — the CRL slots and commit marker, the
`pair_used` replay ring — carry a CRC-32. That check detects torn or
accidental writes across a power cut or flash fault, so a half-written
slot fails closed as `POPOPX_ERR_CORRUPT` instead of being trusted. It is
unkeyed: anyone who can rewrite storage can recompute it, and a valid CRC
proves nothing about authenticity. Do not use a passing CRC as a
tamper check anywhere above the storage adapter.

The trust split is deliberate:

- **Authenticity and tamper-evidence** — Ed25519 signatures: CRL lists
  are re-verified against the pinned anchor on every load, pairing offers
  are self-signed, credentials and OTA envelopes are issuer-signed. On
  the wire the same role is played by the Noise/AEAD layer. Identity keys
  are additionally gated by the Strategy 2 eligibility rule (canonical,
  on-curve, non-identity, prime-order subgroup) before any signature is
  verified — see [Identity](identity.md).
- **Anti-rollback** — the strictly monotonic, persisted `epoch` compared
  against the commit marker (see [Revocation](revocation.md)), never the
  CRC.
- **Trusted storage boundary** — both mechanisms assume the storage
  backend itself is not attacker-writable. An adversary who can replace
  the commit marker *and* both slots with an older consistent set defeats
  the epoch check; there is no secure counter in this design. Read-protect
  the partition, or keep the state in a secure element, when that class
  matters.

## Offline operation and revocation

PECS is built for devices that may never be online, so revocation has
explicit boundaries:

- **No live revocation feed.** A device learns about a revocation only
  when it receives a newer signed CRL. Producing, scheduling and
  delivering that list — over the air, at provisioning time, or in a
  management frame — is application work; no distribution protocol ships
  in this tree.
- **Until the next list arrives**, enforcement is bounded by what the
  device holds: the last verified list, the local `max_age_s` staleness
  gate, and the validity windows inside credentials.
- **No-RTC devices** have no freshness enforcement: `now_s == 0` disables
  the `issued_at`/`ttl_s`/`max_age_s` checks, while the anchor and the
  Ed25519 signature remain mandatory. A windowed credential presented to
  a handle without a wall clock is denied `POPOPX_ERR_TIME` rather than
  trusted indefinitely.
- **Fleet policy**: `fail_closed = 1` refuses to start without a valid
  list (a fleet-lockdown posture); `fail_closed = 0` keeps working
  offline with the last-known state. Revoking a fully offline device is
  therefore not immediate — pair time-critical bans with operational
  controls, and remember that a serial-0 CRL entry revokes every
  credential of that subject as soon as the device sees the list.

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

Route advertisements (see [D2D frames and routing](d2d.md)) exist in two
versions. The v1 format is **unsigned by design**: a relay must be able to
re-originate it without keys, so a neighbour can claim reachability it does
not have, inflate or deflate metrics, or replay an old advert. Such routes
are learned at notice level only.

v1.2.1 adds a signed v2 advert: the origin binds its route list to an
Ed25519 public key, and a router with that key pinned through
`popopx_router_set_advert_issuer()` stores the derived routes as
`TRUSTED`. Trusted routes cannot be forged without the origin key, and a
notice-level advert can never overwrite a trusted route (trusted adverts
may upgrade notice-level ones; static routes are never displaced). The
metric stays outside the signature because every relay bumps it, so it
remains advisory even on trusted routes.

Local mitigations are unchanged: an advert is accepted only on a real
ingress link (locally injected adverts are refused), relayed adverts have
their metrics recomputed per hop instead of trusted verbatim, `0xFF` means
unreachable and is never learned, malformed payloads and bad signatures
are dropped before any state change, and a per-ingress-link rate limit
(8 adverts per 1000 ms by default) bounds the work a flood can force. The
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
of the persisted credential inside `popopx_init()`. v1.2.1 extends the gate
to delegation: `popopx_authorization_check_chain()` takes a root-first
chain of 1..`PECS_CRED_MAX_CHAIN` credentials, requires every link to
attenuate, binds the leaf to `expected_subject` and checks every link
against the CRL — revoking an intermediate key denies the whole chain.
`popopx_authorization_check()` is exactly the depth-1 case. A revoked
`(subject, serial)` pair is `POPOPX_ERR_CREDENTIAL` in every configuration.
`cfg.fail_closed` governs CRL availability only: without a verified list a
closed node refuses with `POPOPX_ERR_NOTFOUND`, an open node proceeds, and
revocation of a known subject is never forgiven. Refusals are counted in
`authz_denied` by `popopx_stats()`.

- **No-RTC rule** — a credential carrying any nonzero validity window
  (`not_before` or `not_after`) is denied `POPOPX_ERR_TIME` when the handle
  has no wall clock (`cfg.time` is NULL). The window is never silently
  extended by reading "now" as zero.
- **Signer and provider binding at init** — with `cfg.signer` set,
  `popopx_init()` compares the signer's `pubkey()` output with
  `identity.pub` in constant time; a mismatch is `POPOPX_ERR_BINDING`, a
  missing callback is `POPOPX_ERR_ARG`, and a failing callback propagates
  its error. `cfg.identity_provider` gets the same treatment under ABI 2
  (`POPOPX_IDENTITY_PROVIDER_ABI` 2): a wrong version or a missing
  `public_key`/`sign`/`dh` hook is `POPOPX_ERR_ARG`, and a provider whose
  public key differs from `identity.pub` is `POPOPX_ERR_BINDING`.
  Provider-backed sessions then sign through the provider and re-verify
  each proof against its own key.
- **CRL load taxonomy** — startup classifies the stored state as
  `POPOPX_ERR_NOTFOUND` (no commit marker and no legacy pair),
  `POPOPX_ERR_CORRUPT` (a malformed marker or active slot — magic, length,
  CRC, version, slot id — a slot/marker epoch mismatch, or a blob that
  fails decode/verify) or `POPOPX_ERR_IO` (backend failure). Backend I/O
  propagates even with `fail_closed = 0`; freshness failures stay
  `POPOPX_ERR_TIME`. `fail_closed` relaxes only the taxonomy: at `0` every
  non-I/O outcome becomes "no valid list" and the gate above makes the
  decision.
- **Two-slot anti-rollback at load** — the commit marker names the active
  slot and carries the epoch; the loader trusts only that slot, requires
  its epoch to equal the marker's, and never falls back to the inactive
  slot when the active one is missing or corrupt. A slot blob rolled back
  under a current marker is therefore rejected, and `popopx_crl_store()`
  requires each new epoch to be strictly greater (`POPOPX_ERR_VERSION` on
  an equal epoch, so a replayed list cannot resurrect a revoked
  credential). The write order — erase inactive, write it, then write the
  marker — leaves a readable list after an interruption at any single
  step; the storage erase contract returns `POPOPX_OK` when the key is
  gone and `POPOPX_ERR_NOTFOUND` when it was already absent, and both mean
  success.
- **Re-attenuation at verify time** — `popopx_credential_verify_chain()`
  (depth 1..`PECS_CRED_MAX_CHAIN`, currently 4) anchors the root at the
  pinned key, verifies every link signature, and re-checks the attenuation
  issuance enforced: capabilities are a subset of the parent's, the validity
  window lies inside the parent's, and `SELF_ISSUED` is accepted only at the
  root. Without a wall clock — `popopx_time_info` NULL or
  `POPOPX_TIME_UNTRUSTED` — any windowed link is `POPOPX_ERR_TIME`; with
  `POPOPX_TIME_WALL` the windows are enforced. The authorization gate
  re-applies the same rules at decision time:
  `popopx_authorization_check_chain()` re-verifies signatures and
  attenuation and consults the CRL for every link.

Revocation mechanics stay in [Revocation](revocation.md) and the release
history in the [changelog](changelog.md).

## Security-closure hardening (v1.2.1)

v1.2.1 closes the findings of the v1.2 code review; every item carries a
regression test in the host suite.

1. **Pairing replay across reboots** — accepted offer bindings persist in
   a CRC-protected ring under `pair_used` and are written before
   `popopx_pairing_accept()` returns, so a captured offer cannot pair
   twice even on a device without an RTC. Residual risk: an offer older
   than `PECS_PAIR_REPLAY_SLOTS` newer pairings can be replayed again.
2. **Noise static-key boundary** — identity-provider ABI 2 adds the `dh`
   hook, so a hardware provider runs the handshake without the static
   scalar ever entering RAM; provider and seed sessions produce the
   identical transcript.
3. **CRL power-loss atomicity** — the two-slot transaction with a commit
   marker and a one-time legacy migration replaces the single-blob
   protocol; an interruption at any step leaves a readable list, and a
   rolled-back slot blob is detected instead of trusted.
4. **Delegation chains at the decision point** —
   `popopx_authorization_check_chain()` re-verifies every link, re-checks
   attenuation and windows, and denies the whole chain when an
   intermediate key is revoked; the depth-1 gate is not weakened.
5. **Route advert forgery** — signed v2 adverts, issuer pinning with a
   `TRUSTED` tier, route aging and per-ingress-link rate limiting;
   unsigned v1 adverts remain notice-level for mixed fleets.
6. **Concurrency and resource bounds** — the router threading contract is
   documented normatively (see [D2D frames and routing](d2d.md)), and CI
   now enforces tiered size budgets plus a report-only stack-usage
   census.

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
