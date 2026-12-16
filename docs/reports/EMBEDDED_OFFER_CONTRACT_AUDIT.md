# Embedded Offer Contract Audit — POPOPX Mobile Profile v0.3

- **Date:** 2026-12-08 (baseline sync re-measured 2026-12-16)
- **Task:** derive the single verifiable Offer contract from the Embedded
  C core production code, ship the executable cross-platform corpus, and
  gate client implementation on it.
- **Outcome:** PASS. The contract package exists, the corpus executes
  against the production core on Release and ASan builds, and the
  readiness gate prints the three unblock lines below.
- **Baseline commit (pin):** `7001fa890998df8a28f802f8c93e84d86b7d2197`
  (v1.2.1 tip of `main`; corpus regenerated and re-measured on
  `feat/offer-contract-v0.3`).

## A. Repository state (measured this round)

| Fact | Value |
|------|-------|
| Repository | `/Users/elliot/popopx-chat/popopx-embedded` |
| Branch | `feat/offer-contract-v0.3` (carrier branch based on `main`; `main` untouched) |
| Baseline commit (pin) | `7001fa890998df8a28f802f8c93e84d86b7d2197` (`main` tip; equals HEAD at regeneration) |
| Carrier commit | the commit on `feat/offer-contract-v0.3` that adds this package; a commit cannot contain its own SHA, so the pin is verified as HEAD or an ancestor with producer paths unchanged (see G, L) |
| Remote tip | `git ls-remote origin main` → `7001fa8…` (live query, equals the pinned baseline) |
| Original audit snapshot (2026-12-08) | `main` @ `d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11`, CI run `47814835219` green; historical, superseded by the 2026-12-16 baseline sync |
| Worktree | all 19 package files committed together on `feat/offer-contract-v0.3`; clean after the carrier commit |

## B. Evidence chain (source anchors)

Every normative statement in `docs/en/offer-contract-v0.3.md` maps to
production code read this round:

- `include/popopx/pecs_pairing.h:43-49` — magic `0xB8`, version 1,
  nonce 16 B, signed body 57 B, offer 121 B, `PECS_PAIR_URI_MAX` 288,
  prefix `popopx://pair?v=1&d=`; struct `popopx_pair_offer` at `:71-77`;
  binding struct at `:79-87`.
- `core/pairing.c:77-130` — `b64url_decode`: bound check before alphabet
  (`need > cap` → `POPOPX_ERR_BUFFER`), strict alphabet, `len % 4 == 1`
  → `POPOPX_ERR_ARG`.
- `core/pairing.c:132-146` — `offer_payload` (magic@0, pub@1, nonce@33,
  `not_after` LE@49) and `offer_signature_msg` (32-byte zero-padded
  label `POPOPX-PECS-PAIR-v1` || 57-byte payload = 89-byte message).
- `core/pairing.c:148-164` — `popopx_pair_binding_init`: `pairing_id` is
  SHA-256 of the signing message; `nonce_hash` is SHA-256 of the padded
  `POPOPX-PECS-PAIR-NONCE-v1` label || nonce.
- `core/pairing.c:166-290` — durable 4-slot replay ring; consume before
  adoption.
- `core/pairing.c:292-324` — `popopx_pair_offer_create` (Ed25519 via
  `popopx_signer_sign_checked`, deterministic nonce when supplied).
- `core/pairing.c:326-356` — `popopx_pair_offer_decode`: length and magic
  → `POPOPX_ERR_CREDENTIAL`; identity-eligibility gate (Strategy 2) →
  `POPOPX_ERR_CREDENTIAL`; self-signature verify → `POPOPX_ERR_CREDENTIAL`;
  expiry only when `now_s != 0 && not_after != 0 && now_s > not_after`
  → `POPOPX_ERR_TIME`.
- `core/pairing.c:358-401` — `popopx_pair_offer_uri` /
  `popopx_pair_offer_from_uri` (starts at `:382`): case-sensitive fixed
  prefix, unpadded base64url payload, exact 121-byte length, then decode.
- `core/pairing.c:509-549` — `popopx_pairing_accept`: identity-eligibility
  gate, signature, expiry, then durable replay consume before the offer is
  adopted.
- `include/popopx/pecs_config.h:153-154` — `PECS_PAIR_REPLAY_SLOTS 4`.
- `examples/esp32/main/app_ble_mobile.c:225-243,356-358,434` — read-only
  characteristic serving `strlen()` of the URI (no terminator), nonce
  fresh (`nonce=NULL`), `not_after=0`, regenerated at boot and on each
  accepted connection, empty string before the signer exists.
- `examples/zephyr_nrf52/src/app_ble_mobile.c:114-120,208-209,327-345` —
  offset-aware read callback (`BT_GATT_CHRC_READ` + `BT_GATT_PERM_READ`),
  same regeneration semantics.
- Error values: `include/popopx/pecs.h:25-44` (`OK` 0, `ARG` -1,
  `BUFFER` -5, `TIME` -7, `CREDENTIAL` -12, …).

## C. GATT characteristic specification (0004)

UUID `5ec50004-706f-4f70-8a2b-706f706f7821`; properties Read only; the
value is the exact 182-byte canonical URI, no terminator; empty before
bridge initialisation; regenerated per accepted connection; one phone
connection at a time; Read Blob reassembly required below a 185-byte
ATT MTU. Normative text: contract §M.

## D. URI contract

Literal prefix comparison (scheme/host/query are one fixed string),
unpadded base64url over `A-Za-z0-9-_`, no percent decoding, `+` is not
space, `len % 4 == 1` rejected, decoded length exactly 121, magic
`0xB8`, signature, expiry. Canonical length 182; any value > 288 bytes
is rejected unparsed by clients; payloads decoding past 121 B are
`POPOPX_ERR_BUFFER`. Normative text: contract §G–§H.

## E. Binary contract

121 B = 57 B signed body + 64 B signature; Ed25519 over
`label32 || body`; `not_after` int64 LE (`0` = no expiry); no serialised
version or algorithm field. Normative text: contract §D–§F.

## F. Security and error taxonomy

Client taxonomy with the rc mapping is contract §J; the two categories
sharing `POPOPX_ERR_CREDENTIAL` are split by checking magic before
signature verification (the core's own order). Identity is client
pinning (`peer_pub` vs the selected device's key) plus the device-side
replay ring; the offer authorises nothing by itself. No secret enters
the value or any log. Normative text: contract §I–§L, §Q.

## G. Vector corpus

- Files: `tests/interop/offer/{manifest.json, offer-vectors.json,
  offer_vector_gen.c, offer_probe.c, verify_offer_vectors.py,
  run_offer_vector_gen.sh, verify-offer-vectors.sh,
  check-offer-contract-ready.sh, README.md}`.
- Counts: **47 vectors — 8 positive, 39 negative; 44 core-executable,
  3 transport-declared** (GATT read failure, disconnect, trailing-NUL
  framing — the last carries bytes the C parser cannot represent and is
  declared for the client framing stage).
- Corpus identity: this 47-vector Offer corpus is distinct from the
  42-vector Mobile Profile v0.3 lanes corpus in
  `tests/interop/mobile-profile-v03/` (16 positive / 26 negative;
  credential URI, Auth, CRL, MTU clamp). The 47 and 42 counts describe
  different corpora and are never interchangeable.
- Positive generation: `popopx_pair_offer_create()` +
  `popopx_pair_offer_uri()` with fixed identity seeds, explicit nonces
  (including deterministic searches for `-` and `_` in the canonical
  payload), explicit `now_s` and `not_after` values (`0`, INT64_MAX,
  boundary equality, one-second-before).
- Negative crafting: byte flips over magic / pubkey / nonce /
  `not_after` / signature; length variants 120/121/122; alphabet and
  prefix violations; expiry one second past `not_after`; an untrusted
  self-signed offer for the client pinning stage.
- Every expected core rc is asserted against a live core execution at
  generation time; the generator aborts on any mismatch (the original
  audit caught and corrected four expectations where the bound check
  legitimately fires before the alphabet scan — the corpus now pins
  that order).
- Manifest pins: `embedded_commit` (full SHA, the baseline commit the
  corpus was generated and measured at), generator
  `embedded-offer-vector-generator 1.0.0`, SHA-256 of
  `offer-vectors.json`, counts, per-vector index, trusted device key.
- Commit pin rule: the verifier and the readiness gate accept
  `embedded_commit == HEAD` or an ancestor of HEAD, and independently
  require the producer paths (`core/`, `include/`, `pal/`,
  `CMakeLists.txt`) unchanged from the pin to HEAD and clean in the
  working tree.
- Determinism: two consecutive generator runs at the pinned baseline
  produced byte-identical files (`sha256` below).

## H. Execution results (baseline sync 2026-12-16)

| Command | Result |
|---------|--------|
| `cmake --build build -j8` | RC 0 |
| `cmake --build build-san -j8` | RC 0 |
| `tests/interop/offer/run_offer_vector_gen.sh` (×2) | RC 0, RC 0; identical SHA-256 (deterministic) |
| `tests/interop/offer/verify-offer-vectors.sh` (Release) | RC 0 — `47 total … 44 passed, 0 failed` |
| `BUILD=build-san SANITIZE=1 …/verify-offer-vectors.sh` | RC 0 — `44 passed, 0 failed` |
| Tamper control: one byte appended to `offer-vectors.json` | verifier RC 1 (digest mismatch); file restored, RC 0 |

Corpus digest (regenerated at `7001fa8…`): `offer-vectors.json` SHA-256
`ccd243ba00943da2ff472751b5113f116c9c6f02ab4acd6a1f64c1d64ccb722d`;
manifest SHA-256
`6f79c5e5d56c35d973be936d188befb6681bfd7a1aad43e1096da5264042631e`
(`EMBEDDED_OFFER_VECTOR_MANIFEST_SHA256` below).

## I. Gate results (baseline sync 2026-12-16)

| Gate | Result |
|------|--------|
| `ctest --test-dir build` | 21/21 passed, RC 0 (2.07 s) |
| `ctest --test-dir build-san` | 21/21 passed, RC 0 (74.91 s) |
| `python3 scripts/gen_constants.py --check` | RC 0 |
| `sh scripts/check-docs.sh` | RC 0 (28 pages per language; heading counts, links, DOCS-MAP membership) |
| `python3 scripts/export_web_manifest.py --check` | RC 0 |
| `tests/interop/offer/check-offer-contract-ready.sh` | RC 0 — prints the three unblock lines |

No test result above is quoted from a prior round; the ctest runs and
gate runs are fresh executions of the current tree.

## J. Documentation sync

- New normative pages: `docs/en/offer-contract-v0.3.md`,
  `docs/zh-Hans/offer-contract-v0.3.md` (identical heading structure;
  the task's `docs/zh/` spelling maps to the repository convention
  `docs/zh-Hans/`). The `popopx_pair_offer_from_uri()` source anchor is
  `core/pairing.c:382`; both pages carry the 47-vs-42 corpus distinction.
- `docs/DOCS-MAP.md`: Offer route row added; the pair set is 28 pages per
  language at this baseline (26 at the original audit).
- `docs/{en,zh-Hans}/mobile-profile.md`: Offer bullet points at the
  contract; the informative client-conformance section is aligned to
  Android `23003e3b1` / iOS `6d97c67e2` and marks the earlier
  `7287f9702` / `6bd192f7f` snapshot as historical; the exporter-pinned
  UUID/version facts and the evidence check-count quotes (456 / 265) are
  untouched.
- `docs/{en,zh-Hans}/hardware-bringup.md`: client-side status baseline
  aligned to Android `23003e3b1` / iOS `6d97c67e2`; the earlier snapshot
  is marked historical; links to interop evidence and the reconciliation
  report resolve.
- `tests/interop/offer/README.md`: corpus usage, commit-pin rule, full
  vector catalogue with per-vector explanations, client implementation
  contract, the 47-vs-42 corpus distinction, and the by-design
  non-applicable cases (no algorithm field, no reserved fields, version
  only via URI `v`).
- `docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`:
  baseline note marks the 2026-12-07 measurements (`d3d5c78`,
  `7287f9702`, `6bd192f7f`) as a historical snapshot; the 2026-12-16
  addendum records the aligned client baselines and the 47-vs-42 corpus
  distinction; no hardware status was raised.
- SSOT (`docs/evidence/…` hardware matrix) and generated artifacts:
  **unchanged** — no evidence status changed this round (hardware stays
  empty).

## K. Hardware status

`EMBEDDED_OFFER_HARDWARE_STATUS = NOT_RUN`. No board run exists or was
fabricated; `evidence.hardware_runs` remains empty. The corpus is a
host-level oracle over the production core and does not qualify radio
behaviour; no vector result may be reported as HARDWARE_VERIFIED.

## L. Residual risks

1. The corpus pins rc-level semantics; the client-side stage split
   (parse vs decode vs signature) is normative text plus per-vector
   expectations, not core-enforced — clients reproduce it by pipeline
   order (README, contract §I–§J).
2. `manifest.embedded_commit` names the baseline commit (HEAD at
   regeneration, an ancestor of the carrier commit) the corpus was
   generated at; a commit cannot contain its own SHA. The verifier and
   the readiness gate accept pin == HEAD or an ancestor and require the
   producer paths (`core/`, `include/`, `pal/`, `CMakeLists.txt`)
   unchanged from pin to HEAD and clean in the working tree — moving a
   producer without regenerating fails closed.
3. Client baselines: Android `23003e3b1` and iOS `6d97c67e2` carry the
   Offer dialect fixes on unreleased feature branches (tracked in the
   hardware matrix and interop-evidence docs); released builds still lag
   and no client/board combination has run on hardware. The earlier
   `7287f9702` / `6bd192f7f` states are historical snapshots.
4. No client has recorded execution of this 47-vector corpus yet; first
   client integration must record its own pass counts against these
   vectors.
5. The three transport-declared vectors rely on client framing rules
   that the C core cannot express (embedded NUL); they are declarations
   pinned by the contract text, not by core execution.

## M. Changed files

Added:
- `docs/en/offer-contract-v0.3.md`
- `docs/zh-Hans/offer-contract-v0.3.md`
- `docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md` (this file)
- `docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`
- `docs/reports/ROUND_I_C0_EMBEDDED_BASELINE_PUBLICATION.md`
- `tests/interop/offer/manifest.json`
- `tests/interop/offer/offer-vectors.json`
- `tests/interop/offer/README.md`
- `tests/interop/offer/offer_vector_gen.c`
- `tests/interop/offer/offer_probe.c`
- `tests/interop/offer/verify_offer_vectors.py`
- `tests/interop/offer/run_offer_vector_gen.sh`
- `tests/interop/offer/verify-offer-vectors.sh`
- `tests/interop/offer/check-offer-contract-ready.sh`

Modified (minimal, incremental):
- `docs/DOCS-MAP.md` (route row, 28 pages per language)
- `docs/en/hardware-bringup.md`, `docs/zh-Hans/hardware-bringup.md`
  (client-side status aligned to `23003e3b1` / `6d97c67e2`)
- `docs/en/mobile-profile.md`, `docs/zh-Hans/mobile-profile.md`
  (Offer contract pointer and client conformance baseline)

No production code, wire format, core test suite, SSOT or generated web
artifact was changed. Committed on `feat/offer-contract-v0.3` and pushed
to origin; `main` and tags untouched; no release or deploy was performed.

## Final statuses

```
EMBEDDED_OFFER_CONTRACT_AUDIT = PASS
EMBEDDED_OFFER_VECTOR_CORPUS = PASS
OFFER_CONTRACT_READY = PASS
OFFER_CLIENT_IMPLEMENTATION_ALLOWED = YES
EMBEDDED_OFFER_HARDWARE_STATUS = NOT_RUN
EMBEDDED_OFFER_AUDIT_COMMIT = 7001fa890998df8a28f802f8c93e84d86b7d2197
EMBEDDED_OFFER_VECTOR_MANIFEST_SHA256 = 6f79c5e5d56c35d973be936d188befb6681bfd7a1aad43e1096da5264042631e
EMBEDDED_OFFER_VECTOR_COUNT = 47
EMBEDDED_OFFER_GENERATOR_VERSION = 1.0.0
```
