# Round I-C0 — Embedded Baseline Verification and Immutable Tag Publication

- **Date of execution:** 2026-12-08 (+0800)
- **Task:** independently verify the approved POPOPX Embedded identity
  eligibility baseline (commit `31ed6e5`), then publish it as the
  annotated tag `round-i-b1-identity-eligibility` — and nothing else.
- **Publication status:** `PUBLICATION_READY = YES` (Stage A complete;
  all 18 mandatory conditions of §11 passed). Stage B/C/F were executed
  after this report; their recorded results are in sections S–U.

## A. Executive summary

Commit `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` contains the approved
Strategy 2 identity eligibility predicate
(`popopx_ed25519_public_key_eligible`), its public ABI, 12 wired call
sites across 8 core files, and the canonical 22-row vector corpus
(SHA-256 `09b1ca03…`). It was verified — not assumed — in a clean
detached checkout: Release, Debug and ASan/UBSan builds all compile,
CTest is 21/21 in all three trees, and the identity suite executes 263
checks with 0 failures in all three trees. The corpus regenerates
byte-identically and matches the Android mirror byte-for-byte. The
commit was local-only at verification time (remote `main` is its
parent, `d3d5c78`); per the brief this limitation is reported, not
papered over, and the owner-approved tag publication is the transfer
mechanism. The original dirty worktree (15 entries) was preserved
byte-for-byte and was never built in.

## B. Repository provenance

| Fact | Value |
|------|-------|
| Repository root | `/Users/elliot/popopx-chat/popopx-embedded` |
| Repository URL (`origin`) | `https://github.com/popopx-chat/popopx-embedded.git` |
| Current branch | `main` |
| HEAD | `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` (equals the target commit) |
| Upstream | `origin/main` → `d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11` (live `git ls-remote`, equals the target's parent) |
| Remote branch tips | one: `refs/heads/main` = `d3d5c78…`; no other branches |
| Remote tags | none (`git ls-remote` lists no `refs/tags/*`) |
| Local tags | none (`git tag -l` empty) |
| Submodules | none (`git submodule status` empty) |
| Nested repositories | none (`find -name .git` depth 3 ⇒ only the root) |
| Short-SHA disambiguation | `git rev-parse --disambiguate=31ed6e5` → exactly one object: the full SHA above |

The target commit is reachable **only** through the local `main`
branch: `git branch -a --contains` lists `main` only. It is **not yet
on any remote** — the published baseline identity is therefore the
full SHA plus (after Stage C) the tag, exactly as the brief requires.

## C. Commit and tree metadata

| Field | Value |
|-------|-------|
| Full commit SHA | `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` |
| Tree SHA | `cde4e8ca9b07b3fb4e5dccda66fd57fd0205d3ef` |
| Parent SHA | `d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11` |
| Author | `popopx-chat <vidglobaldep@gmail.com>` |
| Committer | `popopx-chat <vidglobaldep@gmail.com>` |
| Timestamp | `1796668791 +0800` = 2026-12-08T02:39:51+08:00 |
| Subject | `feat(core): Strategy 2 Ed25519 identity eligibility gate for every identity entry point` |
| Diff stat | 22 files, +818 / −3 |

Commit body (recorded verbatim in git history) states twelve call
sites, a 22-row corpus mirrored byte-identically to Android, a
263-check unit suite, and signature-vs-eligibility separation. Each of
these claims was re-measured this round (D–J below); none was taken on
faith.

Changed-file inventory (complete, from `git show --name-only`):

- Implementation: `core/ed25519.c`, `include/popopx/pecs_crypto.h`
- Call sites: `core/credential.c`, `core/d2d.c`, `core/ota.c`,
  `core/pairing.c`, `core/popopx.c`, `core/revocation.c`,
  `core/secure_storage.c`, `core/session.c`
- Wiring/build: `CMakeLists.txt` (registers `test_identity_eligibility`,
  defines `PECS_IDENTITY_VECTORS` to the corpus path)
- Tests/corpus: `tests/test_identity_eligibility.c`,
  `tests/interop/ed25519-identity-eligibility/gen_vectors.py`,
  `tests/interop/ed25519-identity-eligibility/vectors.tsv`
- Pairing fixture: `examples/pair/pair.c` (comment + subject copy;
  no gate of its own — credentials are gated in the core API)
- Docs: `docs/{en,zh-Hans}/{changelog,identity,security}.md`,
  `docs/reports/ED25519_IDENTITY_ELIGIBILITY_IMPLEMENTATION.md`

`BASELINE_CONTENT_INCOMPLETE` was not triggered: predicate, public
header, call sites, tests, generator and corpus are all present in the
commit.

## D. Worktree preservation evidence

Original worktree, measured before any operation:

- 15 porcelain entries: 10 modified tracked files + 5 untracked paths
  (the Round 4 offer-contract package, which stays uncommitted by
  owner instruction).
- Full tracked diff hash at start:
  `2df995ba52a1d8b44e1a77abf8f677376f4483c8e6f1363b3cdcaa54a0122a74`
  (`git diff | shasum -a 256`, saved `/tmp/worktree_diff_initial.sha`).
- 13 untracked files hashed to `/tmp/worktree_untracked_initial.sha`.
- Status snapshot: `/tmp/worktree_status_initial.txt`.
- Ignored build directories (pre-existing, untouched):
  `build`, `build-cov-verify`, `build-coverage`, `build-fuzz`,
  `build-i-b1-{dbg,rel,san}`, `build-local`, `build-rel12`,
  `build-release`, `build-san`, `build-san11`, `build-sanitize`,
  `build-v11`, `build-v111`, `build-variant`, `dist`, `third_party`.

**Measured vs historical:** the brief's context claims 23 historical
dirty entries; the measured count this round is **15**. Reported as a
measured discrepancy, not silently reconciled. All 15 measured entries
are preserved; the final preservation check (section Q) compares
content hashes, not counts.

No production build ran inside the original worktree; every build and
test below ran in the clean clone.

## E. Clean-checkout evidence

- Path: `/tmp/pecs_ic0_verify.7UHWzK/repo` (mktemp-instrumented
  directory, measured assignment `TMPD=/tmp/pecs_ic0_verify.7UHWzK`).
- Provenance: `git clone` of the original repository. The target
  commit was **not retrievable from the network remote** at
  verification time (it is local-only — section B); objects travelled
  from the local object database. Per brief §3.3 this exact limitation
  is reported rather than fabricated. No branch was pushed to make
  verification easier; the tag publication (Stage C) is the
  owner-approved transfer, and Phase F re-proves retrievability **from
  the remote** after the push.
- Checkout: `git checkout --detach 31ed6e5b4caa82ef756908c2b6186c5bba4f91bb`.
- `git rev-parse HEAD` → the full SHA; `HEAD^{tree}` → `cde4e8ca…`
  (identical to the original repository's measurement).
- `git status --porcelain` → 0 lines. No untracked, ignored-only, or
  uncommitted source is needed by any command below.

## F. Strategy 2 implementation audit

Public ABI — `include/popopx/pecs_crypto.h:61-89`:

- Normative comment block `:61-69` — eligible ⇔ canonical encoding
  (y < p), decodable curve point, not the identity, not pure
  small-order, and in the prime-order subgroup (`[L]P == identity`);
  explicitly states a verifying signature does **not** imply
  eligibility (mixed-torsion keys carry valid signatures).
- `typedef enum popopx_ed25519_key_reason` at `:71-80` — nine values
  (section H).
- Declaration at `:87-89`:
  `int popopx_ed25519_public_key_eligible(const uint8_t *public_key, size_t public_key_len, popopx_ed25519_key_reason_t *reason);`

Implementation — `core/ed25519.c` (all added by this commit, single
hunk `@@ -168,3 +168,112 @@`):

| Lines | Role |
|-------|------|
| `:179-188` | `pk_y_is_canonical` — rejects y ≥ p (p = 2^255−19): high byte low 7 bits, middle bytes, low byte < 0xED |
| `:195-205` | `pk_encodes_identity` — rejects both sign-bit encodings of y = 1 |
| `:208-218` | `packed_is_identity` — packed form is 0x01 followed by zeros |
| `:220-279` | `popopx_ed25519_public_key_eligible` — the predicate |

Predicate behaviour, in execution order: NULL → `INVALID_ARGUMENT`,
rc `POPOPX_ERR_ARG`; length ≠ 32 → `INVALID_LENGTH`, rc `ERR_ARG`;
non-canonical → `NON_CANONICAL`; identity encoding → `IDENTITY`;
`px_ed_unpackneg` failure → `INVALID_POINT`; `[8]·(−A) == identity` →
`SMALL_ORDER`; `[L]·(−A) ≠ identity` → `NOT_PRIME_ORDER`; otherwise
`POPOPX_ED25519_KEY_OK`, rc `POPOPX_OK`. Refusals return
`POPOPX_ERR_AUTH`. The reason out-parameter is optional on all paths;
no dynamic memory; the input is public, no secret-dependent branch.

Supporting machinery is pre-existing and shared with signature
verification (this commit does not modify it): `px_ed_scalarmult`
(`core/curve25519.c:219`), `px_ed_unpackneg`
(`core/curve25519.c:247`), group order `px_ed_L`
(`core/curve_tables.h:11`). The `px_ed_L` constant was verified
numerically as
`7237005577332262213973186563042994240857116359379907606001950938285454250989`
= 2^252 + 27742317777372353535851937790883648493 — the canonical
Ed25519 group order, not a lookalike.

## G. Prime-order subgroup validation evidence

The strict test is real scalar arithmetic, not naming:

- `core/ed25519.c:263-266` — `px_ed_scalarmult(p, q, px_ed_L)` then
  pack and compare to identity. `q` is the decoded key point; `p` is
  `[L]·q`. A point lies in the prime-order subgroup iff `[L]P == O`;
  mixed-torsion points fail because `[L]T ≠ O` for any non-identity
  torsion component `T`.
- The cofactor prefilter (`[8]P`, implemented as three doublings,
  `core/ed25519.c:252-261`) is explicitly **not** treated as a
  complete test — the code comment at `:263-264` states "The [8]
  prefilter above cannot prove this: mixed-torsion keys pass it",
  matching the approved policy that `[8]P != identity` alone is
  insufficient.
- Identity is additionally caught by its own check (`:243-246`) so the
  more specific `IDENTITY` reason is reported instead of the generic
  small-order path.

## H. Reason taxonomy

Nine values, numerically contiguous `0..8`, exposed in the public
header (the full ABI surface):

| Name | Value | Meaning |
|------|-------|---------|
| `POPOPX_ED25519_KEY_OK` | 0 | eligible |
| `POPOPX_ED25519_KEY_INVALID_ARGUMENT` | 1 | NULL pointer |
| `POPOPX_ED25519_KEY_INVALID_LENGTH` | 2 | length ≠ 32 |
| `POPOPX_ED25519_KEY_NON_CANONICAL` | 3 | y ≥ p |
| `POPOPX_ED25519_KEY_INVALID_POINT` | 4 | no curve point for y |
| `POPOPX_ED25519_KEY_IDENTITY` | 5 | P == identity |
| `POPOPX_ED25519_KEY_SMALL_ORDER` | 6 | [8]P == identity |
| `POPOPX_ED25519_KEY_NOT_PRIME_ORDER` | 7 | [L]P ≠ identity |
| `POPOPX_ED25519_KEY_INTERNAL` | 8 | reserved / unset |

No collisions, no undocumented values. The corpus exercises 7 of 9 by
name; `INVALID_ARGUMENT` is covered by the test's boundary block
(NULL pointer); `INTERNAL` is reserved and never a legal outcome.
**Naming deviation, measured:** the brief's historical description
calls the subgroup reason `NOT_IN_PRIME_ORDER_SUBGROUP`; the actual
public name is `POPOPX_ED25519_KEY_NOT_PRIME_ORDER`. The semantics are
identical (strict `[L]P ≠ identity` refusal); the measured name is
authoritative.

## I. D1/G1/G3 mixed-torsion regression

Present in the canonical corpus and **executed** against the predicate
by `test_identity_eligibility` (263 checks, 0 failures — section M):

| Vector | Eligibility | Reason | Signature layer |
|--------|-------------|--------|-----------------|
| `D1_mixed8_ground_sig` | reject | `NOT_PRIME_ORDER` | verifies (mathematically valid) |
| `G1_mixed2_ground_sig` | reject | `NOT_PRIME_ORDER` | verifies |
| `G3_mixed4_ground_sig` | reject | `NOT_PRIME_ORDER` | verifies |

The shifted variants `D2_mixed8_shifted_sig` / `G2_mixed2_odd_sig`
also reject eligibility with `NOT_PRIME_ORDER` (their signatures
reject as well). The ground-signature rows are exactly the
signature-verifies-but-identity-ineligible case the policy exists for:
eligibility and signature verification are asserted as separate claims
per row, and the test additionally re-invokes the predicate to prove
deterministic refusal. Expected bytes were not invented or regenerated
this round; they come from the committed corpus, which regenerates
byte-identically (section K).

## J. C call-site inventory

12 call sites across 8 files — exactly the claimed layout; every one
gates **before** signature verification / identity adoption (classified
**Wired**):

| # | File:line | Entry point |
|---|-----------|-------------|
| 1 | `core/pairing.c:345` | offer decode (`popopx_pair_offer_decode`) |
| 2 | `core/pairing.c:519` | pairing accept (`popopx_pairing_accept`) |
| 3 | `core/credential.c:200` | credential issuer |
| 4 | `core/credential.c:203` | credential subject |
| 5 | `core/d2d.c:343` | D2D origin advert |
| 6 | `core/ota.c:195` | OTA publisher |
| 7 | `core/revocation.c:146` | CRL trust anchor |
| 8 | `core/secure_storage.c:86` | secure-storage signer |
| 9 | `core/session.c:169` | session bind (remote key from message) |
| 10 | `core/session.c:197` | session bind (local key) |
| 11 | `core/popopx.c:514` | `popopx_init` (own identity) |
| 12 | `core/popopx.c:621` | `popopx_connect` (peer key) |

Spot-checked semantics: both pairing sites run eligibility **before**
`popopx_ed25519_verify`, and a refusal in `popopx_pairing_accept` also
sets the pairing state to `FAILED`. `examples/pair/pair.c` is fixture
code (populates `cred.subject`; the gate lives in the credential API
path) — classified Not-applicable, not counted among the 12.

## K. Canonical 22-row corpus evidence

| Fact | Value |
|------|-------|
| Path | `tests/interop/ed25519-identity-eligibility/vectors.tsv` |
| Size | 11 419 bytes |
| Rows | 22 data rows + 1 header (23 lines) |
| SHA-256 | `09b1ca03a04cc34fa8f71900502a31086c090c9a16aa44cc94a58aeecd4b1418` (matches the reported prefix `09b1ca03`) |
| Encoding / line endings | ASCII, LF only (0 CR bytes) |
| Schema (11 columns) | `case_id, category, pk_len, pk_hex, pk_sha256, expected_eligibility, expected_reason, sig_hex, msg_hex, signature_verification_result, evidence_origin` |
| Generators | `tests/interop/ed25519-identity-eligibility/gen_vectors.py` (SHA-256 `e6de5d547e2afba0f22732a108cfd302e416ea24a8475496f232183264fab32f`), driven by the Round I-B0.1 evidence bundle committed in the Android repo (`docs/embedded/g1-predicate-audit/{predicate-cases.json,predicate-results.json}`) |

Content validation: every row parses into 11 fields; zero duplicate
`case_id`s; eligibility split 6 eligible / 16 reject; signature column
11 verifies / 7 rejects / 4 length-layer; every `expected_reason`
token maps to the public taxonomy by exact name; positives
(RFC 8032 test 1, constructed prime-order keys) and negatives (identity,
pure small-order, mixed-torsion, non-canonical, off-curve, wrong
signer, tampered message, substituted keys, length faults) are all
represented; mixed-torsion accounted for by 5 rows (section I).

Determinism: `gen_vectors.py` was run twice into **temporary** output
files; both runs and the committed file share the identical SHA-256
above. The committed corpus was never regenerated or modified
(worktree copy remains tracked-clean at the same hash).

## L. Android corpus comparison

The Android repository was available read-only; nothing in it was
modified.

| Fact | Value |
|------|-------|
| Path | `popopx-chat-android/apps/multiplatform/common/src/desktopTest/resources/pecs-identity-eligibility-vectors.tsv` |
| SHA-256 | `09b1ca03a04cc34fa8f71900502a31086c090c9a16aa44cc94a58aeecd4b1418` (identical) |
| Comparison | `cmp` → byte-identical; 23 lines; same 11-column schema |
| Provenance | introduced by Android commit `abc78db31` ("feat(android): shared C core Ed25519 identity eligibility (Strategy 2) via JNI, fail-closed gates" — the brief's `abc78db31`) |

## M. Build and test results (all in the clean checkout)

### Release build

- `cmake -B build -DCMAKE_BUILD_TYPE=Release` → RC 0
- `cmake --build build -j8` → RC 0 (log ends `[100%] Built target test_ble_profile`)

### Debug build

- `cmake -B build-debug -DCMAKE_BUILD_TYPE=Debug` → RC 0
- `cmake --build build-debug -j8` → RC 0

### Sanitizer build

- `cmake -B build-san -DPECS_SANITIZE=ON` → RC 0 (option expands to
  `-fsanitize=address,undefined` per root `CMakeLists.txt:122`)
- `cmake --build build-san -j8` → RC 0

### CTest (fresh executions of this checkout)

| Tree | Result | Time |
|------|--------|------|
| `build` (Release) | `100% tests passed out of 21` — 21 passed, 0 failed, 0 skipped, 0 errors; RC 0 | 8.25 s |
| `build-debug` | same 21/21; RC 0 | 20.19 s |
| `build-san` (ASan+UBSan) | same 21/21; RC 0 | 78.55 s |

The 21 registered tests: `test_crypto`, `test_identity`,
`test_credential`, `test_replay`, `test_session`, `test_ringbuf`,
`test_d2d`, `test_ota`, `test_integration`, `test_secure_storage`,
`test_revocation`, `test_pairing`, `test_highlevel`, `test_router`,
`test_mesh`, `test_entropy`, `test_ble_profile`, `test_interop`,
`test_identity_eligibility`, `test_fuzz`, `cli_tools`.

### Identity suite (`test_identity_eligibility`, run directly)

| Tree | Actual output | RC |
|------|---------------|----|
| Release | `test_identity_eligibility: 263 checks, 0 failures` | 0 |
| Debug | `test_identity_eligibility: 263 checks, 0 failures` | 0 |
| ASan/UBSan | `test_identity_eligibility: 263 checks, 0 failures` | 0 |

The historical target of 263 checks is confirmed by execution in all
three configurations. The suite drives the committed TSV at run time
(`PECS_IDENTITY_VECTORS` compile definition) — it is the corpus that
executes, not a re-coded copy.

### Sanitizer findings

Zero. Both sanitizer logs contain no `AddressSanitizer`,
`UndefinedBehaviorSanitizer`/`runtime error`, or leak reports (grep
count 0 across build and test logs). ASan+UBSan was executed; no
ThreadSanitizer was run and none is claimed.

### Toolchain (measured)

| Tool | Version |
|------|---------|
| OS | macOS 27.0.1 (build 26A434), arm64 |
| Compiler | Apple clang 21.0.0 (clang-2100.4.1.1) |
| CMake | 4.5.1 |
| Git | 2.54.0 (Apple Git-157) |
| C standard | C11 (`CMAKE_C_STANDARD 11`, required) |

No stale artifact was used: no `build-local/` exists in the checkout;
all libraries were compiled from the checkout's own sources this round.

## N. Source dependency closure (Phase E)

Measured, not assumed: a probe calling only
`popopx_ed25519_public_key_eligible` was statically linked against the
checkout's `libpecs.a` with an ld map; the linker pulled exactly six
archive members — `curve25519`, `ed25519`, `hmac`, `pal`, `sha256`,
`sha512` — i.e. the six proposed source files are **sufficient and
necessary** at object granularity. Why each is present:

- `ed25519.c` — predicate + Ed25519 math; its TU also references the
  SHA-512 helpers used by sign/verify.
- `curve25519.c` — Edwards arithmetic (`px_ed_unpackneg`,
  `px_ed_scalarmult`).
- `sha512.c` — pulled by the `ed25519.c` object (whole-TU linkage).
- `hmac.c` — hosts `popopx_wipe` (the wipe primitive used by
  ed25519/curve25519/sha512); its TU pulls SHA-256 and `pal_get`.
- `sha256.c` — pulled by the `hmac.c` object.
- `pal.c` — `popopx_pal_get`/`popopx_pal_set` (PAL registry; pure data,
  no platform call on this path).

Headers required to compile the six files standalone (verified: each
file passes `cc -std=c11 -fsyntax-only -Wall -Wextra -Werror -I include
-I core`): `core/internal.h`, `core/curve_tables.h`,
`include/popopx/pecs.h`, `include/popopx/pecs_crypto.h`.
**No additional sources are required.**

## O. Public header and ABI readiness

- Header: `include/popopx/pecs_crypto.h` — self-contained; compiles as
  C11 with `-Wall -Wextra -Werror` and as Objective-C
  (`cc -x objective-c`) against the checkout's `include/`.
- Declaration matches the definition (same signature, same enum type).
- Reason constants are public (the enum is in the public header).
- No internal structures leak: the API takes `const uint8_t*`,
  `size_t`, and an optional enum pointer only.
- Fixed-width types throughout (`uint8_t`); `size_t` for the length —
  appropriate for Swift/ObjC bridging.
- No API change was made by this round.

## P. iOS source manifest

Derived from the pinned baseline (`31ed6e5`, clean checkout); every
hash below is of the blob at that commit. Byte-for-byte vendoring is
possible for all entries (MIT-licensed repo; no generated sources; no
vendor-local edits needed — do not fork).

| # | Repository-relative path | SHA-256 | Purpose | Depends on | Vendoring | Build requirements |
|---|--------------------------|---------|---------|------------|-----------|--------------------|
| 1 | `core/ed25519.c` | `b049b2c2d81248f3f08357b0b1ac36a774c2360cd67d83aa911f17e366524be0` | Predicate + Ed25519 sign/verify | 7, 8, 3, 6, 9, 10, 5 | byte-exact | C11 |
| 2 | `core/curve25519.c` | `a70561360f1a64dd431b71390cc0de09618870d93ca4b081b0528185d895873e` | Field/group arithmetic | 7, 8, 5, 9 | byte-exact | C11 |
| 3 | `core/sha512.c` | `26c6b3f0f86e7a49a80e0ae458032edd2d1c82106b524710b07bbf8592574f73` | SHA-512 (Ed25519 hashing) | 8, 5, 9 | byte-exact | C11 |
| 4 | `core/sha256.c` | `79750e30dc78b7602a0bf913564cfad66e4f26ac08ea49683320002fe2b42fdb` | SHA-256 (via hmac TU) | 8, 5, 9 | byte-exact | C11 |
| 5 | `core/hmac.c` | `89adcd491e99bb8d4caf591c1e618583f5c621ffab9f4890f68c801dbfea7c65` | HMAC-SHA-256 + `popopx_wipe` | 4, 6, 9, 10 | byte-exact | C11 |
| 6 | `core/pal.c` | `a03aac4cce54a63f5929bd673c10a2875791a0fc4769f4e3534e7eaf73174c33` | PAL registry (function-pointer table) | 7 | byte-exact | C11 |
| 7 | `core/internal.h` | `27a3f1f741e2e1b745b52d03c8eceba49c0f5ddeec0ccaa947c99eb80cfade37` | Internal declarations/helpers | 9 | byte-exact | — |
| 8 | `core/curve_tables.h` | `dbac0fe67d3ffe163c3c2cd4c7b077ed705bbabebe75dcbf21f5ccaa19b9a22f` | `px_ed_L` group order + base point | — | byte-exact | — |
| 9 | `include/popopx/pecs.h` | `9887ce973d1a4d0e33fb4d9c1c76b20642b0292d922f6b389900bcbc3fa843f7` | Error codes, base types | — | byte-exact | — |
| 10 | `include/popopx/pecs_crypto.h` | `6861260ba0185e0d7a3aad93aedbdd86a5e7cee9276d520880dbb902ed559a59` | Public eligibility API + reasons | 9 | byte-exact | — |

Platform dependency audit: nothing in the closure includes ESP-IDF,
Zephyr, HAL, or MCU headers; no hardware randomness is on the
predicate path (`popopx_random` exists in `hmac.c` but is never called
by eligibility); no compiler-specific intrinsics or platform linker
symbols; no embedded-only memory functions. Host-level Apple-clang
compilation of all six sources and both headers is proven (above and
section O). **Not proven, and not claimed:** an Apple SDK
device/simulator build; no XCFramework was produced and there is no
device-support claim in this task.

## Q. Known limitations

1. The commit was local-only at verification time. Clean-checkout
   verification therefore consumed the local object database (exact
   provenance in section E); remote retrievability is proven only
   after the tag is pushed (Phase F, section T).
2. Host build ≠ Apple SDK build. The iOS manifest states build
   requirements; no XCFramework, simulator or device build was
   attempted or claimed.
3. The brief's historical "23 dirty entries" does not match the
   measured 15; the measured count is authoritative and all measured
   entries are preserved.
4. The brief's reason-name paraphrase (`NOT_IN_PRIME_ORDER_SUBGROUP`)
   differs from the shipped ABI name (`POPOPX_ED25519_KEY_NOT_PRIME_ORDER`);
   semantics match, the shipped name is authoritative.
5. The corpus pins eligibility at the predicate level; the identity
   pinning stage (`peer_pub` vs selected device key) is client-side
   policy and is not exercised here.

## R. Publication approval gate

```
PUBLICATION_READY = YES
```

All 18 mandatory conditions pass:

| # | Condition | Evidence |
|---|-----------|----------|
| 1 | Exact full SHA resolved | section B (unique disambiguation) |
| 2 | Exact approved commit verified | sections B–C |
| 3 | Clean checkout verified | section E (0 porcelain) |
| 4 | Strategy 2 predicate verified | section F |
| 5 | Public header verified | sections F, O |
| 6 | Required identity call sites verified | section J (12/8, wired) |
| 7 | D1/G1/G3 rejection verified | section I (executed) |
| 8 | Canonical corpus verified | section K |
| 9 | Full corpus hash recorded | section K (`09b1ca03…1418`) |
| 10 | Required C Core build passes | section M (Release/Debug) |
| 11 | Required CTest passes | section M (21/21 ×3) |
| 12 | Identity-specific suite passes | section M (263 checks ×3) |
| 13 | No unexplained sanitizer findings | section M (0 findings) |
| 14 | iOS source closure documented | sections N, P |
| 15 | No dependence on dirty worktree files | section E |
| 16 | Original worktree preserved | sections D, Q-verification below |
| 17 | Remote URL and target remote verified | section B (live `ls-remote`) |
| 18 | Target tag does not conflict | sections B, S (no tags anywhere) |

## S. Stage B — annotated tag (executed)

- Pre-creation check (live): `refs/tags/round-i-b1-identity-eligibility`
  absent locally and remotely (zero tags on both sides); remote refs
  were exactly `HEAD` + `refs/heads/main` @ `d3d5c78…`.
- Creation: `git tag -a round-i-b1-identity-eligibility 31ed6e5b4caa82ef756908c2b6186c5bba4f91bb`
  with the §12.1 annotation (full SHA substituted; no unverified test
  claims). RC 0.

| Tag fact | Value |
|----------|-------|
| Tag name | `round-i-b1-identity-eligibility` |
| Tag type | annotated (`git cat-file -t` → `tag`) |
| Tag object SHA | `b44698167f07bf5eae9b274146147b3c93beccdc` |
| Peeled commit | `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` (the approved full SHA) |
| Tagger | `popopx-chat <vidglobaldep@gmail.com>` |
| Tag timestamp | `1796687889 +0800` = 2026-12-08T07:58:09+08:00 |
| Signing | none (no established signing requirement in the repo) |
| Branch moved | none (`main` still `31ed6e5b…`, unchanged before/after) |
| Other tags moved | none (only tag in existence) |

Annotation text:

```
POPOPX Embedded identity eligibility integration baseline.

Pinned source baseline for Round I-B1 and iOS Round I-C1 integration.

Includes the approved Strategy 2 Ed25519 identity public-key eligibility predicate, shared C Core integration gates, and canonical identity eligibility vector corpus.

This is an engineering integration baseline, not a product release.

Target commit: 31ed6e5b4caa82ef756908c2b6186c5bba4f91bb
```

## T. Stage C — push only the tag (executed and verified)

- Final pre-push checks: remote `origin` =
  `https://github.com/popopx-chat/popopx-embedded.git`
  (`branch.main.remote` = origin); local tag object and peeled SHA as
  above; `git ls-remote --tags origin refs/tags/round-i-b1-identity-eligibility`
  → 0 lines (no conflict); refspec contains only the one tag.
- Command: `git push origin refs/tags/round-i-b1-identity-eligibility`
  → `* [new tag] round-i-b1-identity-eligibility -> round-i-b1-identity-eligibility`, RC 0.
  No `--tags`, `--follow-tags`, `--all`, `--mirror`, or force.

Independent remote verification (fresh `git ls-remote origin`):

```
b44698167f07bf5eae9b274146147b3c93beccdc	refs/tags/round-i-b1-identity-eligibility
31ed6e5b4caa82ef756908c2b6186c5bba4f91bb	refs/tags/round-i-b1-identity-eligibility^{}
d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11	refs/heads/main
d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11	HEAD
```

Remote tag object equals the local object; the `^{}` line proves the
remote has the annotated tag and peels to the exact approved SHA. No
branch ref changed; no other tag was pushed; no release exists.

## U. Phase F — iOS consumption retrieval (executed)

Second independent workspace `/tmp/pecs_ic0_ios_proof.Lc7GAg/repo`:

1. `git init` + `git remote add origin <URL>` — no other source.
2. `git fetch origin refs/tags/round-i-b1-identity-eligibility:refs/tags/round-i-b1-identity-eligibility`
   — only the new tag fetched; RC 0.
3. `git checkout --detach refs/tags/round-i-b1-identity-eligibility`;
   `git rev-parse HEAD` → `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb`.
4. `git for-each-ref` → `tag b4469816… 31ed6e5b…` (annotated, peeled
   to the approved SHA); worktree clean (0 entries).
5. Predicate declaration present — `include/popopx/pecs_crypto.h:87`.
6. Implementation present — `core/ed25519.c:265`
   (`px_ed_scalarmult(p, q, px_ed_L)` — the strict `[L]P` check).
7. Canonical corpus present — SHA-256 `09b1ca03…1418`, 23 lines.
8. Source manifest (section P) verified against the retrieved tree:
   10/10 paths exist with matching SHA-256 (`MANIFEST_OK 10/10`).
9. Annotation present and correct (identical text as section S).

```
IOS_BASELINE_RETRIEVAL = PASS
```

No XCFramework was built; the iOS repository was not touched.

## V. Machine-readable summary

| Area | Status | Evidence | Blocker |
|---|---|---|---|
| Repository provenance | PASS | section B: origin URL, unique disambiguation, local-only reachability recorded | none |
| Target commit | PASS | section C: `31ed6e5b…`, tree `cde4e8ca…`, parent `d3d5c78…`, 22 files | none |
| Clean checkout | PASS | section E: clone @ `/tmp/pecs_ic0_verify.7UHWzK/repo`, detached, 0 porcelain | none |
| Strategy 2 predicate | PASS | section F: `core/ed25519.c:220-279`, header `:71-89` | none |
| Prime-order subgroup check | PASS | section G: `[L]P` via real scalarmult, `px_ed_L` numerically verified | none |
| Mixed-torsion regression | PASS | section I: D1/G1/G3 reject `NOT_PRIME_ORDER`, executed | none |
| Reason taxonomy | PASS | section H: 9 values 0–8, public, no collisions | name deviation noted (H) |
| C call-site coverage | PASS | section J: 12 sites / 8 files, all wired before verify/adopt | none |
| Canonical 22-row corpus | PASS | section K: `09b1ca03…1418`, 23 lines, deterministic | none |
| Android corpus comparison | PASS | section L: byte-identical, `cmp` clean | none |
| Release build | PASS | section M: cmake RC 0 | none |
| Debug build | PASS | section M: cmake RC 0 | none |
| CTest | PASS | section M: 21/21 in Release, Debug, ASan trees | none |
| Identity suite | PASS | section M: 263 checks, 0 failures ×3 | none |
| Sanitizers | PASS | section M: ASan+UBSan, 0 findings | TSan not run (not claimed) |
| Source dependency closure | PASS | section N: 6 sources measured via ld map + 4 headers | none |
| Public header | PASS | section O: C11 `-Werror` + ObjC compile clean | none |
| iOS readiness | PASS | section P: manifest 10/10 verified, no platform deps | host-level only (no SDK build claimed) |
| Publication readiness | PASS | `PUBLICATION_READY = YES` (section R) | none |

## W. Final acceptance gates

| Gate | Status | Basis |
|------|--------|-------|
| A — Provenance | PASS | correct repo/remote; exact full SHA; metadata recorded; no substitution |
| B — Clean checkout | PASS | independent clone, detached full SHA, clean tree, no stale artifacts |
| C — Strategy 2 | PASS | exact predicate; strict `[L]P` subgroup; identity rejection; D1/G1/G3; taxonomy |
| D — Corpus | PASS | 22 rows; schema; full SHA-256; generator determinism; Android byte comparison |
| E — Build and tests | PASS | Release + Debug + ASan/UBSan; CTest 21/21 ×3; identity 263 ×3; 0 unexplained |
| F — iOS readiness | PASS | closure; public C header; API; manifest; platform audit |
| G — Tag | PASS | annotated; exact approved SHA; no conflict; no force |
| H — Remote publication | PASS | one tag pushed; remote verified; peeled match; branches unmoved; no release |
| I — iOS retrieval | PASS | fresh fetch of only the tag; tag checkout; full SHA match; predicate + corpus present |

## X. Final answers (26 questions)

1. Full SHA of `31ed6e5`: `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb`.
2. Tree SHA: `cde4e8ca9b07b3fb4e5dccda66fd57fd0205d3ef`.
3. Independently checked out: yes — local-object clone in a temp dir,
   detached; remote retrieval re-proven in Phase F after the tag push.
4. Clean checkout clean: yes — `git status --porcelain` empty.
5. Strategy 2 verification: PASS — real `[L]P == identity` subgroup
   test; identity point rejected; signature semantics unchanged.
6. D1/G1/G3 remain rejected: yes — `NOT_PRIME_ORDER`, executed by the
   suite (their ground signatures still verify, as designed).
7. Identity call sites verified: 12 sites across 8 files, all wired
   before signature verification or identity adoption.
8. Nine reason values: `OK`=0, `INVALID_ARGUMENT`=1, `INVALID_LENGTH`=2,
   `NON_CANONICAL`=3, `INVALID_POINT`=4, `IDENTITY`=5, `SMALL_ORDER`=6,
   `NOT_PRIME_ORDER`=7, `INTERNAL`=8.
9. Canonical corpus path: `tests/interop/ed25519-identity-eligibility/vectors.tsv`.
10. Full SHA-256: `09b1ca03a04cc34fa8f71900502a31086c090c9a16aa44cc94a58aeecd4b1418`.
11. Android corpus byte-identical: yes (`cmp` clean; same SHA-256;
    introduced by Android commit `abc78db31`).
12. Release build: PASS.
13. Debug build: PASS.
14. CTest: PASS — 21/21 (Release; also 21/21 Debug and ASan).
15. Identity tests executed: 263 checks, 0 failures (all three builds).
16. Sanitizers: PASS — ASan+UBSan, zero findings.
17. Complete iOS dependency closure: `core/{ed25519,curve25519,sha512,sha256,hmac,pal}.c`
    + headers `core/{internal,curve_tables}.h`,
    `include/popopx/{pecs,pecs_crypto}.h` (measured via ld map; no
    extra sources needed).
18. Public header ready for Swift import: yes at host level —
    `include/popopx/pecs_crypto.h` compiles C11 `-Werror` and ObjC; no
    internal structures leak; fixed-width types; Apple SDK device
    build not claimed.
19. Tag created: yes.
20. Tag object SHA: `b44698167f07bf5eae9b274146147b3c93beccdc`
    (peeled `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb`).
21. Only the tag pushed: yes — `git push origin refs/tags/round-i-b1-identity-eligibility`, no other refs.
22. Remote tag verified: yes — independent `ls-remote` shows the tag
    object, the `^{}` peel to the approved SHA, and unchanged branches.
23. Second clean checkout retrieved it: yes — fresh workspace fetched
    only the tag from the network remote and verified all nine items
    (`IOS_BASELINE_RETRIEVAL = PASS`).
24. Main/stable unchanged: yes — local `main` unchanged; remote
    `refs/heads/main` and `HEAD` remain `d3d5c78…`; no `stable` ref
    exists or was touched.
25. Pre-existing dirty files preserved: yes — tracked-diff hash and all
    13 untracked-file hashes identical to the initial snapshot; the
    only addition is this report file (permitted by §15).
26. Commits or product releases created: none — no commit, no release,
    no version change, no deploy.

## Y. Final repository state audit (§15)

| Item | Result |
|------|--------|
| Original branch / HEAD | `main` / `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` (unchanged) |
| Original worktree status | 16 entries = 15 pre-existing + this report (untracked); pre-existing entries byte-identical (hashes in section D) |
| Modified tracked files | same 10 files as the initial snapshot |
| Untracked files | same 5 paths as the initial snapshot + `docs/reports/ROUND_I_C0_EMBEDDED_BASELINE_PUBLICATION.md` |
| Any original dirty file changed | no (diff hash `2df995ba…` before = after) |
| Any branch pushed | no (push output was the single `[new tag]` line) |
| main/stable moved | no (remote `main`/`HEAD` = `d3d5c78…` before and after) |
| Product release created | no |
| Refs pushed | exactly one: `refs/tags/round-i-b1-identity-eligibility` |
| Local tag | `round-i-b1-identity-eligibility` → tag object `b4469816…` → commit `31ed6e5b…` |
| Remote tag | identical object and peel (`b4469816…` / `31ed6e5b…`) |

The report file is intentionally left untracked in the original
repository (not committed, not pushed).

## Z. Final statuses (machine-readable)

```
EMBEDDED_BASELINE_TARGET_COMMIT = 31ed6e5b4caa82ef756908c2b6186c5bba4f91bb
EMBEDDED_BASELINE_TREE = cde4e8ca9b07b3fb4e5dccda66fd57fd0205d3ef
EMBEDDED_BASELINE_CORPUS_SHA256 = 09b1ca03a04cc34fa8f71900502a31086c090c9a16aa44cc94a58aeecd4b1418
EMBEDDED_BASELINE_CTEST = 21/21 PASS (Release, Debug, ASan)
EMBEDDED_BASELINE_IDENTITY_SUITE = 263 checks, 0 failures (Release, Debug, ASan)
EMBEDDED_BASELINE_SANITIZERS = PASS (ASan+UBSan, 0 findings)
EMBEDDED_BASELINE_TAG_NAME = round-i-b1-identity-eligibility
EMBEDDED_BASELINE_TAG_OBJECT = b44698167f07bf5eae9b274146147b3c93beccdc
EMBEDDED_BASELINE_ANNOTATED = YES
EMBEDDED_BASELINE_PUSHED_REFS = refs/tags/round-i-b1-identity-eligibility (only)
EMBEDDED_BASELINE_REMOTE_TAG_VERIFIED = YES
EMBEDDED_BASELINE_BRANCHES_UNCHANGED = YES
PUBLICATION_READY = YES
IOS_BASELINE_RETRIEVAL = PASS
EMBEDDED_BASELINE_PUBLISHED
```
