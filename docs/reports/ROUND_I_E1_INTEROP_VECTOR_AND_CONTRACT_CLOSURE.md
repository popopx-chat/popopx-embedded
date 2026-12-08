# Round I-E1 — Interop vector corpus and contract closure

- **Date of execution:** 2026-12-08 (+0800)
- **Task:** on a local branch cut from the Strategy 2 baseline tag, add a
  golden-vector corpus for the four wire lanes the Offer corpus does not
  cover (credential URI, `0005` Auth, `0006` CRL, ATT MTU clamp), verify
  the Strategy 2 eligibility ordering, refresh the bilingual evidence
  docs and the machine-readable ledger, and stop before commit/push.
- **Branch:** `feat/interop-closure` (local only, cut from
  `round-i-b1-identity-eligibility`; zero commits ahead of `main`).
- **Status:** `RELEASED_LOCAL` — the owner authorized the Round I-E1
  release on 2026-12-08. The round ships as one commit on
  `feat/interop-closure`, pushed only to `origin feat/interop-closure`.
  `main`, `master`, `stable` and every published tag are byte-identical
  to their pre-round values. The commit id is recorded in the delivery
  message and project memory, never inside the commit itself (a commit
  cannot contain its own SHA — see §D).

## A. Executive summary

1. The Strategy 2 identity-eligibility predicate runs **before** Ed25519
   signature verification at both pairing entry points
   (`core/pairing.c:345` → `:350` and `:519` → `:526`), as approved.
   The Mobile Profile v0.3 provisioning status codes are not in
   `include/popopx/pecs_pairing.h` (the brief's file premise); they live
   in `examples/interop/pecs_ble_profile.h` (`PECS_BLE_AUTH_*` enum,
   lines 115–120; `PECS_BLE_ATT_VALUE_MAX 512u`, line 86), which is the
   profile authority the corpus asserts against.
2. A new deterministic conformance corpus
   `tests/interop/mobile-profile-v03/` pins **42 vectors (16 positive,
   26 negative)** across five lanes — `credential_uri` 14, `auth_gatt`
   5, `auth_status` 2, `crl_gatt` 13, `mtu_clamp` 8 — with a SHA-256
   manifest, a per-vector probe and a verifier that replays every vector
   through the real `libpecs.a`: **42 passed, 0 failed** in both the
   Release and the ASan/UBSan builds.
3. `docs/en/interop-evidence.md`, `docs/zh-Hans/interop-evidence.md`
   and `scripts/hardware-matrix.json` now quote the corpus; the
   generated artifacts (`generated/hardware-matrix.json`,
   `generated/web-manifest.json`) were regenerated with the project's
   export tool and pass `--check`. The docs parity gate stays green at
   26 pages per language.
4. Every wire contract named in the brief is untouched and is now
   additionally asserted byte-for-byte: Offer 121 B / magic `0xB8`,
   `popopx://pair?v=1&d=`, `popopx://cred?v=1&c=`, binary PC credential
   ≤ 193 B single write, binary PR CRL ≤ 760 B legacy + v0.3
   BEGIN/CHUNK/COMPLETE fragments, ATT value clamp at 512 B.
5. Everything in this round is `HOST_SIMULATED`. No vector, row or
   sentence claims a hardware result; `evidence.hardware_runs` remains
   an empty list on purpose.

## B. Baselines, provenance and one measured deviation

| Fact | Measured value |
|------|----------------|
| Local `main` | `31ed6e5b4caa82ef756908c2b6186c5bba4f91bb` |
| Remote `origin/main` | `d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11` |
| Tag `round-i-b1-identity-eligibility` | annotated tag object `b44698167f07bf5eae9b274146147b3c93beccdc`, peels to `31ed6e5` |
| `d3d5c78` ancestry | ancestor of local `main` (last published commit) |
| Work branch | `feat/interop-closure` at `31ed6e5` (0 commits ahead of `main`) |
| Wire-format or core-code changes this round | none |

**Deviation (reported, not "fixed"):** the brief states the baseline as
`main = d3d5c78`. Measured, `d3d5c78` is `origin/main` — the last
published tip — while the local `main` checkout had already advanced to
`31ed6e5`, the commit the Strategy 2 tag peels to. Cutting
`feat/interop-closure` from the tag therefore also satisfies "cut from
the Strategy 2 baseline", and `d3d5c78` remains an ancestor. No ref was
moved, deleted or re-created in either direction.

## C. Work item 1 — branch cut and Strategy 2 verification

- Branch created from tag `round-i-b1-identity-eligibility`
  (→ `31ed6e5`). The pre-existing untracked reports from earlier rounds
  (`EMBEDDED_OFFER_CONTRACT_AUDIT.md`,
  `MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`,
  `ROUND_I_C0_EMBEDDED_BASELINE_PUBLICATION.md`, the offer-contract docs
  and `tests/interop/offer/`) were preserved untouched.
- Strategy 2 ordering re-verified in the working tree, not recalled:
  - `core/pairing.c:345` — `popopx_ed25519_public_key_eligible(...)`
    runs first; `core/pairing.c:350` — `popopx_ed25519_verify(...)`
    runs only afterwards. Same pattern at `:519` → `:526` in the
    second entry point.
- Mobile Profile v0.3 status surface located where it actually ships:
  `examples/interop/pecs_ble_profile.h` defines the provisioning state
  machine `PECS_BLE_AUTH_IDLE/RECEIVED/VERIFYING/STORED/APPLIED/FAILED`
  (0–5) and the `PECS_BLE_ATT_VALUE_MAX 512u` clamp. `include/popopx/
  pecs_pairing.h` carries the pairing API, not the BLE profile codes —
  the corpus and docs were written against the real owner.

## D. Work item 2 — the conformance corpus

New directory `tests/interop/mobile-profile-v03/` (8 files):

| File | Role |
|------|------|
| `profile_vector_gen.c` (1332 lines) | Deterministic generator; fixed seeds (`0x11…` device, `0x51…` issuer, RFC 8032), links the real `libpecs.a`; every expectation is constructed from the artifacts and **re-asserted against a live core execution before anything is written**. |
| `profile_probe.c` (286 lines) | Executes one vector through the production core and prints plain `key=value` outcomes (five subcommands: `cred_uri`, `auth_write`, `auth_status`, `crl_write`, `mtu_clamp`). |
| `verify_profile_vectors.py` (375 lines) | Manifest digest/commit/count/index checks, then replays every vector through the probe and diffs the full outcome: terminal + per-frame rc, mailbox kind/length/digest, Auth `state`/`reason_byte`, notification `sizes`, `stream_sha256`, preload mailbox state. |
| `profile-vectors.json` (SHA-256 `bee95c61707c1dbb79cc21b48e2ea3c324f08a6c6af6375c141be8919d71ef33`) | The 42 vectors. |
| `manifest.json` (SHA-256 `1e3c4ee113f215ba5482a0e6b30671a624194a632767471f53d41c65e8fb838c`) | Schema 1, profile `POPOPX_MOBILE_PROFILE_V0_3`, contract `MOBILE_PROFILE_V0_3_LANES`, embedded commit, counts, trusted device/issuer public keys, per-vector index. |
| `run_profile_vector_gen.sh`, `verify-profile-vectors.sh` | Reproduce wrappers (`SANITIZE=1` for the ASan/UBSan tree). |
| `README.md` | Catalogue tables per lane, determinism and commit-pin rules, consumer guidance. |

Lane distribution: **42 = 16 positive + 26 negative** — `credential_uri`
14 (scheme/case/version/alphabet/padding/length/oversize negatives),
`auth_gatt` 5 (one-write 193 B and 161 B positives; 194 B, zero-length
and mailbox-full negatives), `auth_status` 2 (APPLIED state 4/reason 0;
FAILED state 5 with int8 reason `0xF4`), `crl_gatt` 13 (legacy 120/760 B,
119/761 B/empty negatives; fragment 760 B at MTU 247 and at MTU 23 —
BEGIN parts 17/17/4, 14-byte CHUNKs, 55 frames total; seq-gap/offset/
digest/dup-BEGIN/declared-size negatives), `mtu_clamp` 8 (six positives
pinning exact notification sequences, incl. `[2, 512, 88]` for the
600-byte frame at a 514-byte window and `[2, 20, 14]` for the MTU 23
window; 33-byte and 1025-byte negatives).

`manifest.embedded_commit` names the commit the vectors were generated
and measured at (`31ed6e5`). The original brief asked the shipping
commit to pin its own SHA and to close the gap with `git commit
--amend`; that is unsatisfiable by construction — amending after a
re-pin produces a new commit id, so the pin is stale again, and every
further re-pin repeats the loop (it would need a SHA-256 preimage).
The shipped verifier instead accepts the pin when it equals `HEAD` or
is an ancestor of it, and independently enforces: (a)
`profile-vectors.json` matches the manifest SHA-256 byte for byte, (b)
`core/`, `include/` and `examples/interop/` are unchanged between the
pin and `HEAD`, and (c) those producer paths are clean in the working
tree. That keeps the gate green at the shipping commit without
weakening what it proves — the vectors are byte-identical to the ones
measured at the pin, and nothing that produces them moved since. The
same rule is stated in the corpus README.

## E. Work item 3 — evidence docs, ledger and generated artifacts

- `docs/en/interop-evidence.md` + `docs/zh-Hans/interop-evidence.md`:
  new `## Interop vector corpus` / `## 互操作向量语料库` section and a
  matching Evidence-index bullet, both quoting **42 checks, 0 failures**
  and the `host_simulated`-only boundary. Heading counts stay equal
  between languages.
- `scripts/hardware-matrix.json`: a third `host_tests` entry
  (`tests/interop/mobile-profile-v03`, checks 42, failures 0) and the
  corpus README appended to all four combinations' evidence lists. All
  lane levels remain `host_simulated`; `hardware_runs` stays empty.
- `generated/hardware-matrix.json` and `generated/web-manifest.json`
  regenerated with `python3 scripts/export_web_manifest.py --write`;
  `--check` passes, and the export's number gate still sees exactly
  `{42, 265, 456}` — no other doc number moved.

## F. Gates (all run in this working tree)

| Gate | Result |
|------|--------|
| `cmake --build build -j8` / `cmake --build build-san -j8` | both succeed |
| `ctest --test-dir build` | **100% tests passed, 0 tests failed out of 21** (includes `test_interop`, `test_ble_profile`, `test_identity_eligibility`, fuzz and CLI targets) |
| `ctest --test-dir build-san` (ASan/UBSan) | **100% tests passed, 0 tests failed out of 21** (79.4 s) |
| Corpus regeneration, two consecutive runs | byte-identical (`profile-vectors.json` + `manifest.json` SHA-256 unchanged) |
| `verify-profile-vectors.sh` (Release) | `profile vectors: 42 passed, 0 failed` |
| `verify-profile-vectors.sh` (`BUILD=build-san SANITIZE=1`) | `profile vectors: 42 passed, 0 failed` |
| `python3 scripts/export_web_manifest.py --check` | `generated/web-manifest.json: OK`, `generated/hardware-matrix.json: OK` |
| `bash scripts/check-docs.sh` | `docs parity: OK (26 pages per language, headings and links aligned)` |

## G. Honest boundaries and residuals

- **Host evidence only.** Every lane in the corpus, docs and ledger is
  `HOST_SIMULATED`; no board ran. This page upgrades nothing toward
  `HARDWARE_E2E`, and no hardware run exists to cite.
- **Corpus commit pin.** The manifest pins the measurement base
  (`31ed6e5`); the verifier accepts an ancestor pin and proves the
  corpus bytes and producer paths have not drifted. Regenerate and
  re-pin (one script) whenever a producer path moves.
- **Pre-existing residual, left untouched:** the offer corpus at
  `tests/interop/offer/` pins `embedded_commit = d3d5c78` while HEAD is
  `31ed6e5`, so its strict commit check fails today. That file is
  untracked in-flight work from the offer-contract round; it was
  neither created nor modified here, and it is named here rather than
  silently regenerated.
- **In-flight work preserved:** the dirty tree inherited from earlier
  rounds (offer-contract docs under `docs/{en,zh-Hans}/
  offer-contract-v0.3.md`, four `docs/reports/` files, `tests/interop/
  offer/`, and the prose hunks in `DOCS-MAP.md`, `hardware-bringup.md`,
  `mobile-profile.md` and `scripts/hardware-matrix.json` describing the
  Android/iOS code-verified status) is untouched. The interop-evidence
  and generated-file diffs therefore contain both those earlier hunks
  and this round's additions; this round's additions are the corpus
  section/bullet, the third `host_tests` entry, the four evidence-list
  paths and the matching regenerated bytes.
- **Not performed (on purpose):** no push, tag, release, deploy or
  branch-protected-ref change; no commit of any kind.

## H. Change inventory (this round only)

- Added: `tests/interop/mobile-profile-v03/` (8 files, 2188 lines of
  generator/probe/verifier/README plus the two generated JSON files);
  this report.
- Modified: `docs/en/interop-evidence.md`, `docs/zh-Hans/
  interop-evidence.md` (new corpus section + evidence bullet);
  `scripts/hardware-matrix.json` (third `host_tests` entry + four
  evidence paths); `generated/hardware-matrix.json`,
  `generated/web-manifest.json` (regenerated).
- Untouched: all core, include, examples, tests outside the new corpus
  directory, and every file named in the brief's wire-contract list.

## I. Stop state

The owner authorized the release on 2026-12-08: a single commit on
`feat/interop-closure` containing this report, the corpus, the two
evidence pages, the ledger and the regenerated artifacts, followed by
post-commit gate re-runs, and a push of that branch alone to `origin`.
The push scope excludes every protected branch and tag. Post-commit
results (commit id, verifier and export re-runs, remote ref) live in
the delivery message and the project memory entry, not in this file —
the commit cannot quote its own id.
