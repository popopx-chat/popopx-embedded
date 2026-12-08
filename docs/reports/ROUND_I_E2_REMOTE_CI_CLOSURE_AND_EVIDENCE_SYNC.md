# Round I-E2 — remote CI closure and evidence sync

- **Date of execution:** 2026-12-08 (+0800)
- **Branch:** `feat/interop-closure` (base `1ecd14e4`, the Round I-E1 commit;
  this round adds one commit on top).
- **Scope:** make GitHub Actions run the full pipeline on `feat/*`
  branches, put the 42-vector Mobile Profile v0.3 corpus verifier into the
  cloud pipeline on both host build trees, and sync the bilingual evidence
  pages with the measured downstream client baselines — without touching a
  wire contract, the corpus bytes, or any hardware claim.
- **Status:** local gates green; the pushed run's outcome is recorded in
  the delivery message and the project memory entry (a commit cannot
  contain the id of the run it triggers).

## A. Executive summary

1. `.github/workflows/ci.yml` now triggers on pushes to `main` **and
   `feat/**`**, so pushing `feat/interop-closure` starts the complete
   six-job pipeline (host, ESP32-S3, STM32 ×2, nRF52840/Zephyr, RP2040).
2. The host job gained two things: a full-history checkout
   (`fetch-depth: 0` — the corpus verifier proves its pinned commit is an
   ancestor of HEAD, which a depth-1 clone cannot check) and a
   **"Mobile profile v0.3 golden vectors (42)"** step that runs
   `tests/interop/mobile-profile-v03/verify-profile-vectors.sh` against
   both `build-release` and `build-sanitize`.
3. The evidence pages now record the downstream baselines measured on the
   local client checkouts — iOS `feat/ios-dev` @ `6d97c67e2` (firmware
   Offer URI parser) and Android `feat/android-parity` @ `23003e3b1`
   (credential-URI pipeline, offer vector closure, 512-byte MTU gate) —
   with the test counts attributed to the client rounds where this round
   did not re-run them.
4. `evidence.hardware_runs` stays an empty list and every board keeps its
   `on_device: hardware_pending` row: no board ran in this round either.
5. The 42-vector corpus files are byte-identical to Round I-E1
   (`manifest.json` `1e3c4ee1…`, `profile-vectors.json` `bee95c61…`) and
   the six published wire contracts are untouched.

## B. Baseline facts verified (read-only)

| Fact | How measured |
|------|--------------|
| Branch base | `git rev-parse HEAD` = `1ecd14e44bca445886cb927f1d76bdc41e12631e` before this round |
| Corpus bytes | `shasum -a 256` on the two JSON files; unchanged through this round |
| iOS commit exists | `git -C <ios checkout> cat-file -t 6d97c67e2` = `commit`, message "accept the v0.3 binary PECS pairing offer", parent chain contains `f4cc670`, `6bd192f7f` |
| iOS Offer parser | `PopopxPECSOffer.swift:21` — `uriPrefix = "popopx://pair?v=1&d="`; tests around `PopopxPECSOfferTests.swift:478-489` |
| iOS 374 unit tests | **As reported by the iOS round; not re-run here** (no full iOS test run in this round) |
| Android tip | `23003e3b1` "PECS round I-B2 - credential URI pipeline, offer vector closure, BLE MTU gate" (contains `7287f9702`, `5e41d8ebe`) |
| Android `0004` semantics | `PopopxPecsBleClient.kt:479` — the read returns the canonical `popopx://pair?v=1&d=…` URI bytes; parsing belongs to `popopxPecsOfferValidate` |

The measured Android tip (`23003e3b1`) is newer than the commit named in
the brief; the brief named the branch, and the branch tip is what the
table now quotes.

## C. Workflow changes

| Area | Before | After |
|------|--------|-------|
| `on.push.branches` | `[main]` | `[main, "feat/**"]` |
| Host checkout | `actions/checkout@v4` (depth 1) | `fetch-depth: 0` with a comment naming the ancestor-proof reason |
| Corpus gate | absent from CI | step "Mobile profile v0.3 golden vectors (42)" runs the verifier on `build-release` and on `build-sanitize` (`SANITIZE=1`) |

Step coverage check against the round's requirements: Release and
ASan/UBSan full builds and every `ctest` suite were already steps of the
host job (the identity gate suite and the 456/265 interop suites run
inside `ctest`); `python3 scripts/export_web_manifest.py --check`,
`sh scripts/check-docs.sh` and `scripts/gen_constants.py --check` were
already present; only the corpus verifier was missing and is now added.

## D. Local gates (run before the commit)

| Gate | Result |
|------|--------|
| `ctest --test-dir build` | 21/21 targets, 0 failures |
| `ctest --test-dir build-san` | 21/21 targets, 0 failures (ASan/UBSan) |
| Corpus verifier (Release / ASan+UBSan) | `42 passed, 0 failed` in both trees |
| `python3 scripts/export_web_manifest.py --check` | OK (quoted check counts remain exactly 42/265/456) |
| `sh scripts/check-docs.sh` | OK (26 pages per language, headings and links aligned) |
| `python3 scripts/gen_constants.py --check` | OK |
| Corpus SHA-256 | unchanged (`1e3c4ee1…` / `bee95c61…`) |
| Workflow YAML | parses cleanly |

## E. Honest boundaries

- **Host-simulated only.** No vector, row or sentence in this round is a
  hardware result. `evidence.hardware_runs` is empty; every board stays
  `compile_verified` + `on_device: hardware_pending`.
- **Client claims are attributed, not absorbed.** The iOS 374-test count
  and the Android desktop-test coverage come from the client rounds; this
  round verified the commits and the source paths, not the runs. Client
  evidence never upgrades a hardware row.
- **No hardware, no UI, no release.** No board ran, no app was launched,
  no tag or protected branch was touched.
- **The CI run itself** (id, job outcomes) is recorded in the delivery
  message and the project memory entry, because it exists only after the
  commit that carries this report.

## F. Change inventory (this round)

- Modified: `.github/workflows/ci.yml` (trigger branches, host checkout
  depth, corpus-gate step); `docs/en/interop-evidence.md` and
  `docs/zh-Hans/interop-evidence.md` (status note, covered-combinations
  paragraph, both client rows, two known-gap bullets, evidence-index
  addition).
- Added: this report.
- Untouched: `tests/interop/mobile-profile-v03/` (bytes pinned),
  `scripts/hardware-matrix.json` and `generated/*` (hardware levels and
  `hardware_runs` deliberately unchanged), all core/include/examples code,
  and the untracked offer-contract leftovers from earlier rounds.
