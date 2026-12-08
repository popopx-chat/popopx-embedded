# Mobile Profile v0.3 interoperability corpus

Machine-checked conformance corpus for the lanes the Offer corpus does
not cover: the credential URI (`popopx://cred?v=1&c=`), the `0005` Auth
characteristic, the `0006` CRL characteristic (legacy whole write and
the v0.3 B/K/E fragments) and the ATT-value 512-byte TX clamp. Positive
vectors are built from real signed objects produced by the production
core (`popopx_credential_issue_signed()`, `popopx_crl_sign()`);
negative vectors are crafted inputs, and every expectation is
re-asserted against a live core execution before anything is written.
The normative wire behaviour is `docs/{en,zh-Hans}/mobile-profile.md`
and the shared bridge core `examples/interop/pecs_ble_profile.h`; this
directory is its executable proof.

## Files

| File | Role |
|------|------|
| `manifest.json` | Corpus metadata: profile, contract, embedded commit, generator name/version, SHA-256 of `profile-vectors.json`, counts, trusted device/issuer keys, per-vector index. |
| `profile-vectors.json` | The 42 vectors: raw inputs / fragment frames, expected core rc per frame, expected mailbox digest, Auth status bytes, notification sizes and stream digest. |
| `profile_vector_gen.c` | Deterministic generator. Writes both JSON files; exits non-zero if any constructed expectation disagrees with the core. |
| `profile_probe.c` | Executes one vector against the linked `libpecs.a` and prints the observed outcome as `key=value` lines. |
| `verify_profile_vectors.py` | Manifest/digest/commit/count/index checks, then runs every vector through the probe and compares the full outcome. |
| `run_profile_vector_gen.sh` | Compiles the generator against a build tree and regenerates the corpus. |
| `verify-profile-vectors.sh` | Compiles the probe against a build tree and runs the verifier. |

## Reproduce

```sh
cmake --build build -j8                          # libpecs.a + libpecs_pal_posix.a
tests/interop/mobile-profile-v03/run_profile_vector_gen.sh
tests/interop/mobile-profile-v03/verify-profile-vectors.sh  # 42 passed, 0 failed
BUILD=$PWD/build-san SANITIZE=1 tests/interop/mobile-profile-v03/verify-profile-vectors.sh
```

Generation runs twice byte-identically (fixed seeds, RFC 8032
signatures, no timestamps). `manifest.embedded_commit` names the commit
the vectors were generated and measured at; a commit cannot contain its
own SHA, so the verifier accepts a pin equal to `HEAD` or an ancestor
of it, and independently requires the corpus bytes to match the
manifest SHA-256 and the producer paths (`core/`, `include/`,
`examples/interop/`) to be unchanged from the pin to `HEAD` and clean
in the working tree. Regenerate and re-pin whenever a producer moves.

All evidence here is `HOST_SIMULATED`: both ends run deterministically
on the host and no radio is involved. Nothing in this directory may be
reported as a hardware result.

## Trusted context

The corpus pins two deterministic Ed25519 identities in
`manifest.trusted_context`: the device key (`seed[0] = 0x11`, the same
device key the Offer corpus uses) is the credential subject, and the
issuer key (`seed[0] = 0x51`) signs every credential and CRL. A
consumer must re-derive or pin the 32-byte public keys, not trust the
generator's private seeds.

## Vector catalogue

42 vectors: 16 positive, 26 negative, all core-executable. `rc` is the
production core return code (`POPOPX_OK` 0, `ARG` -1, `STATE` -2, `AUTH`
-3, `BUFFER` -5, `FULL` -10, `CREDENTIAL` -12). For the CRL lane the
vector's terminal rc is the last frame's rc; the per-frame table is in
`expected_frame_rcs`.

### credential_uri (14: 2 positive, 12 negative)

| id | rc | explanation |
|----|----|-------------|
| `positive_cred_uri_binary_193` | 0 | The exact URI a phone emits for the 193-byte binary PC credential; decodes to the same 193 bytes and re-encodes to the same URI length. |
| `positive_cred_uri_min_161` | 0 | Minimal signed credential (empty label, 161 bytes) URI round-trip. |
| `negative_cred_scheme_http` | -1 | An `https://` scheme fails the exact literal prefix. |
| `negative_cred_scheme_case` | -1 | `POPOPX://` is rejected: the prefix comparison is case-sensitive. |
| `negative_cred_version_zero` | -1 | `v=0` never existed; the literal prefix rejects it. |
| `negative_cred_version_two` | -1 | `v=2` is rejected, never downgraded. |
| `negative_cred_nonb64url_char` | -1 | A `!` in the payload is outside the base64url alphabet. |
| `negative_cred_equals_padding` | -5 | A trailing `=` would decode to 194 bytes, one more than `PECS_CRED_MAX_SIZE`; the bound fires before the alphabet check. |
| `negative_cred_len_mod4_1` | -1 | A payload length of 1 mod 4 cannot be base64url. |
| `negative_cred_truncated_60` | -12 | Valid alphabet decoding to 60 bytes is below the credential minimum (161). |
| `negative_cred_magic_wrong` | -12 | Right length, wrong `PC` magic. |
| `negative_cred_version_byte_two` | -12 | Serialised version byte 2 is rejected by the credential decoder. |
| `negative_cred_label_len_33` | -12 | `label_len` above `PECS_CRED_MAX_LABEL` (32) is rejected. |
| `negative_cred_oversize_195` | -5 | A payload decoding to 195 bytes exceeds `PECS_CRED_MAX_SIZE` before the decoder runs. |

### auth_gatt (5: 2 positive, 3 negative) and auth_status (2 positive)

`auth_gatt` writes carry the binary credential to the `0005`
characteristic exactly as a phone does; the mailbox outcome and the
`state | reason` read-back are both pinned.

| id | rc | explanation |
|----|----|-------------|
| `positive_auth_write_193` | 0 | The 193-byte credential in one write: queued, status `RECEIVED` (1), reason 0. |
| `positive_auth_write_min_161` | 0 | Minimum 161-byte credential in one write. |
| `negative_auth_write_194` | -1 | One byte over `PECS_CRED_MAX_SIZE` is refused before the mailbox; status stays `IDLE` (0), never a fabricated `RECEIVED`. |
| `negative_auth_write_zero` | -1 | A zero-length `0005` write is refused. |
| `negative_auth_write_mailbox_full` | -10 | With both slots holding CRLs the Auth write is refused (`FULL`), status stays `IDLE`, and the first pop still returns the 120-byte CRL - the refused write overwrote nothing. |
| `positive_auth_status_applied` | 0 | `APPLIED` is state 4 with reason byte 0 on read-back. |
| `positive_auth_status_failed_reason` | 0 | `FAILED` reports its cause: `POPOPX_ERR_CREDENTIAL` (-12) reads back as state 5 with the int8 reason byte `0xF4` (244). |

### crl_gatt (13: 4 positive, 9 negative)

Legacy writes start with `'P'`; v0.3 fragments are `BEGIN` (`B`, 38-byte
payload: total u16 LE | epoch u32 LE | SHA-256 digest), `CHUNK` (`K`,
sequence + offset) and `COMPLETE` (`E`). The mailbox receives the CRL
only after every byte arrived in order and matched the declared digest.

| id | rc | explanation |
|----|----|-------------|
| `positive_crl_legacy_min_120` | 0 | Smallest legal legacy CRL (0 entries, 120 bytes) in one write. |
| `positive_crl_legacy_max_760` | 0 | Largest legal legacy CRL (16 entries, 760 bytes) in one write. |
| `negative_crl_legacy_119` | -1 | One byte under the legacy minimum. |
| `negative_crl_legacy_761` | -1 | One byte over `PECS_CRL_MAX_SIZE`. |
| `negative_crl_empty` | -1 | Zero-length `0006` write. |
| `positive_crl_frag_single_begin_760` | 0 | BEGIN in one frame, 244-byte CHUNKs (MTU 247 window), COMPLETE commits the exact 760 bytes. |
| `positive_crl_frag_mtu23_760` | 0 | The MTU 23 sequence: BEGIN parts 17/17/4, 14-byte CHUNKs, 55 in total, same 760 bytes. |
| `negative_crl_frag_seq_gap` | -1 | A missing sequence number drops the reassembly; the following COMPLETE has nothing to commit. |
| `negative_crl_frag_offset` | -2 | A chunk whose offset does not match the bytes already reassembled is a state violation and drops the transaction. |
| `negative_crl_frag_digest` | -3 | Every fragment arrives but the reassembled bytes do not match the BEGIN digest; COMPLETE refuses and the mailbox stays empty. |
| `negative_crl_begin_total_low` | -1 | A declared total below header+signature is rejected when BEGIN completes. |
| `negative_crl_begin_total_high` | -1 | A declared total above `PECS_CRL_MAX_SIZE` is rejected when BEGIN completes. |
| `negative_crl_frag_dup_begin` | -2 | A repeated BEGIN of the active transaction drops the reassembly. |

### mtu_clamp (8: 6 positive, 2 negative)

A queued frame is served as the 2-byte length prefix in its own
notification, then chunks of `min(remain, min(chunk_max, 512))`;
`chunk_max == 0` selects the 20-byte default. Positives pin the exact
notification sizes and the SHA-256 of the reassembled stream
(prefix + frame).

| id | frame | chunk_max | notifications |
|----|-------|-----------|---------------|
| `positive_mtu600_window514` | 600 | 514 | `[2, 512, 88]` - the clamp turns the 514-byte window into one legal 512-byte value |
| `positive_mtu1024_max_frame` | 1024 | 514 | `[2, 512, 512]` |
| `positive_mtu512_exact` | 512 | 514 | `[2, 512]` |
| `positive_mtu511_below` | 511 | 514 | `[2, 511]` |
| `positive_mtu34_min_window20` | 34 | 20 | `[2, 20, 14]` - the MTU 23 window |
| `positive_mtu40_chunk_max_zero` | 40 | 0 | `[2, 20, 20]` - default window |
| `negative_mtu_frame_33` | 33 | 20 | rc -1: under the 34-byte D2D header, nothing queued |
| `negative_mtu_frame_1025` | 1025 | 20 | rc -1: over `PECS_MAX_FRAME_SIZE`, nothing queued |

## Consuming from iOS and Android

Each probe subcommand is one vector class; a client port implements the
same five entry points against its own profile port and diffs the same
fields (`rc`, per-frame rcs, `pop_*`, `state`/`reason_byte`,
notification `sizes`, `stream_sha256`). `profile_probe` output is
deliberately plain `key=value` text so any harness can compare it
without a JSON dependency.
