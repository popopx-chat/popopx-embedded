#!/usr/bin/env python3
"""Generate vectors.tsv for the Ed25519 identity-eligibility corpus.

Inputs (Round I-B0.1 evidence bundle, committed in the Android worktree):
  predicate-cases.json   raw keys/messages/signatures for 21 cases
  predicate-results.json per-tool verdicts (embedded C, BouncyCastle, CryptoKit)

Usage:
  gen_vectors.py <predicate-cases.json> <predicate-results.json> <vectors.tsv>

The committed vectors.tsv is authoritative for the C test; this script exists
so the file is reproducible and every row keeps its evidence origin.
"""
import hashlib
import json
import sys

# case -> (expected_eligibility, expected_reason, signature_verification_result)
EXPECT = {
    "A0_rfc8032_test1":        ("eligible", "OK",               "verifies"),
    "A1_prime_key_valid_sig":  ("eligible", "OK",               "verifies"),
    "B1_identity_forged":      ("reject",   "IDENTITY",         "verifies"),
    "C1_order2_forged":        ("reject",   "SMALL_ORDER",      "verifies"),
    "C2_order4_forged":        ("reject",   "SMALL_ORDER",      "verifies"),
    "C3_order8_forged":        ("reject",   "SMALL_ORDER",      "verifies"),
    "D1_mixed8_ground_sig":    ("reject",   "NOT_PRIME_ORDER",  "verifies"),
    "D2_mixed8_shifted_sig":   ("reject",   "NOT_PRIME_ORDER",  "rejects"),
    "G1_mixed2_ground_sig":    ("reject",   "NOT_PRIME_ORDER",  "verifies"),
    "G2_mixed2_odd_sig":       ("reject",   "NOT_PRIME_ORDER",  "rejects"),
    "G3_mixed4_ground_sig":    ("reject",   "NOT_PRIME_ORDER",  "verifies"),
    "E1_noncanon_identity":    ("reject",   "NON_CANONICAL",    "verifies"),
    "E2_noncanon_order4":      ("reject",   "NON_CANONICAL",    "verifies"),
    "F1_invalid_y2":           ("reject",   "INVALID_POINT",    "rejects"),
    "I1_wrong_signer":         ("eligible", "OK",               "rejects"),
    "J1_tampered_message":     ("eligible", "OK",               "rejects"),
    "K1_substituted_key":      ("eligible", "OK",               "rejects"),
    "K2_substituted_identity": ("reject",   "IDENTITY",         "rejects"),
    "L1_pk_31_bytes":          ("reject",   "INVALID_LENGTH",   "length_layer"),
    "L2_pk_33_bytes":          ("reject",   "INVALID_LENGTH",   "length_layer"),
    "L3_sig_63_bytes":         ("eligible", "OK",               "length_layer"),
}

ORIGIN = {
    "A0_rfc8032_test1": "rfc8032-7.1-test1",
    "A1_prime_key_valid_sig": "i-b0.1-constructed/bc-full-oracle",
    "I1_wrong_signer": "i-b0.1-constructed/bc-full-oracle",
    "J1_tampered_message": "i-b0.1-constructed/bc-full-oracle",
    "K1_substituted_key": "i-b0.1-constructed/bc-full-oracle",
    "L1_pk_31_bytes": "i-b0.1-constructed/truncated-copy",
    "L2_pk_33_bytes": "i-b0.1-constructed/padded-copy",
    "L3_sig_63_bytes": "i-b0.1-constructed/truncated-signature",
}
DEFAULT_ORIGIN = "i-b0.1-constructed/bc-partial-oracle"

# Extra API-boundary row: zero-length key (buffer non-NULL).
EXTRA_ROWS = [
    ("H1_pk_zero_bytes", "H_argument_boundary", 0, "-", "-",
     "reject", "INVALID_LENGTH", "-", "-", "length_layer",
     "constructed/api-boundary"),
]


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def main() -> int:
    cases_path, results_path, out_path = sys.argv[1:4]
    cases = json.load(open(cases_path))["cases"]
    results = json.load(open(results_path))["cases"]
    verdicts = {c["case"]: c for c in results}

    rows = []
    for c in cases:
        name = c["name"]
        elig, reason, sigres = EXPECT[name]
        pk = bytes.fromhex(c["pk_hex"])
        v = verdicts[name]
        c_rc = v["embedded_c_core"]["verify_rc"]
        # The TSV signature verdict is a claim about the embedded C core;
        # keep it consistent with the recorded I-B0.1 verdict.
        if sigres == "verifies":
            assert str(c_rc) == "0", (name, c_rc)
        elif sigres == "rejects":
            assert str(c_rc) != "0", (name, c_rc)
        rows.append((name, c["category"], len(pk), c["pk_hex"],
                     sha256_hex(pk), elig, reason, c["sig_hex"] or "-",
                     c["msg_hex"] or "-", sigres,
                     ORIGIN.get(name, DEFAULT_ORIGIN)))
    for row in EXTRA_ROWS:
        rows.append(row)

    header = ("case_id\tcategory\tpk_len\tpk_hex\tpk_sha256\t"
              "expected_eligibility\texpected_reason\tsig_hex\tmsg_hex\t"
              "signature_verification_result\tevidence_origin\n")
    with open(out_path, "w") as f:
        f.write(header)
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    print(f"wrote {len(rows)} vectors to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
