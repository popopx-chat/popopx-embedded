# Factory provisioning

Provisioning gives a device its identity material and trust anchors before
it ships. The reference station tool is `popopx-provision`.

## Roles

| key | held by | purpose |
|-----|---------|---------|
| authority seed | provisioning station only | signs credentials and PXPR bundles |
| device seed | the device | Ed25519 identity / session static key |
| hub public key | bundle consumer | first peer the device may talk to |
| OTA publisher key | firmware signer; public half pinned in firmware | OTA trust anchor |

## PXPR bundle

```
off  size  field
0    4     magic "PXPR"
4    2     format version (1, u16 LE)
6    2     reserved (0)
8    32    device Ed25519 public key
40   32    hub Ed25519 public key
72   2     credential length (u16 LE)
74   2     SSID length (u16 LE)
76   2     label length (u16 LE)
78   N     credential || ssid || label
78+N 64    authority Ed25519 signature over bytes [0, 78+N)
```

The bundle deliberately carries **no Wi-Fi PSK**. Signed data is not
confidential; Wi-Fi secrets are delivered later through an encrypted
session, after the device proves possession of its key.

## Workflow

```sh
# 1. one-time: create the authority (seed file is written mode 0600)
popopx-provision authority --out authority.seed

# 2. issue a credential for the device public key
popopx-provision issue --authority authority.seed \
    --device-pub <64-hex> --caps message,route \
    --not-before 0 --not-after 0 --serial 1 \
    --label home-hub --out device.pxcred

# 3. bundle credential + SSID + label, signed by the authority
popopx-provision bundle --authority authority.seed \
    --device-pub <64-hex> --hub-pub <64-hex> \
    --cred device.pxcred --ssid popopx-bench --label home-hub \
    --out device.pxprov

# 4. verify on the line (pins the authority, optional window check)
popopx-provision verify device.pxprov --authority <64-hex> --now 1750000000

# 5. inspect without secrets
popopx-provision show device.pxprov
```

`verify` prints `status: VALID` and exits 0 only when the authority
signature, the credential signature, issuer == authority and
subject == device key all hold. Window failures print
`credential-window: INVALID` and exit 1.

## Device side

- **ESP32**: the station pre-flashes NVS keys `seed`, `cred`, `issuer`;
  `app_identity_report_credential()` decodes, verifies the credential and
  logs the capabilities at boot.
- **STM32**: the seed is injected into read-protected flash and
  `popopx_identity_from_seed()` restores the identity.

## Persistent-state keys (v1.2.1)

Beyond the identity and credential, a v1.2.1 device owns these
`popopx_storage` keys:

| key | written by | contents |
|-----|-----------|----------|
| `pair` | `popopx_pair()`, `popopx_init()` | own credential |
| `pair_used` | `popopx_pairing_accept()` | consumed-challenge ring (CRC-protected) |
| `crl_a`, `crl_b` | `popopx_crl_store()` | CRL slot records (16-byte header + list) |
| `crl_commit` | `popopx_crl_store()` | 12-byte commit marker |
| `crl`, `crl_epoch` | v1.1 firmware | legacy pair, read once and erased by the migration |

The station only pre-seeds `pair` (or leaves pairing to first boot); the
rest is device-owned state. A factory reset therefore has to consider all
seven keys: `popopx_crl_store_clear()` covers the five CRL keys and
`popopx_pair_used_reset()` clears the replay ring. Deleting only `pair`
leaves a device that still refuses replayed offers and still enforces the
old revocation list — possibly exactly wrong when the unit is re-homed.

## Secret handling

- The authority seed never leaves the station; use a hardware-backed
  keystore where available.
- Bundle and credential files are public keys plus signatures — safe to
  transfer.
- Losing the authority seed means re-provisioning trust for every device.
  Back it up like a CA key.
