# Documentation map — `embedded.popopx.chat`

The canonical documentation lives in this repository. This file maps every
page in `docs/en/` and `docs/zh-Hans/` to its public route on
`https://embedded.popopx.chat`.

> **Publication status:** the public site `https://embedded.popopx.chat` is
> live and mirrors these canonical Markdown pages. Repository boundary: this
> repository (`popopx-embedded`) owns the SDK protocol, firmware code and
> documentation sources; the separate portal repository
> `popopx-embedded-web` owns the website presentation and consumes the
> generated manifest at `generated/web-manifest.json`. Each route below serves
> exactly one Markdown page — keep this table and `scripts/check-docs.sh` in
> sync when adding pages.

## Route table

| Page (en / zh-Hans) | English route | 中文路由 |
|---------------------|---------------|----------|
| `index.md` | `/en/` | `/zh-Hans/` |
| `getting-started.md` | `/en/getting-started/` | `/zh-Hans/getting-started/` |
| `quickstart.md` | `/en/quickstart/` | `/zh-Hans/quickstart/` |
| `architecture.md` | `/en/architecture/` | `/zh-Hans/architecture/` |
| `trust-boundary.md` | `/en/trust-boundary/` | `/zh-Hans/trust-boundary/` |
| `identity.md` | `/en/identity/` | `/zh-Hans/identity/` |
| `credentials.md` | `/en/credentials/` | `/zh-Hans/credentials/` |
| `pairing.md` | `/en/pairing/` | `/zh-Hans/pairing/` |
| `revocation.md` | `/en/revocation/` | `/zh-Hans/revocation/` |
| `secure-storage.md` | `/en/secure-storage/` | `/zh-Hans/secure-storage/` |
| `sessions.md` | `/en/sessions/` | `/zh-Hans/sessions/` |
| `d2d.md` | `/en/d2d/` | `/zh-Hans/d2d/` |
| `mobile-profile.md` | `/en/mobile-profile/` | `/zh-Hans/mobile-profile/` |
| `offer-contract-v0.3.md` | `/en/offer-contract-v0.3/` | `/zh-Hans/offer-contract-v0.3/` |
| `interop-evidence.md` | `/en/interop-evidence/` | `/zh-Hans/interop-evidence/` |
| `production-checklist.md` | `/en/production-checklist/` | `/zh-Hans/production-checklist/` |
| `hardware-bringup.md` | `/en/hardware-bringup/` | `/zh-Hans/hardware-bringup/` |
| `ota.md` | `/en/ota/` | `/zh-Hans/ota/` |
| `provisioning.md` | `/en/provisioning/` | `/zh-Hans/provisioning/` |
| `porting.md` | `/en/porting/` | `/zh-Hans/porting/` |
| `platforms/esp32.md` | `/en/platforms/esp32/` | `/zh-Hans/platforms/esp32/` |
| `platforms/stm32.md` | `/en/platforms/stm32/` | `/zh-Hans/platforms/stm32/` |
| `platforms/zephyr.md` | `/en/platforms/zephyr/` | `/zh-Hans/platforms/zephyr/` |
| `platforms/rp2040.md` | `/en/platforms/rp2040/` | `/zh-Hans/platforms/rp2040/` |
| `api.md` | `/en/api/` | `/zh-Hans/api/` |
| `security.md` | `/en/security/` | `/zh-Hans/security/` |
| `release.md` | `/en/release/` | `/zh-Hans/release/` |
| `changelog.md` | `/en/changelog/` | `/zh-Hans/changelog/` |

The normative specifications `docs/PECS-v1.0.md`, `docs/PECS-v1.1.md` and
`docs/PECS-v1.2.md` are linked from the index page but are not part of the
bilingual pair set.

## Parity gate

`scripts/check-docs.sh` enforces:

1. `docs/en/` and `docs/zh-Hans/` contain the identical set of `.md` files
   (28 pages each today);
2. every page is non-empty;
3. paired pages have the same number of Markdown headings (fenced code
   blocks excluded), so structure cannot drift silently;
4. every relative `.md` link resolves to an existing file;
5. every English page appears in this map.

Run it before pushing documentation changes, and from CI's host job.
