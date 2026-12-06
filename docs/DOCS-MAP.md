# Documentation map — `embedded.popopx.chat`

The canonical documentation lives in this repository. This file maps every
page in `docs/en/` and `docs/zh-Hans/` to its public route on
`https://embedded.popopx.chat`.

> **Status note (honest):** the site currently serves a stock nginx
> placeholder. The routes below are the publication contract the docs are
> authored against; until the site is deployed, the repository pages are
> the authoritative copies. Each route serves exactly one Markdown page —
> keep this table and `scripts/check-docs.sh` in sync when adding pages.

## Route table

| Page (en / zh-Hans) | English route | 中文路由 |
|---------------------|---------------|----------|
| `index.md` | `/en/` | `/zh-Hans/` |
| `getting-started.md` | `/en/getting-started/` | `/zh-Hans/getting-started/` |
| `architecture.md` | `/en/architecture/` | `/zh-Hans/architecture/` |
| `identity.md` | `/en/identity/` | `/zh-Hans/identity/` |
| `credentials.md` | `/en/credentials/` | `/zh-Hans/credentials/` |
| `sessions.md` | `/en/sessions/` | `/zh-Hans/sessions/` |
| `d2d.md` | `/en/d2d/` | `/zh-Hans/d2d/` |
| `ota.md` | `/en/ota/` | `/zh-Hans/ota/` |
| `provisioning.md` | `/en/provisioning/` | `/zh-Hans/provisioning/` |
| `platforms/esp32.md` | `/en/platforms/esp32/` | `/zh-Hans/platforms/esp32/` |
| `platforms/stm32.md` | `/en/platforms/stm32/` | `/zh-Hans/platforms/stm32/` |
| `api.md` | `/en/api/` | `/zh-Hans/api/` |
| `security.md` | `/en/security/` | `/zh-Hans/security/` |
| `release.md` | `/en/release/` | `/zh-Hans/release/` |
| `changelog.md` | `/en/changelog/` | `/zh-Hans/changelog/` |

The normative specification `docs/PECS-v1.0.md` is linked from the index
page but is not part of the bilingual pair set.

## Parity gate

`scripts/check-docs.sh` enforces:

1. `docs/en/` and `docs/zh-Hans/` contain the identical set of `.md` files
   (15 pages each today);
2. every page is non-empty;
3. paired pages have the same number of Markdown headings (fenced code
   blocks excluded), so structure cannot drift silently;
4. every relative `.md` link resolves to an existing file;
5. every English page appears in this map.

Run it before pushing documentation changes, and from CI's host job.
