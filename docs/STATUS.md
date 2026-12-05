# Protocol repo status

Canonical cross-product baseline: [`stampedfi/docs/ABOUT_MISSION_ROADMAP.md`](https://github.com/AbsCodeX/stampedfi/blob/main/docs/ABOUT_MISSION_ROADMAP.md).

This file tracks **this repository only** (last aligned with web `main`, Dec 5, 2026 CT).

## On-chain programs

| Program | In-repo status | End-to-end with StampedFi apps |
| :--- | :--- | :--- |
| `stamped_protocol` | **Implemented** — `programs/stamped_protocol`, SVM tests | **Building** — web/iOS use off-chain signed stamps; no production caller mints on-chain stamps yet |
| `stamped_gifts` | **Implemented** — `programs/stamped_gifts`, SVM tests | **Building** — web gift vault expects operator-configured program id; default env does not enable on-chain escrow |

Do not describe either program as deployed or live in docs unless Abs updates the baseline with evidence.

## TypeScript packages

| Package | Status | Evidence |
| :--- | :--- | :--- |
| `@stampedfi/sas-verifier` | **Implemented** | `packages/sas-verifier`, Vitest in `tests/protocol.test.ts` |
| `@stampedfi/pixel-dna` | **Implemented** | `packages/pixel-dna`, same test suite |
| `@stampedfi/mcp` | **Implemented** | `packages/stampedfi-mcp`, same test suite |

## MCP vs web API gaps

| MCP method | HTTP route used | Web `main` (Dec 5) |
| :--- | :--- | :--- |
| `getIcmAssets` / `stamped_get_icm_assets` | `GET /api/market/icm` | **No route** — tool errors against production until web ships the handler |
| Other fetch-based tools | `/api/safety/attest/*`, `/api/verify/stamp/*`, `/api/verify/caller/*`, `/api/agent/x402/seeker-feed` | Present per baseline scan |

## Docs hygiene

- Open PR [#2](https://github.com/AbsCodeX/stampedfi-protocol/pull/2) removes fictitious **STAMPED Labs, Inc.** strings from non-doc code paths; this docs PR updates README/agent files and does not edit `LICENSE` or package metadata to avoid merge conflicts.
- Never paste program IDs, signing keys, or secrets into Markdown.