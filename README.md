# StampedFi Trust & Signal Protocol (`stampedfi-protocol`)

[![CI](https://github.com/AbsCodeX/stampedfi-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/AbsCodeX/stampedfi-protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1D9E5E.svg)](./LICENSE)

MIT open-source programs and libraries for StampedFi proof, safety attestations, and agent tooling.

**Product baseline (status tags and evidence):** [`stampedfi/docs/ABOUT_MISSION_ROADMAP.md`](https://github.com/AbsCodeX/stampedfi/blob/main/docs/ABOUT_MISSION_ROADMAP.md) in the main web repo. Update that file when you change shipped behavior anywhere in the monorepo.

| Field | Value |
| :--- | :--- |
| **Maintainer** | **StampedFi** (`@stampedfi` · `founders@stampedfi.com`) |
| **On-chain programs** | `stamped_protocol` (STP-1 conviction registry) · `stamped_gifts` (per-gift SPL escrow) |
| **Packages** | `@stampedfi/sas-verifier` · `@stampedfi/pixel-dna` · `@stampedfi/mcp` |
| **Schemas** | `stamped-call-v1` · `stamped-sas-v1` · `stamped-tier-v1` · `stamped-sgt-v1` · `stamped-passport-v1` · `x402-v1` |
| **Stack** | Pinocchio · `@solana/kit` · `@modelcontextprotocol/sdk` · Ed25519 offline verification |

Program IDs, issuer keys, and deployment targets live in source and operator config—not in these docs.

**Quick navigation:** [Status](#status) · [Architecture](#architecture) · [Programs & packages](#programs--packages) · [MCP tools](#mcp-tools) · [Build & test](#build--test)

---

## Status

Tags match the baseline doc: **Implemented** = on `main` here; **Building** = partial or not wired end-to-end; **Verified** = exercised by this repo’s tests.

| Area | Status | Notes |
| :--- | :--- | :--- |
| `stamped_protocol` + `stamped_gifts` (source) | **Implemented** | Pinocchio programs, LiteSVM tests under `programs/*/tests`. Whether binaries are deployed on a cluster is an operator decision—not documented here. |
| `@stampedfi/sas-verifier`, `@stampedfi/pixel-dna`, `@stampedfi/mcp` | **Implemented** | TypeScript SDKs; Vitest suite in `tests/protocol.test.ts`. |
| **On-chain proof of calls (end-to-end)** | **Building** | Program and codecs exist in this repo. Production stamps today are off-chain Ed25519 records of an on-chain buy; the web helper that would write stamps via `stamped_protocol` is not wired (see baseline §3A / §5). |
| **MCP → web `/api/market/icm`** | **Building** | `@stampedfi/mcp` calls that route, but the trading web app has **no** `api/market/icm` handler on current `main`—so `stamped_get_icm_assets` fails against production until the web route ships. |
| Other MCP tools (safety, stamp verify, caller passport, x402 feed) | **Implemented** (client) | Depend on corresponding `stampedfi.com` API routes documented in the web repo. |

More detail: [`docs/STATUS.md`](./docs/STATUS.md).

---

## Architecture

```mermaid
flowchart LR
    subgraph Agents["AI agents & wallets"]
        IDE["Claude / Cursor / Antigravity"]
        BOT["ElizaOS / SendAI / Seeker"]
    end

    subgraph OSS["This repo (MIT)"]
        MCP["@stampedfi/mcp"]
        SDK["@stampedfi/sas-verifier"]
        DNA["@stampedfi/pixel-dna"]
        SVM["stamped_protocol · stamped_gifts"]
    end

    subgraph Web["StampedFi web APIs (stampedfi repo)"]
        ATTEST["/api/safety/attest/{mint}"]
        VERIFY["/api/verify/stamp/{id}"]
        CALLER["/api/verify/caller/{handle}"]
        ICM["/api/market/icm — Building on web main"]
        X402["/api/agent/x402/seeker-feed"]
    end

    Agents --> MCP
    MCP --> SDK
    SDK --> DNA
    SDK --> SVM
    MCP --> Web
```

Offline verification does not require the web edge. Tools that `fetch` stampedfi.com need those routes to exist and respond.

---

## Programs & packages

| Surface | Core exports / instructions | Primary use |
| :--- | :--- | :--- |
| **`stamped_protocol`** | `InitializeRegistry`, `MintAtomicStamp`, `AnchorMerkleBatch`, `UpdateHolderStatus`, `UpdateRegistry` | Atomic conviction stamping, `CardGenomeV1` PDAs, Merkle batches, holder status oracle |
| **`stamped_gifts`** | `InitGift`, `ClaimGift`, `ReleaseForCancel`, `ExpireClawback` | Per-gift SPL / Token-2022 escrow with dust-safe sweeps and expiry clawback |
| **`@stampedfi/sas-verifier`** | `verifySignedSafetyAttestation`, `verifySignedCallStamp`, `verifySignedTierReceipt`, `verifySignedSgtReceipt`, `verifySignedCallerPassport`, `guardSolanaBlinkUrl` | Sub-millisecond offline Ed25519 verification + Solana transaction codecs |
| **`@stampedfi/pixel-dna`** | `embedPixelDna`, `extractPixelDna`, `computeDHashHex`, `hammingDistanceHex` | Card watermarking and perceptual tamper hints |
| **`@stampedfi/mcp`** | `createStampedMcpServer`, `createStampedMcpTools`, `computeStampShieldAuto2x` | stdio MCP server for agents |

---

## MCP tools

| Tool | Inputs | Behavior | Web dependency |
| :--- | :--- | :--- | :--- |
| `stamped_verify_token_safety` | `mint` | Verified `stamped-sas-v1` verdict | `/api/safety/attest/{mint}` |
| `stamped_verify_call_stamp` | `stampId` | Offline verify `stamped-call-v1` + holder snapshot from API | `/api/verify/stamp/{id}` |
| `stamped_get_caller_passport` | `handle` | Offline verify `stamped-passport-v1` | `/api/verify/caller/{handle}` |
| `stamped_get_icm_assets` | `category` | Curated ICM cards (equity, prediction, yield, DePIN) | **`/api/market/icm` — missing on web `main` (Building)** |
| `stamped_get_verified_theses` | `paymentProofSignature?`, `preview` | `x402-v1` signal feed | `/api/agent/x402/seeker-feed` |
| `stamped_verify_holder_tier` | `receiptJson` | Offline `stamped-tier-v1` | None (offline) |
| `stamped_compute_stamp_shield` | entry size, decimals, price | Auto-2x house-money plan | None (local math) |

---

## Build & test

```bash
# TypeScript SDKs & MCP server
npm run build
npm test

# Rust Pinocchio programs & LiteSVM suite
cargo build-sbf
cargo test
```

Agent instructions for this repo: [`AGENTS.md`](./AGENTS.md).