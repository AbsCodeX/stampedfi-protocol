# StampedFi Trust & Signal Protocol (`stampedfi-protocol`)

[![CI](https://github.com/AbsCodeX/stampedfi-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/AbsCodeX/stampedfi-protocol/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1D9E5E.svg)](./LICENSE)

| Executive Field | Verified Specification |
| :--- | :--- |
| **Issuer & Maintainer** | **STAMPED Labs, Inc.** (`@stampedfi` · `founders@stampedfi.com`) |
| **Canonical Issuer Pubkey** | `C9bgkGvbz5MW9DJNZ4JFiPaexCmQJoeBrVwjneCF5avc` (`kid = "sf-ed25519-2026-q4"`) |
| **Solana Programs (Pinocchio)** | `stamped_protocol`: `4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8` · `stamped_gifts`: `8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j` |
| **Open-Source Packages** | `@stampedfi/sas-verifier` (`0.1.0`) · `@stampedfi/pixel-dna` (`0.1.0`) · `@stampedfi/mcp` (`0.2.0`) |
| **Supported Schemas** | `stamped-call-v1` · `stamped-sas-v1` · `stamped-tier-v1` · `stamped-sgt-v1` · `stamped-passport-v1` · `x402-v1` |
| **Stack** | Pinocchio `0.8` · `@solana/kit` `^8.5.0` · `@modelcontextprotocol/sdk` `^1.32.2` · `tweetnacl` Ed25519 (`<1ms` offline) |

**Quick Navigation:**
[1. Architecture Flow](#sec-1) · [2. On-Chain Programs & SDK Matrix](#sec-2) · [3. MCP Agent Tools](#sec-3) · [4. Build & Test Commands](#sec-4)

---

<a id="sec-1"></a>

## 1. Architecture Flow

```mermaid
flowchart LR
    subgraph Agents["AI Agents & Wallets"]
        IDE["Claude / Cursor / Antigravity"]
        BOT["ElizaOS / SendAI / Seeker"]
    end

    subgraph OSS["MIT Open-Source Edge (stampedfi-protocol)"]
        MCP["@stampedfi/mcp v0.2.0"]
        SDK["@stampedfi/sas-verifier (<1ms Ed25519)"]
        DNA["@stampedfi/pixel-dna (128-bit Seal)"]
        SVM["Pinocchio Programs (STP-1 & Gift Escrow)"]
    end

    subgraph Core["STAMPED Labs Edge (stampedfi.com)"]
        ATTEST["/api/safety/attest/{mint}"]
        VERIFY["/api/verify/stamp/{id}"]
        ICM["/api/market/icm"]
        X402["/api/agent/x402/seeker-feed"]
    end

    Agents --> MCP
    MCP --> SDK
    SDK --> DNA
    SDK --> SVM
    MCP --> Core
```

---

<a id="sec-2"></a>

## 2. On-Chain Programs & SDK Matrix

| Surface | Version / Address | Core Exports / Instructions | Primary Use Case |
| :--- | :---: | :--- | :--- |
| **`stamped_protocol`** | `4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8` | `InitializeRegistry`, `MintAtomicStamp`, `AnchorMerkleBatch`, `UpdateHolderStatus`, `UpdateRegistry` | Solana Tx v1 atomic conviction stamping, `CardGenomeV1` PDAs, Merkle batching, and monotonic holder status |
| **`stamped_gifts`** | `8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j` | `InitGift`, `ClaimGift`, `ReleaseForCancel`, `ExpireClawback` | 1-to-1 per-gift SPL / Token-2022 escrow PDAs with dust-proof sweeps, fee harvesting, and post-TTL clawback |
| **`@stampedfi/sas-verifier`** | `0.1.0` | `verifySignedSafetyAttestation`, `verifySignedCallStamp`, `verifySignedTierReceipt`, `verifySignedSgtReceipt`, `verifySignedCallerPassport`, `guardSolanaBlinkUrl` | Offline `<1ms` Ed25519 + SHA-256 verification (pinned to `OFFICIAL_STAMPEDFI_ISSUER_PUBKEY` by default) + Solana L1 codecs |
| **`@stampedfi/pixel-dna`** | `0.1.0` | `embedPixelDna`, `extractPixelDna`, `computeDHashHex`, `hammingDistanceHex` | Compression-survivable 128-bit Haar luminance card watermark + 64-bit perceptual tamper detection |
| **`@stampedfi/mcp`** | `0.2.0` | `createStampedMcpServer`, `createStampedMcpTools`, `computeStampShieldAuto2x` | `stdio` MCP server equipping AI agents to screen tokens, verify stamps/passports, and compute Stamp Shield plans |

---

<a id="sec-3"></a>

## 3. MCP Agent Tools

| Tool Name | Input Parameters | Verified Output |
| :--- | :--- | :--- |
| `stamped_verify_token_safety` | `mint` (Base58) | Cryptographically verified `stamped-sas-v1` verdict (`ok`, `caution`, `risky`, `blocked`) + risk flags |
| `stamped_verify_call_stamp` | `stampId` (8-char Base62 or UUID) | Offline Ed25519 verification of `stamped-call-v1` conviction card proof + live Zero-Dox holder status |
| `stamped_get_caller_passport` | `handle` | Offline-verified `StampScore` (`0-1000`) & SAS Tokenized Caller Passport (`stamped-passport-v1`) |
| `stamped_get_icm_assets` | `category` (`all`, `equity`, `prediction`, `yield`, `depin`) | Curated Sunrise `$SPCX`, `xStocks`, Kalshi x DFlow, Lulo USDC, Sanctum `INF`, and Helium `HNT` cards |
| `stamped_get_verified_theses` | `paymentProofSignature?`, `preview` | `x402-v1` Solana Mainnet USDC (`\$0.01`) settled Seeker & ICM signals |
| `stamped_verify_holder_tier` | `receiptJson`, `expectedIssuerPubkey?` | Offline Zero-Dox conviction proof (`Shrimp`, `Dolphin`, `Shark`, `Whale`) without wallet exposure |
| `stamped_compute_stamp_shield` | `entryTokenUnits`, `decimals`, `entryPriceUsd` | Deterministic `bigint` **Stamp Shield (Auto-2x House Money)** exit plan |

---

<a id="sec-4"></a>

## 4. Build & Test Commands

```bash
# TypeScript SDKs & MCP Server
npm run build
npm test

# Rust Pinocchio Programs & LiteSVM Suite
cargo build-sbf
cargo test
```
