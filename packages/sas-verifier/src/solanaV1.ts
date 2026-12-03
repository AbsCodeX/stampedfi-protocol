import { createHash } from 'node:crypto';
import bs58 from 'bs58';
import {
  CARD_GENOME_V1_BYTES,
  decodeCardGenomeV1,
  type DecodedCardGenomeV1,
} from './index.js';

/**
 * Solana Transaction v1 (`SIMD-0296` / `SIMD-0385`) Instruction & Account Codecs
 * for `programs/stamped_protocol` (Pinocchio Solana Program — STP-1).
 *
 * Byte-for-byte compatible with `programs/stamped_protocol/src/lib.rs`.
 */

/** Real Ed25519 Program ID for `stamped_protocol` (`programs/stamped_protocol/src/lib.rs` `ID`). */
export const STAMPED_PROTOCOL_PROGRAM_ID = '4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8' as const;
export const STAMPED_PROTOCOL_PROGRAM_ID_BYTES = Uint8Array.from([
  0x30, 0x31, 0x63, 0x35, 0x92, 0x74, 0x62, 0x1a,
  0xdd, 0x76, 0x11, 0x09, 0xd1, 0x6b, 0x8f, 0xeb,
  0xb4, 0x43, 0xf2, 0xc2, 0x5b, 0xfc, 0x6c, 0x35,
  0xca, 0x31, 0x59, 0xda, 0x67, 0x75, 0xf0, 0x87,
]);
export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111' as const;

export const SOLANA_TX_V1_MAX_BYTES = 4096;
export const SOLANA_TX_V1_MAX_ACCOUNTS = 64;
export const SOLANA_TX_V1_FEATURE_GATE = 'txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL' as const;

export const STP1_REGISTRY_SEED = new TextEncoder().encode('stp1-registry');
export const STP1_STAMP_SEED = new TextEncoder().encode('stp1-stamp');
export const STP1_BATCH_SEED = new TextEncoder().encode('stp1-batch');

export const STP1_REGISTRY_DISCRIMINATOR = new TextEncoder().encode('STP1REG1');
export const STP1_STAMP_DISCRIMINATOR = new TextEncoder().encode('STP1STM1');
export const STP1_BATCH_DISCRIMINATOR = new TextEncoder().encode('STP1MKL1');

export const STP1_REGISTRY_LEN = 121;
export const STP1_STAMP_RECORD_LEN = 276;
export const STP1_MERKLE_BATCH_LEN = 97;

export const STP1_IX_TAG = {
  InitializeRegistry: 0,
  MintAtomicStamp: 1,
  AnchorMerkleBatch: 2,
  UpdateHolderStatus: 3,
} as const;

export const STP1_HOLDER_STATUS = {
  HoldingConviction: 1,
  Shield2xTrimmed: 2,
  ExitedBeforeHorizon: 3,
  ClosedAfterHorizon: 4,
} as const;

export type Stp1HolderStatusCode = (typeof STP1_HOLDER_STATUS)[keyof typeof STP1_HOLDER_STATUS];

export interface DecodedStampRecordV1 {
  genome: DecodedCardGenomeV1;
  recordedSlot: bigint;
  recordedTimestamp: bigint;
  callerSigner: string;
  partnerId: number;
  holderStatus: Stp1HolderStatusCode;
  bump: number;
  holderUpdatedSlot: bigint;
  exitTxSigSha256Hex: string | null;
}

export interface DecodedMerkleBatchV1 {
  batchId: bigint;
  merkleRootHex: string;
  leafCount: number;
  anchoredSlot: bigint;
  anchoredTimestamp: bigint;
  bump: number;
}

export interface TxV1AtomicBudgetEstimate {
  fits: boolean;
  estimatedBytes: number;
  headroomBytes: number;
  accountCount: number;
  computeUnitLimitValid: boolean;
  warnings: string[];
}

function decodePubkey32(b58: string, label: string): Uint8Array {
  const bytes = bs58.decode(b58);
  if (bytes.length !== 32) throw new Error(`invalid_${label}_pubkey`);
  return bytes;
}

function decodeHex32(hex: string, label: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error(`invalid_${label}_hex32`);
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Instruction 0 (73 bytes): tag(1) | authorized_issuer(32) | treasury(32) | b2b_fee_lamports(u64 LE) */
export function encodeInitializeRegistryIxData(params: {
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
}): Uint8Array {
  if (params.b2bFeeLamports < 0n) throw new Error('negative_b2b_fee');
  const out = new Uint8Array(73);
  const view = new DataView(out.buffer);
  out[0] = STP1_IX_TAG.InitializeRegistry;
  out.set(decodePubkey32(params.authorizedIssuer, 'issuer'), 1);
  out.set(decodePubkey32(params.treasury, 'treasury'), 33);
  view.setBigUint64(65, params.b2bFeeLamports, true);
  return out;
}

/** Instruction 1 (171 bytes): tag(1) | partner_id(u16 LE) | CardGenomeV1(168 bytes) */
export function encodeMintAtomicStampIxData(params: {
  partnerId: number;
  cardGenomeV1: Uint8Array;
}): Uint8Array {
  if (!Number.isInteger(params.partnerId) || params.partnerId < 0 || params.partnerId > 65_535) {
    throw new Error('invalid_partner_id');
  }
  if (params.cardGenomeV1.length !== CARD_GENOME_V1_BYTES) {
    throw new Error('invalid_card_genome_length');
  }
  const out = new Uint8Array(1 + 2 + CARD_GENOME_V1_BYTES);
  const view = new DataView(out.buffer);
  out[0] = STP1_IX_TAG.MintAtomicStamp;
  view.setUint16(1, params.partnerId, true);
  out.set(params.cardGenomeV1, 3);
  return out;
}

/** Instruction 2 (45 bytes): tag(1) | batch_id(u64 LE) | merkle_root(32) | leaf_count(u32 LE) */
export function encodeAnchorMerkleBatchIxData(params: {
  batchId: bigint | number;
  merkleRootHex: string;
  leafCount: number;
}): Uint8Array {
  const batchIdBig = typeof params.batchId === 'number'
    ? (Number.isSafeInteger(params.batchId) ? BigInt(params.batchId) : -1n)
    : params.batchId;
  if (batchIdBig < 0n || batchIdBig > 0xffff_ffff_ffff_ffffn) throw new Error('invalid_batch_id');
  if (!Number.isInteger(params.leafCount) || params.leafCount < 1 || params.leafCount > 0xffff_ffff) {
    throw new Error('invalid_leaf_count');
  }
  const out = new Uint8Array(45);
  const view = new DataView(out.buffer);
  out[0] = STP1_IX_TAG.AnchorMerkleBatch;
  view.setBigUint64(1, batchIdBig, true);
  out.set(decodeHex32(params.merkleRootHex, 'merkle_root'), 9);
  view.setUint32(41, params.leafCount, true);
  return out;
}

const ED25519_P = (1n << 255n) - 19n;
const ED25519_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const ED25519_SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
const PDA_MARKER = new TextEncoder().encode('ProgramDerivedAddress');

function modField(a: bigint): bigint {
  const r = a % ED25519_P;
  return r < 0n ? r + ED25519_P : r;
}

function modPowField(base: bigint, exp: bigint): bigint {
  let res = 1n;
  let b = modField(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % ED25519_P;
    b = (b * b) % ED25519_P;
    e >>= 1n;
  }
  return res;
}

/** RFC 8032 compressed Ed25519 point decompression check for Solana PDA off-curve verification. */
function isOnEd25519Curve(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  let raw = 0n;
  for (let i = 31; i >= 0; i--) {
    raw = (raw << 8n) | BigInt(bytes[i]);
  }
  const sign = Number((raw >> 255n) & 1n);
  const y = raw & ((1n << 255n) - 1n);
  if (y >= ED25519_P) return false;
  const y2 = (y * y) % ED25519_P;
  const u = modField(y2 - 1n);
  const v = modField(ED25519_D * y2 + 1n);
  const v3 = (((v * v) % ED25519_P) * v) % ED25519_P;
  const v7 = (((v3 * v3) % ED25519_P) * v) % ED25519_P;
  const uv7 = (u * v7) % ED25519_P;
  let x = (((u * v3) % ED25519_P) * modPowField(uv7, (ED25519_P - 5n) / 8n)) % ED25519_P;
  const vx2 = (v * ((x * x) % ED25519_P)) % ED25519_P;
  if (vx2 !== u) {
    if (vx2 === modField(-u)) {
      x = (x * ED25519_SQRT_M1) % ED25519_P;
    } else {
      return false;
    }
  }
  if (x === 0n && sign === 1) return false;
  return true;
}

/** Deterministic offline Solana PDA derivation (`find_program_address`) for `stamped_protocol`. */
export function findStp1ProgramAddress(
  seeds: readonly Uint8Array[],
  programId: string = STAMPED_PROTOCOL_PROGRAM_ID
): { address: string; bump: number } {
  const progBytes = decodePubkey32(programId, 'program');
  for (let bump = 255; bump >= 0; bump--) {
    const hash = createHash('sha256');
    for (const seed of seeds) {
      if (seed.length > 32) throw new Error('pda_seed_too_long');
      hash.update(seed);
    }
    hash.update(Uint8Array.of(bump));
    hash.update(progBytes);
    hash.update(PDA_MARKER);
    const candidate = new Uint8Array(hash.digest());
    if (!isOnEd25519Curve(candidate)) {
      return { address: bs58.encode(candidate), bump };
    }
  }
  throw new Error('unable_to_find_stp1_pda');
}

export function deriveStp1RegistryPda(programId: string = STAMPED_PROTOCOL_PROGRAM_ID): { address: string; bump: number } {
  return findStp1ProgramAddress([STP1_REGISTRY_SEED], programId);
}

export function deriveStp1StampPda(stampId: string, programId: string = STAMPED_PROTOCOL_PROGRAM_ID): { address: string; bump: number } {
  if (!/^[0-9A-Za-z]{8}$/.test(stampId)) throw new Error('invalid_stamp_id');
  return findStp1ProgramAddress([STP1_STAMP_SEED, new TextEncoder().encode(stampId)], programId);
}

export function deriveStp1MerkleBatchPda(
  batchId: bigint | number,
  programId: string = STAMPED_PROTOCOL_PROGRAM_ID
): { address: string; bump: number } {
  const batchIdBig = typeof batchId === 'number'
    ? (Number.isSafeInteger(batchId) ? BigInt(batchId) : -1n)
    : batchId;
  if (batchIdBig < 0n || batchIdBig > 0xffff_ffff_ffff_ffffn) throw new Error('invalid_batch_id');
  const batchIdBytes = new Uint8Array(8);
  new DataView(batchIdBytes.buffer).setBigUint64(0, batchIdBig, true);
  return findStp1ProgramAddress([STP1_BATCH_SEED, batchIdBytes], programId);
}

export interface Stp1InstructionAccountMeta {
  pubkey: string;
  address: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface EncodedStp1Instruction {
  programId: string;
  programAddress: string;
  accounts: Stp1InstructionAccountMeta[];
  data: Uint8Array;
}

export interface EncodedAnchorMerkleBatchInstruction extends EncodedStp1Instruction {
  registryPda: string;
  registryBump: number;
  batchPda: string;
  batchBump: number;
}

export interface EncodedMintAtomicStampInstruction extends EncodedStp1Instruction {
  registryPda: string;
  registryBump: number;
  stampPda: string;
  stampBump: number;
}

function makeAccountMeta(pubkey: string, isSigner: boolean, isWritable: boolean): Stp1InstructionAccountMeta {
  return { pubkey, address: pubkey, isSigner, isWritable };
}

/**
 * Builds the full deterministic `AnchorMerkleBatch` (Ix `2`) Solana L1 instruction
 * against `STAMPED_PROTOCOL_PROGRAM_ID`, deriving `registry_pda` and `batch_pda` offline.
 *
 * Accounts order matching `programs/stamped_protocol/src/lib.rs`:
 *   [0] payer (signer, writable)
 *   [1] issuer / authority (signer, readonly)
 *   [2] registry_pda (readonly)
 *   [3] batch_pda (writable)
 *   [4] system_program (readonly)
 */
export function encodeAnchorMerkleBatchInstruction(params: {
  batchId: bigint | number;
  merkleRootHex: string;
  leafCount: number;
  authority: string;
  payer: string;
  programId?: string;
}): EncodedAnchorMerkleBatchInstruction {
  const programId = params.programId ?? STAMPED_PROTOCOL_PROGRAM_ID;
  decodePubkey32(params.payer, 'payer');
  decodePubkey32(params.authority, 'authority');
  const data = encodeAnchorMerkleBatchIxData({
    batchId: params.batchId,
    merkleRootHex: params.merkleRootHex,
    leafCount: params.leafCount,
  });
  const registry = deriveStp1RegistryPda(programId);
  const batch = deriveStp1MerkleBatchPda(params.batchId, programId);
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.payer, true, true),
      makeAccountMeta(params.authority, true, false),
      makeAccountMeta(registry.address, false, false),
      makeAccountMeta(batch.address, false, true),
      makeAccountMeta(SYSTEM_PROGRAM_ID, false, false),
    ],
    data,
    registryPda: registry.address,
    registryBump: registry.bump,
    batchPda: batch.address,
    batchBump: batch.bump,
  };
}

/**
 * Builds the full deterministic `MintAtomicStamp` (Ix `1`) Solana L1 instruction
 * against `STAMPED_PROTOCOL_PROGRAM_ID`, deriving `registry_pda` and `stamp_pda` offline.
 */
export function encodeMintAtomicStampInstruction(params: {
  partnerId: number;
  cardGenomeV1: Uint8Array;
  payer: string;
  authority: string;
  callerWallet: string;
  treasury: string;
  programId?: string;
}): EncodedMintAtomicStampInstruction {
  const programId = params.programId ?? STAMPED_PROTOCOL_PROGRAM_ID;
  decodePubkey32(params.payer, 'payer');
  decodePubkey32(params.authority, 'authority');
  decodePubkey32(params.callerWallet, 'caller_wallet');
  decodePubkey32(params.treasury, 'treasury');
  const data = encodeMintAtomicStampIxData({
    partnerId: params.partnerId,
    cardGenomeV1: params.cardGenomeV1,
  });
  const decodedGenome = decodeCardGenomeV1(params.cardGenomeV1);
  if (!decodedGenome) throw new Error('invalid_card_genome');
  const registry = deriveStp1RegistryPda(programId);
  const stamp = deriveStp1StampPda(decodedGenome.stampId, programId);
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.payer, true, true),
      makeAccountMeta(params.authority, true, false),
      makeAccountMeta(params.callerWallet, true, false),
      makeAccountMeta(registry.address, false, true),
      makeAccountMeta(stamp.address, false, true),
      makeAccountMeta(params.treasury, false, true),
      makeAccountMeta(SYSTEM_PROGRAM_ID, false, false),
    ],
    data,
    registryPda: registry.address,
    registryBump: registry.bump,
    stampPda: stamp.address,
    stampBump: stamp.bump,
  };
}

/** Instruction 3 (34 bytes): tag(1) | new_status(u8: 1..=4) | exit_tx_sig_sha256(32) */
export function encodeUpdateHolderStatusIxData(params: {
  newStatus: Stp1HolderStatusCode;
  exitTxSigSha256Hex: string | null;
}): Uint8Array {
  if (params.newStatus < 1 || params.newStatus > 4) throw new Error('invalid_holder_status');
  const out = new Uint8Array(34);
  out[0] = STP1_IX_TAG.UpdateHolderStatus;
  out[1] = params.newStatus;
  if (params.exitTxSigSha256Hex) {
    out.set(decodeHex32(params.exitTxSigSha256Hex, 'exit_tx_sig_sha256'), 2);
  }
  return out;
}

/** Decodes an on-chain 276-byte `StampRecordV1` PDA account straight from Solana RPC bytes. */
export function decodeStampRecordV1Account(bytes: Uint8Array): DecodedStampRecordV1 | null {
  if (!(bytes instanceof Uint8Array) || bytes.length < STP1_STAMP_RECORD_LEN) return null;
  if (!bytesEqual(bytes.subarray(0, 8), STP1_STAMP_DISCRIMINATOR)) return null;
  const genome = decodeCardGenomeV1(bytes.subarray(8, 176));
  if (!genome) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const recordedSlot = view.getBigUint64(176, true);
  const recordedTimestamp = view.getBigInt64(184, true);
  const callerSigner = bs58.encode(bytes.subarray(192, 224));
  const partnerId = view.getUint16(224, true);
  const statusRaw = bytes[226];
  if (statusRaw < 1 || statusRaw > 4) return null;
  const bump = bytes[227];
  const holderUpdatedSlot = view.getBigUint64(228, true);
  const exitSlice = bytes.subarray(236, 268);
  const exitTxSigSha256Hex = exitSlice.some((b) => b !== 0) ? Buffer.from(exitSlice).toString('hex') : null;
  return {
    genome,
    recordedSlot,
    recordedTimestamp,
    callerSigner,
    partnerId,
    holderStatus: statusRaw as Stp1HolderStatusCode,
    bump,
    holderUpdatedSlot,
    exitTxSigSha256Hex,
  };
}

/** Decodes an on-chain 97-byte `MerkleBatchV1` PDA account from Solana RPC bytes. */
export function decodeMerkleBatchV1Account(bytes: Uint8Array): DecodedMerkleBatchV1 | null {
  if (!(bytes instanceof Uint8Array) || bytes.length < STP1_MERKLE_BATCH_LEN) return null;
  if (!bytesEqual(bytes.subarray(0, 8), STP1_BATCH_DISCRIMINATOR)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    batchId: view.getBigUint64(8, true),
    merkleRootHex: Buffer.from(bytes.subarray(16, 48)).toString('hex'),
    leafCount: view.getUint32(48, true),
    anchoredSlot: view.getBigUint64(52, true),
    anchoredTimestamp: view.getBigInt64(60, true),
    bump: bytes[96],
  };
}

/**
 * Pre-flight byte & compute-budget validator for Solana Transaction v1 (`SIMD-0296`/`0385`)
 * atomic Swap + `MintAtomicStamp` bundles. Explicitly checks `computeUnitLimit > 0` because
 * Transaction v1 resolves an omitted `computeUnitLimit` to `0`!
 */
export function estimateTxV1AtomicBudget(input: {
  swapIxBytes: number;
  accountCount: number;
  signerCount?: number;
  includeZkProofBytes?: number;
  includeLightProofBytes?: number;
  computeUnitLimit?: number;
}): TxV1AtomicBudgetEstimate {
  const warnings: string[] = [];
  const signers = Math.max(1, input.signerCount ?? 2);
  const headerAndConfigBytes = 48; // 0x81 version + V1TransactionConfig + blockhash
  const accountKeysBytes = input.accountCount * 32;
  const stampIxBytes = 171 + (input.includeZkProofBytes ?? 0) + (input.includeLightProofBytes ?? 0) + 12;
  const swapBytes = Math.max(0, input.swapIxBytes) + 12;
  const trailingSigBytes = signers * 64;
  const estimatedBytes = headerAndConfigBytes + accountKeysBytes + swapBytes + stampIxBytes + trailingSigBytes;
  const headroomBytes = SOLANA_TX_V1_MAX_BYTES - estimatedBytes;
  const computeUnitLimitValid = typeof input.computeUnitLimit === 'number' && input.computeUnitLimit >= 50_000;

  if (!computeUnitLimitValid) {
    warnings.push('Solana Transaction v1 defaults omitted computeUnitLimit to 0 — set explicit computeUnitLimit >= 50,000.');
  }
  if (input.accountCount > SOLANA_TX_V1_MAX_ACCOUNTS) {
    warnings.push(`Account count (${input.accountCount}) exceeds Transaction v1 inline limit (${SOLANA_TX_V1_MAX_ACCOUNTS}).`);
  }
  if (estimatedBytes > SOLANA_TX_V1_MAX_BYTES) {
    warnings.push(`Estimated v1 transaction size (${estimatedBytes} B) exceeds 4,096-byte ceiling.`);
  }

  return {
    fits: estimatedBytes <= SOLANA_TX_V1_MAX_BYTES && input.accountCount <= SOLANA_TX_V1_MAX_ACCOUNTS && computeUnitLimitValid,
    estimatedBytes,
    headroomBytes,
    accountCount: input.accountCount,
    computeUnitLimitValid,
    warnings,
  };
}
