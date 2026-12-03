import { createHash } from 'node:crypto';
import bs58 from 'bs58';
import {
  CARD_GENOME_V1_BYTES,
  decodeCardGenomeV1,
  type DecodedCardGenomeV1,
} from './index.js';

/**
 * Solana Transaction v1 (`SIMD-0296` / `SIMD-0385`) Instruction & Account Codecs
 * for `programs/stamped_protocol` (STP-1) and `programs/stamped_gifts` (Gift-a-Stamp V2).
 *
 * Byte-for-byte compatible with `programs/stamped_protocol/src/lib.rs` and
 * `programs/stamped_gifts/src/lib.rs`.
 */

/** Real Ed25519 Program ID for `stamped_protocol` (`programs/stamped_protocol/src/lib.rs` `ID`). */
export const STAMPED_PROTOCOL_PROGRAM_ID = '4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8' as const;
export const STAMPED_PROTOCOL_PROGRAM_ID_BYTES = Uint8Array.from([
  0x30, 0x31, 0x63, 0x35, 0x92, 0x74, 0x62, 0x1a,
  0xdd, 0x76, 0x11, 0x09, 0xd1, 0x6b, 0x8f, 0xeb,
  0xb4, 0x43, 0xf2, 0xc2, 0x5b, 0xfc, 0x6c, 0x35,
  0xca, 0x31, 0x59, 0xda, 0x67, 0x75, 0xf0, 0x87,
]);

/** Real Ed25519 Program ID for `stamped_gifts` (`programs/stamped_gifts/src/lib.rs` `ID`). */
export const STAMPED_GIFTS_PROGRAM_ID = '8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j' as const;
export const STAMPED_GIFTS_PROGRAM_ID_BYTES = Uint8Array.from([
  0x6c, 0xb6, 0xb9, 0xcd, 0x22, 0x02, 0xe7, 0x2a,
  0x37, 0xc9, 0x40, 0x4d, 0x55, 0xc7, 0x33, 0xa5,
  0x87, 0x79, 0x73, 0xa2, 0x75, 0x43, 0xc4, 0xc8,
  0x88, 0xb4, 0xd7, 0x32, 0x32, 0x9b, 0xc7, 0x5a,
]);

export const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111' as const;
export const SPL_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA' as const;
export const TOKEN_2022_PROGRAM_ID = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb' as const;
export const ASSOCIATED_TOKEN_PROGRAM_ID = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL' as const;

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
  UpdateRegistry: 4,
} as const;

export const STP1_HOLDER_STATUS = {
  HoldingConviction: 1,
  Shield2xTrimmed: 2,
  ExitedBeforeHorizon: 3,
  ClosedAfterHorizon: 4,
} as const;

export type Stp1HolderStatusCode = (typeof STP1_HOLDER_STATUS)[keyof typeof STP1_HOLDER_STATUS];

export const GIFT_PDA_SEED = new TextEncoder().encode('sf-gift-v1');
export const GIFT_DISCRIMINATOR = new TextEncoder().encode('SFGIFT01');
export const GIFT_ESCROW_V1_LEN = 140;
export const GIFT_ESCROW_LEN = 180;
export const GIFT_DEFAULT_EXPIRY_SLOTS = 6_480_000n;

export const STAMPED_GIFTS_IX_TAG = {
  InitGift: 0,
  ClaimGift: 1,
  ReleaseForCancel: 2,
  ExpireClawback: 3,
} as const;

export interface DecodedStp1Registry {
  admin: string;
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
  totalStamps: bigint;
  bump: number;
}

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

export interface DecodedGiftEscrow {
  version: number;
  status: number;
  decimals: number;
  bump: number;
  giftIdHex: string;
  authority: string;
  mint: string;
  sponsor: string;
  expectedAmount: bigint;
  createdSlot: bigint;
  sender: string;
  expiresAtSlot: bigint;
}

export interface TxV1AtomicBudgetEstimate {
  fits: boolean;
  estimatedBytes: number;
  headroomBytes: number;
  accountCount: number;
  computeUnitLimitValid: boolean;
  warnings: string[];
}

const ZERO_PUBKEY_32 = new Uint8Array(32);

function decodePubkey32(b58: string, label: string, rejectAllZero = false): Uint8Array {
  const bytes = bs58.decode(b58);
  if (bytes.length !== 32) throw new Error(`invalid_${label}_pubkey`);
  if (rejectAllZero && bytesEqual(bytes, ZERO_PUBKEY_32)) {
    throw new Error(`zero_${label}_pubkey`);
  }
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

function assertU64(v: bigint, label: string, allowZero = true): void {
  const min = allowZero ? 0n : 1n;
  if (v < min || v > 0xffff_ffff_ffff_ffffn) {
    throw new Error(`invalid_${label}`);
  }
}

/** Instruction 0 (73 bytes): tag(1) | authorized_issuer(32) | treasury(32) | b2b_fee_lamports(u64 LE) */
export function encodeInitializeRegistryIxData(params: {
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
}): Uint8Array {
  assertU64(params.b2bFeeLamports, 'b2b_fee');
  const out = new Uint8Array(73);
  const view = new DataView(out.buffer);
  out[0] = STP1_IX_TAG.InitializeRegistry;
  out.set(decodePubkey32(params.authorizedIssuer, 'issuer', true), 1);
  out.set(decodePubkey32(params.treasury, 'treasury', true), 33);
  view.setBigUint64(65, params.b2bFeeLamports, true);
  return out;
}

/** Instruction 4 (105 bytes): tag(1) | new_admin(32) | authorized_issuer(32) | treasury(32) | b2b_fee_lamports(u64 LE) */
export function encodeUpdateRegistryIxData(params: {
  newAdmin: string;
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
}): Uint8Array {
  assertU64(params.b2bFeeLamports, 'b2b_fee');
  const out = new Uint8Array(105);
  const view = new DataView(out.buffer);
  out[0] = STP1_IX_TAG.UpdateRegistry;
  out.set(decodePubkey32(params.newAdmin, 'new_admin', true), 1);
  out.set(decodePubkey32(params.authorizedIssuer, 'issuer', true), 33);
  out.set(decodePubkey32(params.treasury, 'treasury', true), 65);
  view.setBigUint64(97, params.b2bFeeLamports, true);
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
  assertU64(batchIdBig, 'batch_id');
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

/** Deterministic offline Solana PDA derivation (`find_program_address`). */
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
  assertU64(batchIdBig, 'batch_id');
  const batchIdBytes = new Uint8Array(8);
  new DataView(batchIdBytes.buffer).setBigUint64(0, batchIdBig, true);
  return findStp1ProgramAddress([STP1_BATCH_SEED, batchIdBytes], programId);
}

export function deriveAssociatedTokenPda(
  owner: string,
  mint: string,
  tokenProgram: string = SPL_TOKEN_PROGRAM_ID
): { address: string; bump: number } {
  return findStp1ProgramAddress(
    [
      decodePubkey32(owner, 'owner'),
      decodePubkey32(tokenProgram, 'token_program'),
      decodePubkey32(mint, 'mint'),
    ],
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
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

export interface EncodedRegistryInstruction extends EncodedStp1Instruction {
  registryPda: string;
  registryBump: number;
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

export interface EncodedUpdateHolderStatusInstruction extends EncodedStp1Instruction {
  registryPda: string;
  registryBump: number;
  stampPda: string;
  stampBump: number;
}

function makeAccountMeta(pubkey: string, isSigner: boolean, isWritable: boolean): Stp1InstructionAccountMeta {
  return { pubkey, address: pubkey, isSigner, isWritable };
}

export function encodeInitializeRegistryInstruction(params: {
  admin: string;
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
  programId?: string;
}): EncodedRegistryInstruction {
  const programId = params.programId ?? STAMPED_PROTOCOL_PROGRAM_ID;
  decodePubkey32(params.admin, 'admin', true);
  const data = encodeInitializeRegistryIxData({
    authorizedIssuer: params.authorizedIssuer,
    treasury: params.treasury,
    b2bFeeLamports: params.b2bFeeLamports,
  });
  const registry = deriveStp1RegistryPda(programId);
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.admin, true, true),
      makeAccountMeta(registry.address, false, true),
      makeAccountMeta(SYSTEM_PROGRAM_ID, false, false),
    ],
    data,
    registryPda: registry.address,
    registryBump: registry.bump,
  };
}

export function encodeUpdateRegistryInstruction(params: {
  admin: string;
  newAdmin: string;
  authorizedIssuer: string;
  treasury: string;
  b2bFeeLamports: bigint;
  programId?: string;
}): EncodedRegistryInstruction {
  const programId = params.programId ?? STAMPED_PROTOCOL_PROGRAM_ID;
  decodePubkey32(params.admin, 'admin', true);
  const data = encodeUpdateRegistryIxData({
    newAdmin: params.newAdmin,
    authorizedIssuer: params.authorizedIssuer,
    treasury: params.treasury,
    b2bFeeLamports: params.b2bFeeLamports,
  });
  const registry = deriveStp1RegistryPda(programId);
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.admin, true, false),
      makeAccountMeta(registry.address, false, true),
    ],
    data,
    registryPda: registry.address,
    registryBump: registry.bump,
  };
}

/**
 * Builds the full deterministic `AnchorMerkleBatch` (Ix `2`) Solana L1 instruction
 * against `STAMPED_PROTOCOL_PROGRAM_ID`, deriving `registry_pda` and `batch_pda` offline.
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

export function encodeUpdateHolderStatusInstruction(params: {
  stampId: string;
  authority: string;
  newStatus: Stp1HolderStatusCode;
  exitTxSigSha256Hex: string | null;
  programId?: string;
}): EncodedUpdateHolderStatusInstruction {
  const programId = params.programId ?? STAMPED_PROTOCOL_PROGRAM_ID;
  decodePubkey32(params.authority, 'authority');
  const data = encodeUpdateHolderStatusIxData({
    newStatus: params.newStatus,
    exitTxSigSha256Hex: params.exitTxSigSha256Hex,
  });
  const registry = deriveStp1RegistryPda(programId);
  const stamp = deriveStp1StampPda(params.stampId, programId);
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.authority, true, false),
      makeAccountMeta(registry.address, false, false),
      makeAccountMeta(stamp.address, false, true),
    ],
    data,
    registryPda: registry.address,
    registryBump: registry.bump,
    stampPda: stamp.address,
    stampBump: stamp.bump,
  };
}

/** Decodes an on-chain 121-byte `Registry` PDA account from Solana RPC bytes. */
export function decodeStp1RegistryAccount(bytes: Uint8Array): DecodedStp1Registry | null {
  if (!(bytes instanceof Uint8Array) || bytes.length < STP1_REGISTRY_LEN) return null;
  if (!bytesEqual(bytes.subarray(0, 8), STP1_REGISTRY_DISCRIMINATOR)) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    admin: bs58.encode(bytes.subarray(8, 40)),
    authorizedIssuer: bs58.encode(bytes.subarray(40, 72)),
    treasury: bs58.encode(bytes.subarray(72, 104)),
    b2bFeeLamports: view.getBigUint64(104, true),
    totalStamps: view.getBigUint64(112, true),
    bump: bytes[120],
  };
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

// ---- Gift-a-Stamp V2 (`programs/stamped_gifts`) Instruction & Account Codecs ----

/** Deterministic 16-byte PDA seed derived from a Base62 gift claim ID (or raw 16-byte seed). */
export function giftIdToSeed16(giftId: string | Uint8Array): Uint8Array {
  if (giftId instanceof Uint8Array) {
    if (giftId.length !== 16) throw new Error('invalid_gift_id_seed_length');
    return new Uint8Array(giftId);
  }
  if (typeof giftId !== 'string' || giftId.length === 0) throw new Error('invalid_gift_id');
  return new Uint8Array(createHash('sha256').update(`sf-gift-id:${giftId}`).digest().subarray(0, 16));
}

export function deriveGiftEscrowPda(
  giftId: string | Uint8Array,
  programId: string = STAMPED_GIFTS_PROGRAM_ID
): { address: string; bump: number; giftIdBytes: Uint8Array } {
  const giftIdBytes = giftIdToSeed16(giftId);
  const pda = findStp1ProgramAddress([GIFT_PDA_SEED, giftIdBytes], programId);
  return { ...pda, giftIdBytes };
}

export function encodeInitGiftIxData(params: {
  giftId: string | Uint8Array;
  expectedAmount: bigint;
  decimals: number;
  sender?: string;
  expirySlots?: bigint;
}): Uint8Array {
  assertU64(params.expectedAmount, 'expected_amount', false);
  if (!Number.isInteger(params.decimals) || params.decimals < 0 || params.decimals > 18) {
    throw new Error('invalid_decimals');
  }
  if (params.expirySlots !== undefined && !params.sender) {
    throw new Error('sender_required_when_setting_expiry_slots');
  }
  const seed16 = giftIdToSeed16(params.giftId);
  const hasSender = params.sender !== undefined;
  const hasExpiry = params.expirySlots !== undefined;
  const len = hasExpiry ? 66 : hasSender ? 58 : 26;
  const out = new Uint8Array(len);
  const view = new DataView(out.buffer);
  out[0] = STAMPED_GIFTS_IX_TAG.InitGift;
  out.set(seed16, 1);
  view.setBigUint64(17, params.expectedAmount, true);
  out[25] = params.decimals;
  if (params.sender !== undefined) {
    out.set(decodePubkey32(params.sender, 'sender', true), 26);
  }
  if (params.expirySlots !== undefined) {
    assertU64(params.expirySlots, 'expiry_slots');
    view.setBigUint64(58, params.expirySlots, true);
  }
  return out;
}

export interface EncodedGiftEscrowInstruction extends EncodedStp1Instruction {
  giftPda: string;
  giftBump: number;
  vaultAta?: string;
}

export function encodeInitGiftInstruction(params: {
  sponsor: string;
  authority: string;
  mint: string;
  giftId: string | Uint8Array;
  expectedAmount: bigint;
  decimals: number;
  sender?: string;
  expirySlots?: bigint;
  programId?: string;
}): EncodedGiftEscrowInstruction {
  const programId = params.programId ?? STAMPED_GIFTS_PROGRAM_ID;
  decodePubkey32(params.sponsor, 'sponsor', true);
  decodePubkey32(params.authority, 'authority', true);
  decodePubkey32(params.mint, 'mint', true);
  const pda = deriveGiftEscrowPda(params.giftId, programId);
  const data = encodeInitGiftIxData({
    giftId: pda.giftIdBytes,
    expectedAmount: params.expectedAmount,
    decimals: params.decimals,
    sender: params.sender ?? (params.expirySlots !== undefined ? params.sponsor : undefined),
    expirySlots: params.expirySlots,
  });
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.sponsor, true, true),
      makeAccountMeta(params.authority, true, false),
      makeAccountMeta(pda.address, false, true),
      makeAccountMeta(params.mint, false, false),
      makeAccountMeta(SYSTEM_PROGRAM_ID, false, false),
    ],
    data,
    giftPda: pda.address,
    giftBump: pda.bump,
  };
}

function encodeSettleGiftIxData(tag: 1 | 2, giftId: string | Uint8Array, amount: bigint): Uint8Array {
  assertU64(amount, 'amount', false);
  const out = new Uint8Array(25);
  out[0] = tag;
  out.set(giftIdToSeed16(giftId), 1);
  new DataView(out.buffer).setBigUint64(17, amount, true);
  return out;
}

export function encodeClaimGiftIxData(params: { giftId: string | Uint8Array; amount: bigint }): Uint8Array {
  return encodeSettleGiftIxData(STAMPED_GIFTS_IX_TAG.ClaimGift, params.giftId, params.amount);
}

export function encodeReleaseForCancelIxData(params: { giftId: string | Uint8Array; amount: bigint }): Uint8Array {
  return encodeSettleGiftIxData(STAMPED_GIFTS_IX_TAG.ReleaseForCancel, params.giftId, params.amount);
}

export function encodeExpireClawbackIxData(params: { giftId: string | Uint8Array }): Uint8Array {
  const out = new Uint8Array(17);
  out[0] = STAMPED_GIFTS_IX_TAG.ExpireClawback;
  out.set(giftIdToSeed16(params.giftId), 1);
  return out;
}

function encodeSettleGiftInstruction(
  tag: 1 | 2,
  params: {
    sponsor: string;
    authority: string;
    destinationAta: string;
    mint: string;
    giftId: string | Uint8Array;
    amount: bigint;
    vaultAta?: string;
    tokenProgram?: string;
    mintWritable?: boolean;
    programId?: string;
  }
): EncodedGiftEscrowInstruction {
  const programId = params.programId ?? STAMPED_GIFTS_PROGRAM_ID;
  const tokenProgram = params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
  decodePubkey32(params.sponsor, 'sponsor', true);
  decodePubkey32(params.authority, 'authority', true);
  decodePubkey32(params.destinationAta, 'destination_ata', true);
  decodePubkey32(params.mint, 'mint', true);
  decodePubkey32(tokenProgram, 'token_program', true);
  const pda = deriveGiftEscrowPda(params.giftId, programId);
  const vaultAta = params.vaultAta ?? deriveAssociatedTokenPda(pda.address, params.mint, tokenProgram).address;
  decodePubkey32(vaultAta, 'vault_ata', true);
  const mintWritable = params.mintWritable ?? tokenProgram === TOKEN_2022_PROGRAM_ID;
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.sponsor, true, true),
      makeAccountMeta(params.authority, true, false),
      makeAccountMeta(pda.address, false, true),
      makeAccountMeta(vaultAta, false, true),
      makeAccountMeta(params.destinationAta, false, true),
      makeAccountMeta(params.mint, false, mintWritable),
      makeAccountMeta(tokenProgram, false, false),
    ],
    data: encodeSettleGiftIxData(tag, pda.giftIdBytes, params.amount),
    giftPda: pda.address,
    giftBump: pda.bump,
    vaultAta,
  };
}

export function encodeClaimGiftInstruction(params: {
  sponsor: string;
  authority: string;
  destinationAta: string;
  mint: string;
  giftId: string | Uint8Array;
  amount: bigint;
  vaultAta?: string;
  tokenProgram?: string;
  mintWritable?: boolean;
  programId?: string;
}): EncodedGiftEscrowInstruction {
  return encodeSettleGiftInstruction(STAMPED_GIFTS_IX_TAG.ClaimGift, params);
}

export function encodeReleaseForCancelInstruction(params: {
  sponsor: string;
  authority: string;
  destinationAta: string;
  mint: string;
  giftId: string | Uint8Array;
  amount: bigint;
  vaultAta?: string;
  tokenProgram?: string;
  mintWritable?: boolean;
  programId?: string;
}): EncodedGiftEscrowInstruction {
  return encodeSettleGiftInstruction(STAMPED_GIFTS_IX_TAG.ReleaseForCancel, params);
}

export function encodeExpireClawbackInstruction(params: {
  sponsor: string;
  sender?: string;
  senderAta?: string;
  mint: string;
  giftId: string | Uint8Array;
  vaultAta?: string;
  tokenProgram?: string;
  mintWritable?: boolean;
  programId?: string;
}): EncodedGiftEscrowInstruction {
  const programId = params.programId ?? STAMPED_GIFTS_PROGRAM_ID;
  const tokenProgram = params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
  decodePubkey32(params.sponsor, 'sponsor', true);
  decodePubkey32(params.mint, 'mint', true);
  decodePubkey32(tokenProgram, 'token_program', true);
  const senderOwner = params.sender ?? params.sponsor;
  const senderAta = params.senderAta ?? deriveAssociatedTokenPda(senderOwner, params.mint, tokenProgram).address;
  decodePubkey32(senderAta, 'sender_ata', true);
  const pda = deriveGiftEscrowPda(params.giftId, programId);
  const vaultAta = params.vaultAta ?? deriveAssociatedTokenPda(pda.address, params.mint, tokenProgram).address;
  decodePubkey32(vaultAta, 'vault_ata', true);
  const mintWritable = params.mintWritable ?? tokenProgram === TOKEN_2022_PROGRAM_ID;
  return {
    programId,
    programAddress: programId,
    accounts: [
      makeAccountMeta(params.sponsor, false, true),
      makeAccountMeta(pda.address, false, true),
      makeAccountMeta(vaultAta, false, true),
      makeAccountMeta(senderAta, false, true),
      makeAccountMeta(params.mint, false, mintWritable),
      makeAccountMeta(tokenProgram, false, false),
    ],
    data: encodeExpireClawbackIxData({ giftId: pda.giftIdBytes }),
    giftPda: pda.address,
    giftBump: pda.bump,
    vaultAta,
  };
}

/** Decodes an on-chain 180-byte (or 140-byte V1) `GiftEscrow` PDA account from Solana RPC bytes. */
export function decodeGiftEscrowAccount(bytes: Uint8Array): DecodedGiftEscrow | null {
  if (!(bytes instanceof Uint8Array) || bytes.length < GIFT_ESCROW_V1_LEN) return null;
  if (!bytesEqual(bytes.subarray(0, 8), GIFT_DISCRIMINATOR)) return null;
  const version = bytes[8];
  if (version !== 1 && version !== 2) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const sponsor = bs58.encode(bytes.subarray(92, 124));
  const createdSlot = view.getBigUint64(132, true);
  const isV2 = bytes.length >= GIFT_ESCROW_LEN && version === 2;
  return {
    version,
    status: bytes[9],
    decimals: bytes[10],
    bump: bytes[11],
    giftIdHex: Buffer.from(bytes.subarray(12, 28)).toString('hex'),
    authority: bs58.encode(bytes.subarray(28, 60)),
    mint: bs58.encode(bytes.subarray(60, 92)),
    sponsor,
    expectedAmount: view.getBigUint64(124, true),
    createdSlot,
    sender: isV2 ? bs58.encode(bytes.subarray(140, 172)) : sponsor,
    expiresAtSlot: isV2 ? view.getBigUint64(172, true) : createdSlot + GIFT_DEFAULT_EXPIRY_SLOTS,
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
