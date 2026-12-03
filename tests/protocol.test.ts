import { describe, expect, it, vi } from 'vitest';
import { createHash, createHmac } from 'node:crypto';
import nacl from 'tweetnacl';
import bs58 from 'bs58';
import { address, getProgramDerivedAddress } from '@solana/kit';
import {
  CALL_STAMP_SCHEMA,
  CALLER_PASSPORT_SCHEMA,
  CARD_GENOME_V1_BYTES,
  GIFT_DEFAULT_EXPIRY_SLOTS,
  GIFT_DISCRIMINATOR,
  GIFT_ESCROW_LEN,
  GIFT_ESCROW_V1_LEN,
  GIFT_PDA_SEED,
  OFFICIAL_STAMPEDFI_ISSUER_KID,
  OFFICIAL_STAMPEDFI_ISSUER_PUBKEY,
  POST_ID_REGEX,
  SAS_CALLER_PASSPORT_BINARY_BYTES,
  SAS_SCHEMA,
  SGT_SCHEMA,
  SPL_TOKEN_PROGRAM_ID,
  STAMPED_GIFTS_IX_TAG,
  STAMPED_GIFTS_PROGRAM_ID,
  STAMPED_GIFTS_PROGRAM_ID_BYTES,
  STAMPED_PROTOCOL_PROGRAM_ID,
  STAMPED_PROTOCOL_PROGRAM_ID_BYTES,
  STP1_BATCH_DISCRIMINATOR,
  STP1_BATCH_SEED,
  STP1_HOLDER_STATUS,
  STP1_IX_TAG,
  STP1_MERKLE_BATCH_LEN,
  STP1_REGISTRY_DISCRIMINATOR,
  STP1_REGISTRY_LEN,
  STP1_REGISTRY_SEED,
  STP1_STAMP_DISCRIMINATOR,
  STP1_STAMP_RECORD_LEN,
  STP1_STAMP_SEED,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  attestationDigest,
  computeKeyedPixelDnaHmac,
  computePixelDnaTagHex,
  computeStampScore,
  decodeCardGenomeV1,
  decodeGiftEscrowAccount,
  decodeMerkleBatchV1Account,
  decodeSasCallerPassportV1,
  decodeStampRecordV1Account,
  decodeStp1RegistryAccount,
  deriveAssociatedTokenPda,
  deriveGiftEscrowPda,
  deriveStp1MerkleBatchPda,
  deriveStp1RegistryPda,
  deriveStp1StampPda,
  encodeAnchorMerkleBatchInstruction,
  encodeAnchorMerkleBatchIxData,
  encodeCardGenomeV1,
  encodeClaimGiftInstruction,
  encodeClaimGiftIxData,
  encodeExpireClawbackInstruction,
  encodeExpireClawbackIxData,
  encodeInitGiftInstruction,
  encodeInitGiftIxData,
  encodeInitializeRegistryIxData,
  encodeMintAtomicStampInstruction,
  encodeMintAtomicStampIxData,
  encodeReleaseForCancelInstruction,
  encodeSasCallerPassportV1,
  encodeUpdateHolderStatusIxData,
  encodeUpdateRegistryInstruction,
  encodeUpdateRegistryIxData,
  estimateTxV1AtomicBudget,
  giftIdToSeed16,
  guardSolanaBlinkUrl,
  sha256Hex,
  signCallStamp,
  signCallerPassport,
  signSafetyAttestation,
  signSgtReceipt,
  signTierReceipt,
  verifySafetyAttestationDigest,
  verifySignedCallStamp,
  verifySignedCallerPassport,
  verifySignedSafetyAttestation,
  verifySignedSgtReceipt,
  verifySignedTierReceipt,
  type SafetyAttestation,
} from '../packages/sas-verifier/src/index.js';
import {
  computeDHashHex,
  embedPixelDna,
  extractPixelDna,
  hammingDistanceHex,
  packPixelDnaBytes,
  unpackPixelDnaBytes,
} from '../packages/pixel-dna/src/index.js';
import { computeStampShieldAuto2x, createStampedMcpServer, createStampedMcpTools } from '../packages/stampedfi-mcp/src/index.js';

const SEED_HEX = '33'.repeat(32);
const KP = nacl.sign.keyPair.fromSeed(Buffer.from(SEED_HEX, 'hex'));
const ISSUER_PUBKEY = bs58.encode(KP.publicKey);
const BONK_MINT = 'DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263';
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const FIXED_NOW = Date.parse('2026-11-20T12:00:00.000Z');

function sampleAttestation(level: SafetyAttestation['level'] = 'ok', expiresAt = '2026-11-20T12:15:00.000Z'): SafetyAttestation {
  const flagIds = level === 'blocked' ? ['honeypot_no_sell_route', 'permanent_delegate'] : [];
  const tradeAllowed = level === 'ok' || level === 'caution' || level === 'risky';
  const quickBuyAllowed = level === 'ok' || level === 'caution';
  return {
    schema: SAS_SCHEMA,
    mint: BONK_MINT,
    level,
    tradeAllowed,
    quickBuyAllowed,
    coverageBps: 10_000,
    flagIds,
    dangerCount: flagIds.length,
    warnCount: 0,
    summary: level === 'ok' ? 'Clean liquidity & authorities renounced.' : 'Blocked honeypot.',
    attestedAt: '2026-11-20T12:00:00.000Z',
    expiresAt,
    digestHex: attestationDigest({
      schema: SAS_SCHEMA,
      mint: BONK_MINT,
      level,
      coverageBps: 10_000,
      flagIds,
      expiresAt,
    }),
  };
}

describe('@stampedfi/sas-verifier', () => {
  it('pins OFFICIAL_STAMPEDFI_ISSUER_PUBKEY by default, requires expiresAt, binds kid, and enforces TTL', () => {
    expect(OFFICIAL_STAMPEDFI_ISSUER_PUBKEY).toBe('C9bgkGvbz5MW9DJNZ4JFiPaexCmQJoeBrVwjneCF5avc');
    expect(OFFICIAL_STAMPEDFI_ISSUER_KID).toBe('sf-ed25519-2026-q4');

    const unsigned = sampleAttestation('ok');
    const signed = signSafetyAttestation(unsigned, SEED_HEX, 'sf-ed25519-2026-q4');

    // Default call fails closed against non-official ephemeral issuer unless allowCustomIssuer or expectedIssuerPubkey is passed
    expect(verifySignedSafetyAttestation(signed, { nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedSafetyAttestation(signed, { allowCustomIssuer: true, nowMs: FIXED_NOW })).toBe(true);

    const t0 = performance.now();
    const ok = verifySignedSafetyAttestation(signed, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW });
    const elapsedMs = performance.now() - t0;

    expect(ok).toBe(true);
    expect(elapsedMs).toBeLessThan(15);
    expect(verifySignedSafetyAttestation({ ...signed, summary: 'Tampered summary' }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);
    // Mutating kid invalidates Ed25519 signature
    expect(verifySignedSafetyAttestation({ ...signed, kid: 'tampered-kid' }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedSafetyAttestation(signed, { expectedIssuerPubkey: '11111111111111111111111111111111', nowMs: FIXED_NOW })).toBe(false);
    // Reject once expired past clock skew
    expect(verifySignedSafetyAttestation(signed, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: Date.parse('2026-11-20T12:20:00.000Z') })).toBe(false);

    // Reject SafetyAttestation missing expiresAt
    const missingExpiry = { ...unsigned } as Partial<SafetyAttestation>;
    delete missingExpiry.expiresAt;
    expect(verifySafetyAttestationDigest(missingExpiry as SafetyAttestation)).toBe(false);
  });

  it('strictly enforces canonical stamped-sas-v1 schema pinning', () => {
    const base = sampleAttestation('caution');
    const wrongSchema = {
      ...base,
      schema: 'unknown-sas-v0' as unknown as SafetyAttestation['schema'],
    };
    expect(verifySafetyAttestationDigest(wrongSchema)).toBe(false);
  });

  it('signs, verifies, binds kid, pins default issuer, and enforces expiry on stamped-tier-v1 and stamped-sgt-v1 receipts', () => {
    const commitmentHex = createHash('sha256').update('nonce:wallet:mint').digest('hex');
    const issuedAt = '2026-11-20T12:00:00.000Z';
    const expiresAt = '2026-11-20T13:00:00.000Z';

    const signedTier = signTierReceipt(
      { mint: BONK_MINT, tier: 'Whale', seekerHumanVerified: true, commitmentHex, issuedAt, expiresAt },
      SEED_HEX
    );
    expect(verifySignedTierReceipt(signedTier, { nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedTierReceipt(signedTier, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(true);
    expect(verifySignedTierReceipt({ ...signedTier, kid: 'other-kid' }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedTierReceipt(signedTier, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: Date.parse('2026-11-20T14:00:00.000Z') })).toBe(false);

    const signedSgt = signSgtReceipt(
      { walletCommitmentHex: commitmentHex, sgtMint: BONK_MINT, skrDomain: 'abigail.skr', verifiedAt: issuedAt, expiresAt },
      SEED_HEX
    );
    expect(verifySignedSgtReceipt(signedSgt, { nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedSgtReceipt(signedSgt, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(true);
    expect(verifySignedSgtReceipt({ ...signedSgt, kid: 'other-kid' }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedSgtReceipt(signedSgt, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: Date.parse('2026-11-20T14:00:00.000Z') })).toBe(false);
  });

  it('signs & verifies stamped-call-v1 conviction proofs and round-trips 168-byte Solana v1 CardGenomeV1', () => {
    const signed = signCallStamp(
      {
        schema: CALL_STAMP_SCHEMA,
        stampId: 'k9X2mP4q',
        postId: '550e8400-e29b-41d4-a716-446655440000',
        kind: 'buy_call',
        mint: BONK_MINT,
        symbol: 'BONK',
        creatorHandle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-commitment-1'),
        txSignature: '5'.repeat(88),
        slot: 451_892_104,
        entryPriceUsd: 0.00002415,
        supplyAtPost: 74_900_000_000_000,
        entryMcapUsd: 1_808_835_000,
        holderTier: 'Whale',
        thesisSha256: sha256Hex('Seeker cultural liquidity anchor; Stamp Shield 2x armed.'),
        artPhashHex: 'a1b2c3d4e5f60718',
        horizonDays: 7,
        issuedAt: '2026-11-20T12:00:00.000Z',
      },
      SEED_HEX,
      'sf-ed25519-2026-q4'
    );

    expect(verifySignedCallStamp(signed)).toBe(false);
    expect(verifySignedCallStamp(signed, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(true);
    expect(verifySignedCallStamp(signed, { allowCustomIssuer: true })).toBe(true);
    expect(verifySignedCallStamp({ ...signed, entryMcapUsd: 120_000 }, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(false);

    const genome = encodeCardGenomeV1(signed);
    expect(genome.length).toBe(CARD_GENOME_V1_BYTES);
    const decoded = decodeCardGenomeV1(genome);
    expect(decoded).not.toBeNull();
    expect(decoded?.stampId).toBe('k9X2mP4q');
    expect(decoded?.mint).toBe(BONK_MINT);
    expect(decoded?.symbol).toBe('BONK');
    expect(decoded?.holderTier).toBe('Whale');
    expect(decoded?.slot).toBe(451_892_104);
    expect(decoded?.artPhashHex).toBe('a1b2c3d4e5f60718');
    expect(computePixelDnaTagHex(signed)).toMatch(/^[0-9a-f]{12}$/);
  });

  it('verifies Earned Slabs (slab:...), Trade Receipts (trade:...), Zero-Dox txSignature omission, and stampId-keyed Pixel-DNA HMAC parity', async () => {
    const slabStamp = signCallStamp(
      {
        schema: CALL_STAMP_SCHEMA,
        stampId: 'Sl4b9Q2w',
        postId: 'slab:bonk_2026_q4_0001',
        kind: 'position',
        mint: BONK_MINT,
        symbol: 'BONK',
        creatorHandle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-slab-1'),
        txSignature: '4'.repeat(88),
        slot: 451_900_001,
        entryPriceUsd: 0.000031,
        supplyAtPost: 74_900_000_000_000,
        entryMcapUsd: 2_180_000_000,
        holderTier: 'Shark',
        thesisSha256: sha256Hex('Earned Verified Buyer Foil Slab'),
        artPhashHex: '1122334455667788',
        horizonDays: 30,
        issuedAt: '2026-12-02T12:00:00.000Z',
      },
      SEED_HEX
    );
    expect(POST_ID_REGEX.test(slabStamp.postId)).toBe(true);
    expect(verifySignedCallStamp(slabStamp, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(true);
    expect(decodeCardGenomeV1(encodeCardGenomeV1(slabStamp))?.stampId).toBe('Sl4b9Q2w');

    // Zero-Dox standalone Trade Receipt with txSignature: null and omitted (undefined) envelope verification
    const tradeReceiptNull = signCallStamp(
      {
        schema: CALL_STAMP_SCHEMA,
        stampId: 'Tr8d3Z9p',
        postId: 'trade:jito_shield:9f8e7d6c5b4a',
        kind: 'closed_pnl',
        mint: BONK_MINT,
        symbol: 'BONK',
        creatorHandle: null,
        walletCommitmentHex: sha256Hex('wallet-zero-dox-trade'),
        txSignature: null,
        slot: null,
        entryPriceUsd: 0.000025,
        supplyAtPost: null,
        entryMcapUsd: 1_870_000_000,
        holderTier: 'Dolphin',
        thesisSha256: sha256Hex('Zero-Dox verified 2.4x exit'),
        artPhashHex: null,
        horizonDays: 1,
        issuedAt: '2026-12-02T12:05:00.000Z',
      },
      SEED_HEX
    );
    expect(verifySignedCallStamp(tradeReceiptNull, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(true);

    // Also verify when txSignature property is omitted (`undefined`) in public JSON envelope
    const omittedEnvelope = { ...tradeReceiptNull };
    delete (omittedEnvelope as { txSignature?: string | null }).txSignature;
    expect(verifySignedCallStamp(omittedEnvelope, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(true);

    // Reject invalid postId prefixes or too-short suffixes
    expect(POST_ID_REGEX.test('slab:abc')).toBe(false);
    expect(POST_ID_REGEX.test('other:123456')).toBe(false);
    expect(verifySignedCallStamp({ ...slabStamp, postId: 'other:bonk_2026_q4_0001' }, { expectedIssuerPubkey: ISSUER_PUBKEY })).toBe(false);

    // Keyed HMAC-SHA256 Pixel-DNA tag parity over stampId (`stp1-pixel-dna-v1|<stampId>|<digestHex>|<signatureBase58>`)
    const hmacSecret = 'stampedfi-pixel-dna-test-hmac-key-2026';
    const expectedHmacHex = createHmac('sha256', hmacSecret)
      .update(`stp1-pixel-dna-v1|${slabStamp.stampId}|${slabStamp.digestHex}|${slabStamp.signatureBase58}`, 'utf8')
      .digest('hex')
      .slice(0, 12);

    const tagFromStringKey = computePixelDnaTagHex(slabStamp, hmacSecret);
    const tagFromBytesKey = computeKeyedPixelDnaHmac(slabStamp, new TextEncoder().encode(hmacSecret));
    const publicFallbackTag = computePixelDnaTagHex(slabStamp);

    expect(tagFromStringKey).toBe(expectedHmacHex);
    expect(tagFromBytesKey).toBe(expectedHmacHex);
    expect(publicFallbackTag).toMatch(/^[0-9a-f]{12}$/);
    expect(tagFromStringKey).not.toBe(publicFallbackTag);

    // Cross-verify against WebCrypto SubtleCrypto HMAC-SHA256
    const webKey = await globalThis.crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(hmacSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const webMac = await globalThis.crypto.subtle.sign(
      'HMAC',
      webKey,
      new TextEncoder().encode(`stp1-pixel-dna-v1|${slabStamp.stampId}|${slabStamp.digestHex}|${slabStamp.signatureBase58}`)
    );
    const webMacHex = Buffer.from(webMac).toString('hex').slice(0, 12);
    expect(tagFromStringKey).toBe(webMacHex);
  });

  it('guards Solana Actions / Blink URLs fail-closed against missing attestations, mintless drainers, HTTP downgrade, and honeypots', () => {
    const unsigned = sampleAttestation('ok');
    const okSigned = signSafetyAttestation(unsigned, SEED_HEX);
    const blockedSigned = signSafetyAttestation(sampleAttestation('blocked'), SEED_HEX);

    // 1. Valid HTTPS Blink with matching BONK mint + signed attestation -> allowed
    expect(
      guardSolanaBlinkUrl(`solana-action:https://stampedfi.com/api/actions/stamp/${BONK_MINT}`, okSigned, {
        expectedIssuerPubkey: ISSUER_PUBKEY,
        nowMs: FIXED_NOW,
      })
    ).toMatchObject({ allowed: true, extractedMint: BONK_MINT });

    // 2. Missing attestation fails closed by default unless allowUnattestedHttps: true is explicitly passed
    expect(
      guardSolanaBlinkUrl(`solana-action:https://stampedfi.com/api/actions/stamp/${BONK_MINT}`)
    ).toMatchObject({ allowed: false });
    expect(
      guardSolanaBlinkUrl(`solana-action:https://stampedfi.com/api/actions/stamp/${BONK_MINT}`, undefined, {
        allowUnattestedHttps: true,
      })
    ).toMatchObject({ allowed: true, extractedMint: BONK_MINT });

    // 3. Opaque mintless drainer URL MUST fail closed even with a valid clean BONK attestation!
    expect(
      guardSolanaBlinkUrl('solana-action:https://drainer.example/api/claim-airdrop', okSigned, {
        expectedIssuerPubkey: ISSUER_PUBKEY,
        nowMs: FIXED_NOW,
      })
    ).toMatchObject({ allowed: false, extractedMint: null });

    // 4. Explicit target `mint` param allows mintless action URL ONLY when matching attestation.mint
    expect(
      guardSolanaBlinkUrl('solana-action:https://stampedfi.com/api/actions/quick-buy', okSigned, {
        expectedIssuerPubkey: ISSUER_PUBKEY,
        nowMs: FIXED_NOW,
        mint: BONK_MINT,
      })
    ).toMatchObject({ allowed: true, extractedMint: null });
    expect(
      guardSolanaBlinkUrl('solana-action:https://stampedfi.com/api/actions/quick-buy', okSigned, {
        expectedIssuerPubkey: ISSUER_PUBKEY,
        nowMs: FIXED_NOW,
        mint: USDC_MINT,
      })
    ).toMatchObject({ allowed: false });

    // 5. Unsigned attestation, HTTP downgrade, and blocked honeypot rejected
    expect(
      guardSolanaBlinkUrl(`solana-action:https://stampedfi.com/api/actions/stamp/${BONK_MINT}`, unsigned, {
        expectedIssuerPubkey: ISSUER_PUBKEY,
        nowMs: FIXED_NOW,
      })
    ).toMatchObject({ allowed: false });
    expect(guardSolanaBlinkUrl(`solana-action:http://evil.example/stamp/${BONK_MINT}`)).toMatchObject({
      allowed: false,
    });
    expect(
      guardSolanaBlinkUrl(
        `https://dial.to/?action=solana-action%3Ahttps%3A%2F%2Fstampedfi.com%2Fapi%2Factions%2Fstamp%2F${BONK_MINT}`,
        blockedSigned,
        { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW }
      )
    ).toMatchObject({ allowed: false });
  });
});

describe('@stampedfi/pixel-dna', () => {
  function makeSyntheticCard(w: number, h: number): Uint8Array {
    const rgba = new Uint8Array(w * h * 4);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4;
        const wave = Math.round(50 * Math.sin(x / 65) * Math.cos(y / 55));
        rgba[i] = Math.max(0, Math.min(255, Math.floor(110 + wave + (x / w) * 70)));
        rgba[i + 1] = Math.max(0, Math.min(255, Math.floor(100 - wave + (y / h) * 80)));
        rgba[i + 2] = Math.max(0, Math.min(255, Math.floor(120 + Math.round(40 * Math.cos((x - y) / 90)))));
        rgba[i + 3] = 255;
      }
    }
    return rgba;
  }

  function cropRgba(src: Uint8Array, w: number, x0: number, y0: number, cw: number, ch: number): Uint8Array {
    const out = new Uint8Array(cw * ch * 4);
    for (let y = 0; y < ch; y++) {
      const srcOff = ((y0 + y) * w + x0) * 4;
      out.set(src.subarray(srcOff, srcOff + cw * 4), y * cw * 4);
    }
    return out;
  }

  it('packs & unpacks 128-bit Pixel-DNA payload with CRC-16 protection', () => {
    const packed = packPixelDnaBytes({ stampId: 'k9X2mP4q', sigTagHex: 'deadbeefcafe' });
    expect(packed.length).toBe(16);
    expect(unpackPixelDnaBytes(packed)).toEqual({ stampId: 'k9X2mP4q', sigTagHex: 'deadbeefcafe' });
    packed[5] ^= 0x04;
    expect(unpackPixelDnaBytes(packed)).toBeNull();
  });

  it('embeds invisible Pixel-DNA seal and recovers it after noise + aggressive QR-stripping unaligned crop', () => {
    const w = 1200;
    const h = 630;
    const base = makeSyntheticCard(w, h);
    const payload = { stampId: 'k9X2mP4q', sigTagHex: 'a4f90c1277eb' };
    const watermarked = embedPixelDna(base, w, h, payload);

    const direct = extractPixelDna(watermarked, w, h);
    expect(direct).not.toBeNull();
    expect(direct?.stampId).toBe('k9X2mP4q');
    expect(direct?.sigTagHex).toBe('a4f90c1277eb');

    const noisy = new Uint8Array(watermarked);
    for (let i = 0; i < noisy.length; i += 4) {
      const jitter = ((i / 4) % 7) - 3;
      noisy[i] = Math.max(0, Math.min(255, noisy[i] + jitter));
      noisy[i + 1] = Math.max(0, Math.min(255, noisy[i + 1] - jitter));
      noisy[i + 2] = Math.max(0, Math.min(255, noisy[i + 2] + jitter));
    }
    const cropped = cropRgba(noisy, w, 38, 22, 640, 340);
    const recovered = extractPixelDna(cropped, 640, 340);
    expect(recovered).not.toBeNull();
    expect(recovered?.stampId).toBe('k9X2mP4q');
    expect(recovered?.sigTagHex).toBe('a4f90c1277eb');

    expect(extractPixelDna(base, w, h)).toBeNull();

    const hBase = computeDHashHex(base, w, h);
    const hWater = computeDHashHex(watermarked, w, h);
    expect(hammingDistanceHex(hBase, hWater)).toBeLessThanOrEqual(4);

    const tampered = new Uint8Array(watermarked);
    tampered.fill(250, 0, Math.floor(tampered.length / 2));
    expect(hammingDistanceHex(hWater, computeDHashHex(tampered, w, h))).toBeGreaterThan(8);
  });
});

describe('@stampedfi/mcp & Solana L1 Codecs', () => {
  it('computes Stamp Shield plans, pins OFFICIAL_STAMPEDFI_ISSUER_PUBKEY by default, and verifies fetched proofs', async () => {
    const plan = computeStampShieldAuto2x({
      entryTokenUnits: 1_000_000_001n,
      decimals: 6,
      entryPriceUsd: 0.25,
    });
    expect(plan.sellAt2xTokenUnits).toBe('500000000');
    expect(plan.moonbagTokenUnits).toBe('500000001');
    expect(plan.targetPriceUsd).toBe(0.5);

    const signedSafety = signSafetyAttestation(
      sampleAttestation('ok', new Date(Date.now() + 15 * 60_000).toISOString()),
      SEED_HEX
    );
    const signedCall = signCallStamp(
      {
        schema: CALL_STAMP_SCHEMA,
        stampId: 'k9X2mP4q',
        postId: '550e8400-e29b-41d4-a716-446655440000',
        kind: 'buy_call',
        mint: BONK_MINT,
        symbol: 'BONK',
        creatorHandle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-commitment-1'),
        txSignature: null,
        slot: 451_892_104,
        entryPriceUsd: 0.000024,
        supplyAtPost: 74_900_000_000_000,
        entryMcapUsd: 1_800_000_000,
        holderTier: 'Shark',
        thesisSha256: sha256Hex('Thesis text'),
        artPhashHex: null,
        horizonDays: 7,
        issuedAt: new Date().toISOString(),
      },
      SEED_HEX
    );

    const mockFetch = vi.fn(async (url: string) => {
      if (String(url).includes('/api/verify/stamp/')) {
        return new Response(JSON.stringify({ stamp: signedCall, liveHolder: { status: 'holding', checkedAt: new Date().toISOString() } }), { status: 200 });
      }
      return new Response(JSON.stringify(signedSafety), { status: 200 });
    }) as unknown as typeof fetch;

    // Default MCP tools pin OFFICIAL_STAMPEDFI_ISSUER_PUBKEY and reject forged issuer keys!
    const defaultTools = createStampedMcpTools({ baseUrl: 'https://stampedfi.com', fetchImpl: mockFetch });
    expect((await defaultTools.verifyTokenSafety(BONK_MINT)).verified).toBe(false);
    expect((await defaultTools.verifyCallStamp('k9X2mP4q')).verified).toBe(false);

    // Explicit expectedIssuerPubkey verifies matching ephemeral test keypair
    const tools = createStampedMcpTools({
      baseUrl: 'https://stampedfi.com',
      expectedIssuerPubkey: ISSUER_PUBKEY,
      fetchImpl: mockFetch,
    });
    const res = await tools.verifyTokenSafety(BONK_MINT);
    expect(res.verified).toBe(true);
    expect(res.cryptographicMode).toBe('ed25519-v1');

    const callRes = await tools.verifyCallStamp('k9X2mP4q');
    expect(callRes.verified).toBe(true);
    expect(callRes.liveHolder?.status).toBe('holding');

    const mcpServer = createStampedMcpServer({ expectedIssuerPubkey: ISSUER_PUBKEY, fetchImpl: mockFetch });
    expect(mcpServer).toBeDefined();
  });

  it('encodes & decodes STP-1 (including UpdateRegistry) + stamped_gifts instructions/PDAs, validates Tx v1 budget, and verifies SAS Caller Passports', async () => {
    const signedCall = signCallStamp(
      {
        schema: CALL_STAMP_SCHEMA,
        stampId: 'k9X2mP4q',
        postId: '550e8400-e29b-41d4-a716-446655440000',
        kind: 'buy_call',
        mint: BONK_MINT,
        symbol: 'BONK',
        creatorHandle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-commitment-1'),
        txSignature: null,
        slot: 451_892_104,
        entryPriceUsd: 0.000024,
        supplyAtPost: 74_900_000_000_000,
        entryMcapUsd: 1_800_000_000,
        holderTier: 'Whale',
        thesisSha256: sha256Hex('Thesis text'),
        artPhashHex: 'a1b2c3d4e5f60718',
        horizonDays: 7,
        issuedAt: '2026-11-20T12:00:00.000Z',
      },
      SEED_HEX
    );
    const genome = encodeCardGenomeV1(signedCall);

    // 1. STP-1 instruction codecs match Pinocchio Rust sizes byte-for-byte
    const initIx = encodeInitializeRegistryIxData({ authorizedIssuer: ISSUER_PUBKEY, treasury: BONK_MINT, b2bFeeLamports: 500_000n });
    expect(initIx.length).toBe(73);
    expect(initIx[0]).toBe(STP1_IX_TAG.InitializeRegistry);

    const updateRegData = encodeUpdateRegistryIxData({
      newAdmin: USDC_MINT,
      authorizedIssuer: OFFICIAL_STAMPEDFI_ISSUER_PUBKEY,
      treasury: BONK_MINT,
      b2bFeeLamports: 750_000n,
    });
    expect(updateRegData.length).toBe(105);
    expect(updateRegData[0]).toBe(STP1_IX_TAG.UpdateRegistry);

    const updateRegIx = encodeUpdateRegistryInstruction({
      admin: ISSUER_PUBKEY,
      newAdmin: USDC_MINT,
      authorizedIssuer: OFFICIAL_STAMPEDFI_ISSUER_PUBKEY,
      treasury: BONK_MINT,
      b2bFeeLamports: 750_000n,
    });
    expect(updateRegIx.programId).toBe(STAMPED_PROTOCOL_PROGRAM_ID);
    expect(updateRegIx.accounts).toHaveLength(2);
    expect(updateRegIx.accounts[0]).toMatchObject({ pubkey: ISSUER_PUBKEY, isSigner: true, isWritable: false });
    expect(updateRegIx.accounts[1]).toMatchObject({ pubkey: updateRegIx.registryPda, isSigner: false, isWritable: true });

    const mintIx = encodeMintAtomicStampIxData({ partnerId: 42, cardGenomeV1: genome });
    expect(mintIx.length).toBe(171);
    expect(mintIx[0]).toBe(1);

    const batchIx = encodeAnchorMerkleBatchIxData({ batchId: 7n, merkleRootHex: 'ab'.repeat(32), leafCount: 250 });
    expect(batchIx.length).toBe(45);
    expect(batchIx[0]).toBe(2);

    expect(STAMPED_PROTOCOL_PROGRAM_ID).toBe('4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8');
    expect(bs58.decode(STAMPED_PROTOCOL_PROGRAM_ID)).toEqual(STAMPED_PROTOCOL_PROGRAM_ID_BYTES);
    expect(STAMPED_GIFTS_PROGRAM_ID).toBe('8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j');
    expect(bs58.decode(STAMPED_GIFTS_PROGRAM_ID)).toEqual(STAMPED_GIFTS_PROGRAM_ID_BYTES);

    const fullAnchorIx = encodeAnchorMerkleBatchInstruction({
      batchId: 7n,
      merkleRootHex: 'ab'.repeat(32),
      leafCount: 250,
      authority: ISSUER_PUBKEY,
      payer: BONK_MINT,
    });
    expect(fullAnchorIx.accounts).toHaveLength(5);

    const [kitRegPda, kitRegBump] = await getProgramDerivedAddress({
      programAddress: address(STAMPED_PROTOCOL_PROGRAM_ID),
      seeds: [STP1_REGISTRY_SEED],
    });
    expect(deriveStp1RegistryPda()).toEqual({ address: kitRegPda, bump: kitRegBump });

    const batchIdBuf = new Uint8Array(8);
    new DataView(batchIdBuf.buffer).setBigUint64(0, 7n, true);
    const [kitBatchPda, kitBatchBump] = await getProgramDerivedAddress({
      programAddress: address(STAMPED_PROTOCOL_PROGRAM_ID),
      seeds: [STP1_BATCH_SEED, batchIdBuf],
    });
    expect(deriveStp1MerkleBatchPda(7)).toEqual({ address: kitBatchPda, bump: kitBatchBump });

    const fullMintIx = encodeMintAtomicStampInstruction({
      partnerId: 42,
      cardGenomeV1: genome,
      payer: BONK_MINT,
      authority: ISSUER_PUBKEY,
      callerWallet: ISSUER_PUBKEY,
      treasury: BONK_MINT,
    });
    const [kitStampPda, kitStampBump] = await getProgramDerivedAddress({
      programAddress: address(STAMPED_PROTOCOL_PROGRAM_ID),
      seeds: [STP1_STAMP_SEED, new TextEncoder().encode('k9X2mP4q')],
    });
    expect(deriveStp1StampPda('k9X2mP4q')).toEqual({ address: kitStampPda, bump: kitStampBump });
    expect(fullMintIx.stampPda).toBe(kitStampPda);

    const updateIx = encodeUpdateHolderStatusIxData({ newStatus: STP1_HOLDER_STATUS.Shield2xTrimmed, exitTxSigSha256Hex: 'cd'.repeat(32) });
    expect(updateIx.length).toBe(34);
    expect(updateIx[0]).toBe(3);

    // 1c. Gift-a-Stamp V2 (`stamped_gifts`) PDA & instruction builders
    const giftId = 'gift_2026_bonk_01';
    const [kitGiftPda, kitGiftBump] = await getProgramDerivedAddress({
      programAddress: address(STAMPED_GIFTS_PROGRAM_ID),
      seeds: [GIFT_PDA_SEED, giftIdToSeed16(giftId)],
    });
    const derivedGift = deriveGiftEscrowPda(giftId);
    expect(derivedGift.address).toBe(kitGiftPda);
    expect(derivedGift.bump).toBe(kitGiftBump);

    expect(encodeInitGiftIxData({ giftId, expectedAmount: 1_000_000n, decimals: 6 }).length).toBe(26);
    expect(encodeInitGiftIxData({ giftId, expectedAmount: 1_000_000n, decimals: 6, sender: ISSUER_PUBKEY }).length).toBe(58);
    expect(
      encodeInitGiftIxData({ giftId, expectedAmount: 1_000_000n, decimals: 6, sender: ISSUER_PUBKEY, expirySlots: 1000n }).length
    ).toBe(66);

    const initGiftIx = encodeInitGiftInstruction({
      sponsor: BONK_MINT,
      authority: ISSUER_PUBKEY,
      mint: USDC_MINT,
      giftId,
      expectedAmount: 5_000_000n,
      decimals: 6,
      sender: ISSUER_PUBKEY,
    });
    expect(initGiftIx.programId).toBe(STAMPED_GIFTS_PROGRAM_ID);
    expect(initGiftIx.giftPda).toBe(kitGiftPda);
    expect(initGiftIx.accounts).toHaveLength(5);

    const recipientAta = deriveAssociatedTokenPda(ISSUER_PUBKEY, USDC_MINT, SPL_TOKEN_PROGRAM_ID).address;
    const claimGiftIx = encodeClaimGiftInstruction({
      sponsor: BONK_MINT,
      authority: ISSUER_PUBKEY,
      destinationAta: recipientAta,
      mint: USDC_MINT,
      giftId,
      amount: 5_000_000n,
    });
    expect(claimGiftIx.data.length).toBe(25);
    expect(claimGiftIx.data[0]).toBe(STAMPED_GIFTS_IX_TAG.ClaimGift);
    expect(claimGiftIx.accounts).toHaveLength(7);
    expect(claimGiftIx.accounts[5].isWritable).toBe(false);

    // Token-2022 settle marks mint writable automatically for HarvestWithheldTokensToMint
    const cancelT22Ix = encodeReleaseForCancelInstruction({
      sponsor: BONK_MINT,
      authority: ISSUER_PUBKEY,
      destinationAta: recipientAta,
      mint: USDC_MINT,
      giftId,
      amount: 5_000_000n,
      tokenProgram: TOKEN_2022_PROGRAM_ID,
    });
    expect(cancelT22Ix.data[0]).toBe(STAMPED_GIFTS_IX_TAG.ReleaseForCancel);
    expect(cancelT22Ix.accounts[5].isWritable).toBe(true);

    const clawbackIx = encodeExpireClawbackInstruction({
      sponsor: BONK_MINT,
      sender: ISSUER_PUBKEY,
      mint: USDC_MINT,
      giftId,
    });
    expect(clawbackIx.data).toEqual(encodeExpireClawbackIxData({ giftId }));
    expect(clawbackIx.data.length).toBe(17);
    expect(clawbackIx.data[0]).toBe(STAMPED_GIFTS_IX_TAG.ExpireClawback);
    expect(clawbackIx.accounts).toHaveLength(6);
    expect(clawbackIx.accounts[0].isSigner).toBe(false);

    expect(encodeClaimGiftIxData({ giftId, amount: 10n }).length).toBe(25);

    // GiftEscrow V2 (180B) & V1 (140B) decoders
    const rawEscrow = new Uint8Array(GIFT_ESCROW_LEN);
    const eView = new DataView(rawEscrow.buffer);
    rawEscrow.set(GIFT_DISCRIMINATOR, 0);
    rawEscrow[8] = 2;
    rawEscrow[9] = 1;
    rawEscrow[10] = 6;
    rawEscrow[11] = kitGiftBump;
    rawEscrow.set(giftIdToSeed16(giftId), 12);
    rawEscrow.set(bs58.decode(ISSUER_PUBKEY), 28);
    rawEscrow.set(bs58.decode(USDC_MINT), 60);
    rawEscrow.set(bs58.decode(BONK_MINT), 92);
    eView.setBigUint64(124, 5_000_000n, true);
    eView.setBigUint64(132, 100_000n, true);
    rawEscrow.set(bs58.decode(ISSUER_PUBKEY), 140);
    eView.setBigUint64(172, 100_000n + GIFT_DEFAULT_EXPIRY_SLOTS, true);

    expect(decodeGiftEscrowAccount(rawEscrow)).toMatchObject({
      version: 2,
      decimals: 6,
      sponsor: BONK_MINT,
      sender: ISSUER_PUBKEY,
      expectedAmount: 5_000_000n,
      expiresAtSlot: 100_000n + GIFT_DEFAULT_EXPIRY_SLOTS,
    });

    const rawEscrowV1 = rawEscrow.slice(0, GIFT_ESCROW_V1_LEN);
    rawEscrowV1[8] = 1;
    expect(decodeGiftEscrowAccount(rawEscrowV1)).toMatchObject({
      version: 1,
      sponsor: BONK_MINT,
      sender: BONK_MINT,
      expiresAtSlot: 100_000n + GIFT_DEFAULT_EXPIRY_SLOTS,
    });

    // 2. Account decoders round-trip Registry (121B), StampRecordV1 (276B), and MerkleBatchV1 (97B)
    const rawReg = new Uint8Array(STP1_REGISTRY_LEN);
    const rView = new DataView(rawReg.buffer);
    rawReg.set(STP1_REGISTRY_DISCRIMINATOR, 0);
    rawReg.set(bs58.decode(ISSUER_PUBKEY), 8);
    rawReg.set(bs58.decode(OFFICIAL_STAMPEDFI_ISSUER_PUBKEY), 40);
    rawReg.set(bs58.decode(BONK_MINT), 72);
    rView.setBigUint64(104, 500_000n, true);
    rView.setBigUint64(112, 19n, true);
    rawReg[120] = kitRegBump;
    expect(decodeStp1RegistryAccount(rawReg)).toEqual({
      admin: ISSUER_PUBKEY,
      authorizedIssuer: OFFICIAL_STAMPEDFI_ISSUER_PUBKEY,
      treasury: BONK_MINT,
      b2bFeeLamports: 500_000n,
      totalStamps: 19n,
      bump: kitRegBump,
    });

    const rawStamp = new Uint8Array(STP1_STAMP_RECORD_LEN);
    const sView = new DataView(rawStamp.buffer);
    rawStamp.set(STP1_STAMP_DISCRIMINATOR, 0);
    rawStamp.set(genome, 8);
    sView.setBigUint64(176, 451_892_104n, true);
    sView.setBigInt64(184, 1795176000n, true);
    rawStamp.set(bs58.decode(ISSUER_PUBKEY), 192);
    sView.setUint16(224, 42, true);
    rawStamp[226] = STP1_HOLDER_STATUS.HoldingConviction;
    rawStamp[227] = 254;
    sView.setBigUint64(228, 451_892_104n, true);
    const decodedRec = decodeStampRecordV1Account(rawStamp);
    expect(decodedRec?.partnerId).toBe(42);
    expect(decodedRec?.genome.stampId).toBe('k9X2mP4q');

    const rawBatch = new Uint8Array(STP1_MERKLE_BATCH_LEN);
    const bView = new DataView(rawBatch.buffer);
    rawBatch.set(STP1_BATCH_DISCRIMINATOR, 0);
    bView.setBigUint64(8, 7n, true);
    rawBatch.set(Buffer.from('ab'.repeat(32), 'hex'), 16);
    bView.setUint32(48, 250, true);
    bView.setBigUint64(52, 451_892_200n, true);
    bView.setBigInt64(60, 1795176060n, true);
    rawBatch[96] = 253;
    expect(decodeMerkleBatchV1Account(rawBatch)).toMatchObject({ batchId: 7n, merkleRootHex: 'ab'.repeat(32), leafCount: 250, bump: 253 });

    // 3. Tx v1 budget estimator
    const okBudget = estimateTxV1AtomicBudget({
      swapIxBytes: 720,
      accountCount: 30,
      includeZkProofBytes: 256,
      includeLightProofBytes: 180,
      computeUnitLimit: 350_000,
    });
    expect(okBudget.fits).toBe(true);
    expect(estimateTxV1AtomicBudget({ swapIxBytes: 500, accountCount: 20 }).fits).toBe(false);

    // 4. StampScore & SAS Caller Passport (including default issuer pinning + kid binding)
    const score = computeStampScore({
      verifiedCalls: 40,
      hitRate2x: 0.85,
      holdDiscipline: 0.95,
      earlyDumpCount: 0,
      medianMultiple: 3.0,
      totalVolumeDrivenUsd: 500_000,
      humanTier: 3,
    });
    expect(score.tier).toBe('Diamond Sovereign');

    const sasBin = encodeSasCallerPassportV1({
      stampScore: score.score,
      totalAuditedCalls: 40,
      hitRate2xBps: score.hitRate2xBps,
      holdDisciplineBps: score.holdDisciplineBps,
      medianMultipleBps: score.medianMultipleBps,
      humanTier: 3,
      lastAuditedEpoch: 1035,
    });
    expect(sasBin.length).toBe(SAS_CALLER_PASSPORT_BINARY_BYTES);
    expect(decodeSasCallerPassportV1(sasBin)).toMatchObject({ stampScore: score.score, totalAuditedCalls: 40, humanTier: 3, lastAuditedEpoch: 1035 });

    const signedPassport = signCallerPassport(
      {
        handle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-abigail'),
        stampScore: score.score,
        tier: score.tier,
        callerFeeShareBps: score.callerFeeShareBps,
        totalAuditedCalls: 40,
        hitRate2xBps: score.hitRate2xBps,
        holdDisciplineBps: score.holdDisciplineBps,
        medianMultipleBps: score.medianMultipleBps,
        humanTier: 3,
        lastAuditedEpoch: 1035,
        issuedAt: '2026-11-20T12:00:00.000Z',
        expiresAt: '2026-11-21T12:00:00.000Z',
      },
      SEED_HEX
    );
    expect(signedPassport.schema).toBe(CALLER_PASSPORT_SCHEMA);
    expect(verifySignedCallerPassport(signedPassport, { nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedCallerPassport(signedPassport, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(true);
    expect(verifySignedCallerPassport({ ...signedPassport, kid: 'tampered' }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);
    expect(verifySignedCallerPassport({ ...signedPassport, stampScore: 999 }, { expectedIssuerPubkey: ISSUER_PUBKEY, nowMs: FIXED_NOW })).toBe(false);

    const livePassport = signCallerPassport(
      {
        handle: 'abigail',
        walletCommitmentHex: sha256Hex('wallet-abigail'),
        stampScore: score.score,
        tier: score.tier,
        callerFeeShareBps: score.callerFeeShareBps,
        totalAuditedCalls: 40,
        hitRate2xBps: score.hitRate2xBps,
        holdDisciplineBps: score.holdDisciplineBps,
        medianMultipleBps: score.medianMultipleBps,
        humanTier: 3,
        lastAuditedEpoch: 1035,
        issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 24 * 60 * 60_000).toISOString(),
      },
      SEED_HEX
    );
    const passportMockFetch = vi.fn(async () => new Response(JSON.stringify({ verified: true, passport: livePassport }), { status: 200 })) as unknown as typeof fetch;
    const passportTools = createStampedMcpTools({ expectedIssuerPubkey: ISSUER_PUBKEY, fetchImpl: passportMockFetch });
    const mcpPassport = await passportTools.getCallerPassport('@abigail');
    expect(mcpPassport.verified).toBe(true);
    expect(mcpPassport.passport?.tier).toBe('Diamond Sovereign');
  });
});
