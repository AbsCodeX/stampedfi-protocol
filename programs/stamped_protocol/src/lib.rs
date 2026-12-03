//! StampedFi Proof-of-Conviction Protocol (STP-1) — Pinocchio Solana Program
//! Issuer: STAMPED Labs, Inc. (stampedfi.com / stampedfi.io)
//!
//! Designed for Solana Transaction v1 (SIMD-0296 / SIMD-0385, 4,096-byte atomic payloads):
//!   0 = InitializeRegistry: creates protocol config PDA with admin, authorized issuer, treasury, and B2B stamp fee
//!   1 = MintAtomicStamp:    creates immutable StampRecordV1 PDA storing packed 168-byte CardGenomeV1 + consensus Clock slot/ts
//!                           (designed to execute atomically in the same Tx v1 as a Jupiter/Pump/DFlow swap)
//!   2 = AnchorMerkleBatch:  anchors an hourly Merkle root of off-chain Ed25519 stamped-call-v1 digests permanently on L1
//!   3 = UpdateHolderStatus: authorized heartbeat oracle records monotonic cross-DEX holding / Stamp Shield 2x / dump transitions
//!   4 = UpdateRegistry:     admin-gated atomic rotation/update of admin, authorized_issuer, treasury, and b2b_fee_lamports

#![cfg_attr(target_os = "solana", no_std)]

use pinocchio::{
    account_info::AccountInfo,
    instruction::Seed,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvars::clock::Clock,
    ProgramResult,
};
#[cfg(target_os = "solana")]
use pinocchio::{
    entrypoint,
    instruction::Signer,
    pubkey::find_program_address,
    sysvars::{rent::Rent, Sysvar},
};
#[cfg(target_os = "solana")]
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

/// Official StampedFi Proof-of-Conviction Protocol (STP-1) Program ID (`4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8`).
pub const STAMPED_PROTOCOL_PROGRAM_ID_B58: &str = "4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8";

/// 32-byte Ed25519 public key for `stamped_protocol` (`4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8`).
pub const STAMPED_PROTOCOL_PROGRAM_ID: Pubkey = [
    0x30, 0x31, 0x63, 0x35, 0x92, 0x74, 0x62, 0x1a,
    0xdd, 0x76, 0x11, 0x09, 0xd1, 0x6b, 0x8f, 0xeb,
    0xb4, 0x43, 0xf2, 0xc2, 0x5b, 0xfc, 0x6c, 0x35,
    0xca, 0x31, 0x59, 0xda, 0x67, 0x75, 0xf0, 0x87,
];

pub const ID: Pubkey = STAMPED_PROTOCOL_PROGRAM_ID;

pub const REGISTRY_SEED: &[u8] = b"stp1-registry";
pub const STAMP_SEED: &[u8] = b"stp1-stamp";
pub const BATCH_SEED: &[u8] = b"stp1-batch";

pub const REGISTRY_DISCRIMINATOR: [u8; 8] = *b"STP1REG1";
pub const STAMP_DISCRIMINATOR: [u8; 8] = *b"STP1STM1";
pub const BATCH_DISCRIMINATOR: [u8; 8] = *b"STP1MKL1";

/// Exact byte length of `CardGenomeV1` (byte-for-byte compatible with `@stampedfi/sas-verifier`).
pub const CARD_GENOME_V1_LEN: usize = 168;

/// Registry account layout (121 bytes):
///   [0..8]     discriminator ("STP1REG1")
///   [8..40]    admin Pubkey
///   [40..72]   authorized_issuer Pubkey (signs stamps, batches, and holder updates)
///   [72..104]  treasury Pubkey (collects B2B partner stamp fees)
///   [104..112] b2b_fee_lamports (u64 LE)
///   [112..120] total_stamps (u64 LE)
///   [120]      bump (u8)
pub const REGISTRY_LEN: usize = 121;

/// Immutable StampRecordV1 PDA layout (276 bytes):
///   [0..8]     discriminator ("STP1STM1")
///   [8..176]   CardGenomeV1 (168 bytes — immutable after creation)
///   [176..184] recorded_slot (u64 LE from Clock::get())
///   [184..192] recorded_timestamp (i64 LE from Clock::get())
///   [192..224] caller_signer (Pubkey of wallet that co-signed atomic stamp, or zero if delegated)
///   [224..226] partner_id (u16 LE: 0 = StampedFi native, >0 = B2B integrating platform)
///   [226]      holder_status (u8: 1=Holding, 2=Shield2xTrimmed, 3=ExitedBeforeHorizon, 4=ClosedAfterHorizon)
///   [227]      bump (u8)
///   [228..236] holder_updated_slot (u64 LE)
///   [236..268] exit_tx_sig_prefix (32 bytes — SHA-256 of Solana exit signature when status flips)
///   [268..276] reserved ([u8; 8])
pub const STAMP_RECORD_LEN: usize = 276;

/// MerkleBatchV1 PDA layout (97 bytes):
///   [0..8]    discriminator ("STP1MKL1")
///   [8..16]   batch_id (u64 LE)
///   [16..48]  merkle_root ([u8; 32])
///   [48..52]  leaf_count (u32 LE)
///   [52..60]  anchored_slot (u64 LE)
///   [60..68]  anchored_timestamp (i64 LE)
///   [68..96]  reserved ([u8; 28])
///   [96]      bump (u8)
pub const MERKLE_BATCH_LEN: usize = 97;

pub const HOLDER_STATUS_HOLDING: u8 = 1;
pub const HOLDER_STATUS_SHIELD_2X_TRIMMED: u8 = 2;
pub const HOLDER_STATUS_EXITED_BEFORE_HORIZON: u8 = 3;
pub const HOLDER_STATUS_CLOSED_AFTER_HORIZON: u8 = 4;

const SECONDS_PER_DAY: i64 = 86_400;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampedError {
    InvalidInstruction = 6000,
    InvalidPda = 6001,
    Unauthorized = 6002,
    InvalidGenome = 6003,
    InvalidHolderStatus = 6004,
    InvalidAccountData = 6005,
    InvalidTreasury = 6006,
    InvalidSystemProgram = 6007,
    HorizonNotElapsed = 6008,
}

impl From<StampedError> for ProgramError {
    fn from(e: StampedError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

#[cfg(target_os = "solana")]
entrypoint!(process_instruction);

#[cfg(target_os = "solana")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (&tag, rest) = instruction_data
        .split_first()
        .ok_or(StampedError::InvalidInstruction)?;

    match tag {
        0 => process_initialize_registry(program_id, accounts, rest),
        1 => process_mint_atomic_stamp(program_id, accounts, rest),
        2 => process_anchor_merkle_batch(program_id, accounts, rest),
        3 => process_update_holder_status(program_id, accounts, rest),
        4 => process_update_registry(program_id, accounts, rest),
        _ => Err(StampedError::InvalidInstruction.into()),
    }
}

#[inline(always)]
fn pda_find(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
    #[cfg(target_os = "solana")]
    {
        find_program_address(seeds, program_id)
    }
    #[cfg(not(target_os = "solana"))]
    {
        svm_harness::find_pda_host(seeds, program_id)
    }
}

#[inline(always)]
fn clock_get() -> Result<Clock, ProgramError> {
    #[cfg(target_os = "solana")]
    {
        Clock::get()
    }
    #[cfg(not(target_os = "solana"))]
    {
        Ok(svm_harness::get_clock())
    }
}

fn transfer_lamports(from: &AccountInfo, to: &AccountInfo, lamports: u64) -> ProgramResult {
    #[cfg(target_os = "solana")]
    {
        Transfer { from, to, lamports }.invoke()
    }
    #[cfg(not(target_os = "solana"))]
    {
        svm_harness::simulate_transfer_lamports(from, to, lamports)
    }
}

fn check_system_program(acc: &AccountInfo) -> ProgramResult {
    if acc.key() != &pinocchio_system::ID {
        return Err(StampedError::InvalidSystemProgram.into());
    }
    Ok(())
}

fn create_pda(
    payer: &AccountInfo,
    target: &AccountInfo,
    space: usize,
    owner: &Pubkey,
    seeds: &[Seed],
) -> ProgramResult {
    #[cfg(target_os = "solana")]
    {
        let rent = Rent::get()?;
        let required_lamports = rent.minimum_balance(space);
        let signer = [Signer::from(seeds)];
        if target.lamports() == 0 {
            CreateAccount {
                from: payer,
                to: target,
                lamports: required_lamports,
                space: space as u64,
                owner,
            }
            .invoke_signed(&signer)
        } else {
            let top_up = required_lamports.saturating_sub(target.lamports());
            if top_up > 0 {
                Transfer {
                    from: payer,
                    to: target,
                    lamports: top_up,
                }
                .invoke()?;
            }
            Allocate {
                account: target,
                space: space as u64,
            }
            .invoke_signed(&signer)?;
            Assign {
                account: target,
                owner,
            }
            .invoke_signed(&signer)
        }
    }
    #[cfg(not(target_os = "solana"))]
    {
        svm_harness::simulate_create_pda(payer, target, space, owner, seeds)
    }
}

fn validate_registry(
    registry: &AccountInfo,
    program_id: &Pubkey,
    expected_bump: u8,
) -> Result<([u8; 32], [u8; 32], u64), ProgramError> {
    if !registry.is_owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    let data = registry.try_borrow_data()?;
    if data.len() < REGISTRY_LEN || data[0..8] != REGISTRY_DISCRIMINATOR || data[120] != expected_bump {
        return Err(StampedError::InvalidAccountData.into());
    }
    let mut issuer = [0u8; 32];
    issuer.copy_from_slice(&data[40..72]);
    let mut treasury = [0u8; 32];
    treasury.copy_from_slice(&data[72..104]);
    let fee = u64::from_le_bytes(
        data[104..112]
            .try_into()
            .map_err(|_| StampedError::InvalidAccountData)?,
    );
    Ok((issuer, treasury, fee))
}

/// Validates holder status state-machine transitions and horizon clock requirements.
pub fn validate_holder_transition(
    current_status: u8,
    new_status: u8,
    horizon_days: u8,
    issued_at: i64,
    recorded_timestamp: i64,
    now_unix_timestamp: i64,
) -> ProgramResult {
    if new_status < HOLDER_STATUS_HOLDING || new_status > HOLDER_STATUS_CLOSED_AFTER_HORIZON {
        return Err(StampedError::InvalidHolderStatus.into());
    }
    // Terminal states: ExitedBeforeHorizon (3) and ClosedAfterHorizon (4) can never be overwritten.
    if current_status == HOLDER_STATUS_EXITED_BEFORE_HORIZON
        || current_status == HOLDER_STATUS_CLOSED_AFTER_HORIZON
    {
        return Err(StampedError::InvalidHolderStatus.into());
    }
    // Monotonicity: Shield2xTrimmed (2) cannot regress back to Holding (1).
    if current_status == HOLDER_STATUS_SHIELD_2X_TRIMMED && new_status == HOLDER_STATUS_HOLDING {
        return Err(StampedError::InvalidHolderStatus.into());
    }
    // Horizon completion requires L1 consensus clock >= max(issued_at, recorded_timestamp) + horizon_days * 86_400.
    if new_status == HOLDER_STATUS_CLOSED_AFTER_HORIZON {
        if horizon_days != 1 && horizon_days != 7 && horizon_days != 30 {
            return Err(StampedError::InvalidGenome.into());
        }
        let baseline_ts = issued_at.max(recorded_timestamp);
        let required_ts = baseline_ts
            .checked_add((horizon_days as i64) * SECONDS_PER_DAY)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        if now_unix_timestamp < required_ts {
            return Err(StampedError::HorizonNotElapsed.into());
        }
    }
    Ok(())
}

/// Instruction 0: InitializeRegistry
fn process_initialize_registry(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [admin, registry_pda, system_program] = &accounts[..3] else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !admin.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !admin.is_writable() || !registry_pda.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    check_system_program(system_program)?;
    if data.len() != 72 {
        return Err(StampedError::InvalidInstruction.into());
    }
    if data[0..32] == [0u8; 32] || data[32..64] == [0u8; 32] {
        return Err(StampedError::InvalidInstruction.into());
    }
    if !registry_pda.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let (expected_pda, bump) = pda_find(&[REGISTRY_SEED], program_id);
    if registry_pda.key() != &expected_pda {
        return Err(StampedError::InvalidPda.into());
    }

    let bump_seed = [bump];
    let seeds = [Seed::from(REGISTRY_SEED), Seed::from(&bump_seed[..])];
    create_pda(admin, registry_pda, REGISTRY_LEN, program_id, &seeds)?;

    let mut buf = registry_pda.try_borrow_mut_data()?;
    buf[0..8].copy_from_slice(&REGISTRY_DISCRIMINATOR);
    buf[8..40].copy_from_slice(admin.key());
    buf[40..72].copy_from_slice(&data[0..32]);
    buf[72..104].copy_from_slice(&data[32..64]);
    buf[104..112].copy_from_slice(&data[64..72]);
    buf[112..120].copy_from_slice(&0u64.to_le_bytes());
    buf[120] = bump;
    Ok(())
}

/// Instruction 1: MintAtomicStamp
fn process_mint_atomic_stamp(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 7 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [payer, issuer, caller_wallet, registry_pda, stamp_pda, treasury, system_program] =
        &accounts[..7]
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !issuer.is_signer() || !caller_wallet.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable()
        || !registry_pda.is_writable()
        || !stamp_pda.is_writable()
        || !treasury.is_writable()
    {
        return Err(ProgramError::InvalidAccountData);
    }
    check_system_program(system_program)?;
    if data.len() != 2 + CARD_GENOME_V1_LEN {
        return Err(StampedError::InvalidInstruction.into());
    }
    if !stamp_pda.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let (expected_reg, reg_bump) = pda_find(&[REGISTRY_SEED], program_id);
    if registry_pda.key() != &expected_reg {
        return Err(StampedError::InvalidPda.into());
    }
    let (auth_issuer, reg_treasury, b2b_fee) = validate_registry(registry_pda, program_id, reg_bump)?;
    if issuer.key().as_ref() != auth_issuer.as_ref() {
        return Err(StampedError::Unauthorized.into());
    }
    if treasury.key().as_ref() != reg_treasury.as_ref() {
        return Err(StampedError::InvalidTreasury.into());
    }

    let partner_id = u16::from_le_bytes([data[0], data[1]]);
    let genome = &data[2..2 + CARD_GENOME_V1_LEN];
    if genome[0] != 1 || genome[1] > 4 || (genome[3] != 1 && genome[3] != 7 && genome[3] != 30) {
        return Err(StampedError::InvalidGenome.into());
    }
    let stamp_id = &genome[4..12];
    for &b in stamp_id {
        if !b.is_ascii_alphanumeric() {
            return Err(StampedError::InvalidGenome.into());
        }
    }

    let (expected_stamp_pda, bump) = pda_find(&[STAMP_SEED, stamp_id], program_id);
    if stamp_pda.key() != &expected_stamp_pda {
        return Err(StampedError::InvalidPda.into());
    }

    if partner_id > 0 && b2b_fee > 0 {
        transfer_lamports(payer, treasury, b2b_fee)?;
    }

    let bump_seed = [bump];
    let seeds = [Seed::from(STAMP_SEED), Seed::from(stamp_id), Seed::from(&bump_seed[..])];
    create_pda(payer, stamp_pda, STAMP_RECORD_LEN, program_id, &seeds)?;

    let clock = clock_get()?;
    {
        let mut sbuf = stamp_pda.try_borrow_mut_data()?;
        sbuf[0..8].copy_from_slice(&STAMP_DISCRIMINATOR);
        sbuf[8..176].copy_from_slice(genome);
        sbuf[176..184].copy_from_slice(&clock.slot.to_le_bytes());
        sbuf[184..192].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        sbuf[192..224].copy_from_slice(caller_wallet.key());
        sbuf[224..226].copy_from_slice(&partner_id.to_le_bytes());
        sbuf[226] = HOLDER_STATUS_HOLDING;
        sbuf[227] = bump;
        sbuf[228..236].copy_from_slice(&clock.slot.to_le_bytes());
        sbuf[236..276].fill(0);
    }

    {
        let mut rbuf = registry_pda.try_borrow_mut_data()?;
        let current = u64::from_le_bytes(
            rbuf[112..120]
                .try_into()
                .map_err(|_| StampedError::InvalidAccountData)?,
        );
        let next = current.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
        rbuf[112..120].copy_from_slice(&next.to_le_bytes());
    }
    Ok(())
}

/// Instruction 2: AnchorMerkleBatch
fn process_anchor_merkle_batch(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [payer, issuer, registry_pda, batch_pda, system_program] = &accounts[..5] else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !issuer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !batch_pda.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    check_system_program(system_program)?;
    if data.len() != 44 {
        return Err(StampedError::InvalidInstruction.into());
    }
    if !batch_pda.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let (expected_reg, reg_bump) = pda_find(&[REGISTRY_SEED], program_id);
    if registry_pda.key() != &expected_reg {
        return Err(StampedError::InvalidPda.into());
    }
    let (auth_issuer, _, _) = validate_registry(registry_pda, program_id, reg_bump)?;
    if issuer.key().as_ref() != auth_issuer.as_ref() {
        return Err(StampedError::Unauthorized.into());
    }

    let batch_id_bytes = &data[0..8];
    let (expected_batch_pda, bump) = pda_find(&[BATCH_SEED, batch_id_bytes], program_id);
    if batch_pda.key() != &expected_batch_pda {
        return Err(StampedError::InvalidPda.into());
    }

    let bump_seed = [bump];
    let seeds = [Seed::from(BATCH_SEED), Seed::from(batch_id_bytes), Seed::from(&bump_seed[..])];
    create_pda(payer, batch_pda, MERKLE_BATCH_LEN, program_id, &seeds)?;

    let clock = clock_get()?;
    let mut bbuf = batch_pda.try_borrow_mut_data()?;
    bbuf[0..8].copy_from_slice(&BATCH_DISCRIMINATOR);
    bbuf[8..16].copy_from_slice(batch_id_bytes);
    bbuf[16..48].copy_from_slice(&data[8..40]);
    bbuf[48..52].copy_from_slice(&data[40..44]);
    bbuf[52..60].copy_from_slice(&clock.slot.to_le_bytes());
    bbuf[60..68].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    bbuf[68..96].fill(0);
    bbuf[96] = bump;
    Ok(())
}

/// Instruction 3: UpdateHolderStatus
fn process_update_holder_status(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 3 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [issuer, registry_pda, stamp_pda] = &accounts[..3] else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !issuer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !stamp_pda.is_owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    if !stamp_pda.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if data.len() != 33 {
        return Err(StampedError::InvalidInstruction.into());
    }

    let (expected_reg, reg_bump) = pda_find(&[REGISTRY_SEED], program_id);
    if registry_pda.key() != &expected_reg {
        return Err(StampedError::InvalidPda.into());
    }
    let (auth_issuer, _, _) = validate_registry(registry_pda, program_id, reg_bump)?;
    if issuer.key().as_ref() != auth_issuer.as_ref() {
        return Err(StampedError::Unauthorized.into());
    }

    let new_status = data[0];
    let clock = clock_get()?;
    let mut sbuf = stamp_pda.try_borrow_mut_data()?;
    if sbuf.len() < STAMP_RECORD_LEN || sbuf[0..8] != STAMP_DISCRIMINATOR {
        return Err(StampedError::InvalidAccountData.into());
    }

    let (expected_stamp_pda, expected_bump) =
        pda_find(&[STAMP_SEED, &sbuf[12..20]], program_id);
    if stamp_pda.key() != &expected_stamp_pda || sbuf[227] != expected_bump {
        return Err(StampedError::InvalidPda.into());
    }

    let current_status = sbuf[226];
    let horizon_days = sbuf[11];
    let issued_at = i64::from_le_bytes(sbuf[132..140].try_into().unwrap());
    let recorded_timestamp = i64::from_le_bytes(sbuf[184..192].try_into().unwrap());

    validate_holder_transition(
        current_status,
        new_status,
        horizon_days,
        issued_at,
        recorded_timestamp,
        clock.unix_timestamp,
    )?;

    // Immutable CardGenomeV1 [8..176] is never touched; only heartbeat fields [226..268] update.
    sbuf[226] = new_status;
    sbuf[228..236].copy_from_slice(&clock.slot.to_le_bytes());
    sbuf[236..268].copy_from_slice(&data[1..33]);
    Ok(())
}

/// Instruction 4: UpdateRegistry
fn process_update_registry(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if accounts.len() < 2 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let [admin, registry_pda] = &accounts[..2] else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !admin.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !registry_pda.is_owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    if !registry_pda.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if data.len() != 104 {
        return Err(StampedError::InvalidInstruction.into());
    }
    if data[0..32] == [0u8; 32] || data[32..64] == [0u8; 32] || data[64..96] == [0u8; 32] {
        return Err(StampedError::InvalidInstruction.into());
    }

    let (expected_reg, expected_bump) = pda_find(&[REGISTRY_SEED], program_id);
    if registry_pda.key() != &expected_reg {
        return Err(StampedError::InvalidPda.into());
    }

    let mut rbuf = registry_pda.try_borrow_mut_data()?;
    if rbuf.len() < REGISTRY_LEN
        || rbuf[0..8] != REGISTRY_DISCRIMINATOR
        || rbuf[120] != expected_bump
    {
        return Err(StampedError::InvalidAccountData.into());
    }
    if admin.key().as_ref() != &rbuf[8..40] {
        return Err(StampedError::Unauthorized.into());
    }

    rbuf[8..40].copy_from_slice(&data[0..32]);
    rbuf[40..72].copy_from_slice(&data[32..64]);
    rbuf[72..104].copy_from_slice(&data[64..96]);
    rbuf[104..112].copy_from_slice(&data[96..104]);
    Ok(())
}

/// Deterministic Pinocchio SVM AccountInfo & System runtime simulator for host `cargo test`
/// (compiled ONLY when `not(target_os = "solana")`; zero bytes included in SBF `.so`).
#[cfg(not(target_os = "solana"))]
pub mod svm_harness {
    use std::cell::Cell;

    use curve25519_dalek::edwards::CompressedEdwardsY;
    use pinocchio::{
        account_info::AccountInfo,
        instruction::Seed,
        program_error::ProgramError,
        pubkey::Pubkey,
        sysvars::clock::Clock,
        ProgramResult,
    };
    use sha2::{Digest, Sha256};

    const MAX_CAP: usize = 512;

    thread_local! {
        static TEST_CLOCK: Cell<Clock> = const {
            Cell::new(Clock {
                slot: 450_000_000,
                epoch_start_timestamp: 1_795_000_000,
                epoch: 1040,
                leader_schedule_epoch: 1041,
                unix_timestamp: 1_795_000_000,
            })
        };
    }

    pub fn set_clock(slot: u64, unix_timestamp: i64) {
        TEST_CLOCK.with(|c| {
            let mut cur = c.get();
            cur.slot = slot;
            cur.unix_timestamp = unix_timestamp;
            c.set(cur);
        });
    }

    pub fn get_clock() -> Clock {
        TEST_CLOCK.with(|c| c.get())
    }

    pub fn rent_exempt_minimum(space: usize) -> u64 {
        ((128 + space as u64) * 3_480) * 2
    }

    pub fn create_program_address_host(seeds: &[&[u8]], program_id: &Pubkey) -> Option<Pubkey> {
        if seeds.len() > 16 {
            return None;
        }
        let mut hasher = Sha256::new();
        for s in seeds {
            if s.len() > 32 {
                return None;
            }
            hasher.update(s);
        }
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let digest: [u8; 32] = hasher.finalize().into();
        if CompressedEdwardsY(digest).decompress().is_none() {
            Some(digest)
        } else {
            None
        }
    }

    pub fn find_pda_host(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
        for bump in (0..=255u8).rev() {
            let bump_arr = [bump];
            let mut full: Vec<&[u8]> = seeds.to_vec();
            full.push(&bump_arr);
            if let Some(pk) = create_program_address_host(&full, program_id) {
                return (pk, bump);
            }
        }
        panic!("unable to find viable PDA bump");
    }

    #[repr(C)]
    struct RawTestAccount {
        borrow_state: u8,
        is_signer: u8,
        is_writable: u8,
        executable: u8,
        original_data_len: u32,
        key: Pubkey,
        owner: Pubkey,
        lamports: u64,
        data_len: u64,
        data: [u8; MAX_CAP],
    }

    pub struct TestAccount {
        inner: Box<RawTestAccount>,
    }

    impl TestAccount {
        pub fn new(
            key: Pubkey,
            owner: Pubkey,
            lamports: u64,
            data: &[u8],
            is_signer: bool,
            is_writable: bool,
        ) -> Self {
            assert!(data.len() <= MAX_CAP);
            let mut raw = Box::new(RawTestAccount {
                borrow_state: 0,
                is_signer: u8::from(is_signer),
                is_writable: u8::from(is_writable),
                executable: 0,
                original_data_len: 0,
                key,
                owner,
                lamports,
                data_len: data.len() as u64,
                data: [0u8; MAX_CAP],
            });
            raw.data[..data.len()].copy_from_slice(data);
            Self { inner: raw }
        }

        pub fn system_wallet(key: Pubkey, lamports: u64, is_signer: bool, is_writable: bool) -> Self {
            Self::new(key, pinocchio_system::ID, lamports, &[], is_signer, is_writable)
        }

        pub fn program(key: Pubkey) -> Self {
            let mut acc = Self::new(key, [0u8; 32], 1, &[], false, false);
            acc.inner.executable = 1;
            acc
        }

        pub fn set_flags(&mut self, is_signer: bool, is_writable: bool) {
            self.inner.is_signer = u8::from(is_signer);
            self.inner.is_writable = u8::from(is_writable);
        }

        pub fn info(&mut self) -> AccountInfo {
            let ptr = (&mut *self.inner) as *mut RawTestAccount as *mut u8;
            unsafe { core::mem::transmute::<*mut u8, AccountInfo>(ptr) }
        }

        pub fn lamports(&self) -> u64 {
            self.inner.lamports
        }

        pub fn owner(&self) -> Pubkey {
            self.inner.owner
        }

        pub fn data(&self) -> &[u8] {
            &self.inner.data[..self.inner.data_len as usize]
        }
    }

    pub(crate) fn simulate_transfer_lamports(
        from: &AccountInfo,
        to: &AccountInfo,
        lamports: u64,
    ) -> ProgramResult {
        if !from.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !from.is_writable() || !to.is_writable() {
            return Err(ProgramError::InvalidAccountData);
        }
        if from.lamports() < lamports {
            return Err(ProgramError::InsufficientFunds);
        }
        unsafe {
            *from.borrow_mut_lamports_unchecked() -= lamports;
            *to.borrow_mut_lamports_unchecked() += lamports;
        }
        Ok(())
    }

    pub(crate) fn simulate_create_pda(
        payer: &AccountInfo,
        target: &AccountInfo,
        space: usize,
        owner: &Pubkey,
        seeds: &[Seed],
    ) -> ProgramResult {
        if !payer.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !payer.is_writable() || !target.is_writable() || space > MAX_CAP {
            return Err(ProgramError::InvalidAccountData);
        }
        let seed_slices: Vec<&[u8]> = seeds.iter().map(|s| &**s).collect();
        let derived = create_program_address_host(&seed_slices, owner)
            .ok_or(ProgramError::InvalidSeeds)?;
        if target.key() != &derived {
            return Err(ProgramError::InvalidSeeds);
        }
        let required = rent_exempt_minimum(space);
        let top_up = required.saturating_sub(target.lamports());
        if payer.lamports() < top_up {
            return Err(ProgramError::InsufficientFunds);
        }
        unsafe {
            *payer.borrow_mut_lamports_unchecked() -= top_up;
            *target.borrow_mut_lamports_unchecked() += top_up;
            let raw = *(target as *const AccountInfo as *const *mut RawTestAccount);
            (*raw).owner = *owner;
            (*raw).data_len = space as u64;
            (&mut (*raw).data)[..space].fill(0);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_id_matches_real_ed25519_deploy_keypair() {
        assert_eq!(ID, STAMPED_PROTOCOL_PROGRAM_ID);
        assert_eq!(ID.len(), 32);
        assert_ne!(&ID[0..8], b"STAMPEDF");
        assert_ne!(&ID[20..32], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            STAMPED_PROTOCOL_PROGRAM_ID_B58,
            "4F8FPYNNJNntb4RtfNxXm24X8Ypi3aHhiQKxnQfgAns8"
        );
    }

    #[test]
    fn process_instruction_enforces_program_id_and_ix_tags() {
        let wrong_id: Pubkey = [0xAA; 32];
        assert_eq!(
            process_instruction(&wrong_id, &[], &[2]),
            Err(ProgramError::IncorrectProgramId)
        );
        assert_eq!(
            process_instruction(&ID, &[], &[]),
            Err(ProgramError::Custom(StampedError::InvalidInstruction as u32))
        );
        assert_eq!(
            process_instruction(&ID, &[], &[99]),
            Err(ProgramError::Custom(StampedError::InvalidInstruction as u32))
        );
        for tag in 0..=4u8 {
            assert_eq!(
                process_instruction(&ID, &[], &[tag]),
                Err(ProgramError::NotEnoughAccountKeys)
            );
        }
    }

    #[test]
    fn holder_status_monotonicity_and_horizon_clock_bounds() {
        let issued = 1_795_000_000i64;
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_HOLDING,
                HOLDER_STATUS_SHIELD_2X_TRIMMED,
                7,
                issued,
                issued,
                issued + 3_600,
            ),
            Ok(())
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_SHIELD_2X_TRIMMED,
                HOLDER_STATUS_HOLDING,
                7,
                issued,
                issued,
                issued + 7_200,
            ),
            Err(ProgramError::Custom(StampedError::InvalidHolderStatus as u32))
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_EXITED_BEFORE_HORIZON,
                HOLDER_STATUS_HOLDING,
                7,
                issued,
                issued,
                issued + 10 * 86_400,
            ),
            Err(ProgramError::Custom(StampedError::InvalidHolderStatus as u32))
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_EXITED_BEFORE_HORIZON,
                HOLDER_STATUS_CLOSED_AFTER_HORIZON,
                7,
                issued,
                issued,
                issued + 10 * 86_400,
            ),
            Err(ProgramError::Custom(StampedError::InvalidHolderStatus as u32))
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_HOLDING,
                HOLDER_STATUS_CLOSED_AFTER_HORIZON,
                7,
                issued,
                issued,
                issued + 7 * 86_400 - 1,
            ),
            Err(ProgramError::Custom(StampedError::HorizonNotElapsed as u32))
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_HOLDING,
                HOLDER_STATUS_CLOSED_AFTER_HORIZON,
                7,
                issued,
                issued,
                issued + 7 * 86_400,
            ),
            Ok(())
        );
        assert_eq!(
            validate_holder_transition(
                HOLDER_STATUS_CLOSED_AFTER_HORIZON,
                HOLDER_STATUS_HOLDING,
                7,
                issued,
                issued,
                issued + 8 * 86_400,
            ),
            Err(ProgramError::Custom(StampedError::InvalidHolderStatus as u32))
        );
    }

    #[test]
    fn account_and_genome_constants_match_ts_sdk() {
        assert_eq!(CARD_GENOME_V1_LEN, 168);
        assert_eq!(REGISTRY_LEN, 121);
        assert_eq!(STAMP_RECORD_LEN, 276);
        assert_eq!(MERKLE_BATCH_LEN, 97);
    }
}
