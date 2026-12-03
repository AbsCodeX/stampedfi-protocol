//! StampedFi Gift-a-Stamp V2 — Isolated Per-Gift Solana Escrow Program (Pinocchio)
//! Issuer: STAMPED Labs, Inc. (stampedfi.com / stampedfi.io)
//!
//! Zero Bubble-Map Design:
//!   - Every gift gets its own deterministic 1-to-1 PDA seeded by `["sf-gift-v1", gift_id_16_bytes]`.
//!   - Clearing swaps land tokens directly `DEX Pool -> PDA ATA` via Jupiter `receiver = gift_pda`.
//!   - `InitGift` (`tag = 0`) verifies SPL Token / Token-2022 mint ownership, initialization, and exact
//!     on-chain `decimals`, and stores `sender` + `expires_at_slot` for permissionless expiry recovery.
//!   - `ClaimGift` (`tag = 1`) and `ReleaseForCancel` (`tag = 2`) sweep 100% of `live_balance` (preventing
//!     1-unit dust griefing from blocking `CloseAccount`), harvest Token-2022 withheld transfer fees to
//!     mint when present, close the PDA ATA, and close the PDA itself—returning 100% of rent to `sponsor`.
//!   - `ExpireClawback` (`tag = 3`) provides a permissionless L1 escape hatch once `Clock::get()?.slot >= expires_at_slot`,
//!     sweeping remaining tokens back to `sender`'s token account and returning rent to `sponsor`.

#![cfg_attr(target_os = "solana", no_std)]

use pinocchio::{
    account_info::AccountInfo,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvars::clock::Clock,
    ProgramResult,
};
#[cfg(target_os = "solana")]
use pinocchio::{
    cpi::invoke_signed,
    entrypoint,
    pubkey::find_program_address,
    sysvars::{rent::Rent, Sysvar},
};
#[cfg(target_os = "solana")]
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

/// Official StampedFi Gift-a-Stamp V2 Escrow Program ID (`8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j`).
pub const STAMPED_GIFTS_PROGRAM_ID_B58: &str = "8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j";

/// 32-byte Ed25519 public key for `stamped_gifts` (`8KNdq3FuYpdjkbsNvHaumkH1qTLFRsj3HHrYF9Zrqh1j`).
pub const STAMPED_GIFTS_PROGRAM_ID: Pubkey = [
    0x6c, 0xb6, 0xb9, 0xcd, 0x22, 0x02, 0xe7, 0x2a,
    0x37, 0xc9, 0x40, 0x4d, 0x55, 0xc7, 0x33, 0xa5,
    0x87, 0x79, 0x73, 0xa2, 0x75, 0x43, 0xc4, 0xc8,
    0x88, 0xb4, 0xd7, 0x32, 0x32, 0x9b, 0xc7, 0x5a,
];

pub const ID: Pubkey = STAMPED_GIFTS_PROGRAM_ID;

pub const GIFT_SEED: &[u8] = b"sf-gift-v1";
pub const GIFT_DISCRIMINATOR: [u8; 8] = *b"SFGIFT01";

/// Default permissionless clawback expiry window (~30 days at 400ms/slot = 6,480,000 slots).
pub const EXPIRY_SLOTS: u64 = 6_480_000;
pub const DEFAULT_EXPIRY_SLOTS: u64 = EXPIRY_SLOTS;

/// SPL Token Program (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`)
pub const SPL_TOKEN_PROGRAM_ID: Pubkey = [
    0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93,
    0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
    0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91,
    0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9,
];

/// SPL Token-2022 Program (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`)
pub const TOKEN_2022_PROGRAM_ID: Pubkey = [
    0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde,
    0x18, 0x42, 0x5d, 0xbc, 0xe4, 0x6c, 0xcd, 0xda,
    0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9, 0x0d, 0x27,
    0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc,
];

/// Associated Token Account Program (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`)
pub const ASSOCIATED_TOKEN_PROGRAM_ID: Pubkey = [
    0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1,
    0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83,
    0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84,
    0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
];

/// Legacy V1 `GiftEscrow` PDA byte length (140 bytes, decoded with `sender = sponsor` fallback).
pub const GIFT_ESCROW_V1_LEN: usize = 140;

/// Canonical `GiftEscrow` PDA layout (180 bytes):
///   [0..8]     discriminator ("SFGIFT01")
///   [8]        version (2)
///   [9]        status (1 = Active)
///   [10]       decimals (u8, verified against on-chain Mint[44])
///   [11]       bump (u8)
///   [12..28]   gift_id ([u8; 16])
///   [28..60]   authority Pubkey (StampedFi gift settlement signer)
///   [60..92]   mint Pubkey
///   [92..124]  sponsor Pubkey (rent recovery destination)
///   [124..132] expected_amount (u64 LE)
///   [132..140] created_slot (u64 LE)
///   [140..172] sender Pubkey (permissionless expiry token clawback destination)
///   [172..180] expires_at_slot (u64 LE)
pub const GIFT_ESCROW_LEN: usize = 180;

pub const STATUS_ACTIVE: u8 = 1;
pub const ESCROW_VERSION_V1: u8 = 1;
pub const ESCROW_VERSION_V2: u8 = 2;

const SPL_MINT_MIN_LEN: usize = 82;
const SPL_ACCOUNT_MIN_LEN: usize = 165;
const TOKEN_2022_ACCOUNT_TYPE_ACCOUNT: u8 = 2;
const TOKEN_2022_EXT_TRANSFER_FEE_AMOUNT: u16 = 2;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiftProgramError {
    InvalidInstruction = 7000,
    InvalidPda = 7001,
    Unauthorized = 7002,
    InvalidAccountData = 7003,
    AlreadyInitialized = 7004,
    NotActive = 7005,
    InvalidTokenProgram = 7006,
    InvalidSystemProgram = 7007,
    InvalidMint = 7008,
    InvalidSponsor = 7009,
    InvalidAmount = 7010,
    NotExpired = 7011,
    InvalidDestination = 7012,
}

impl From<GiftProgramError> for ProgramError {
    fn from(e: GiftProgramError) -> Self {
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
        .ok_or(GiftProgramError::InvalidInstruction)?;

    match tag {
        0 => process_init_gift(program_id, accounts, rest),
        1 => process_settle_gift(program_id, accounts, rest), // ClaimGift
        2 => process_settle_gift(program_id, accounts, rest), // ReleaseForCancel (atomic swap-back)
        3 => process_expire_clawback(program_id, accounts, rest), // ExpireClawback (permissionless post-TTL)
        _ => Err(GiftProgramError::InvalidInstruction.into()),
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

#[inline(always)]
fn token_cpi<const ACCOUNTS: usize>(
    instruction: &Instruction,
    account_infos: &[&AccountInfo; ACCOUNTS],
    signers: &[Signer],
) -> ProgramResult {
    #[cfg(target_os = "solana")]
    {
        invoke_signed(instruction, account_infos, signers)
    }
    #[cfg(not(target_os = "solana"))]
    {
        svm_harness::simulate_token_cpi(instruction, account_infos, signers)
    }
}

fn check_system_program(acc: &AccountInfo) -> ProgramResult {
    if acc.key() != &pinocchio_system::ID {
        return Err(GiftProgramError::InvalidSystemProgram.into());
    }
    Ok(())
}

fn check_token_program(acc: &AccountInfo) -> ProgramResult {
    let k = acc.key();
    if k != &SPL_TOKEN_PROGRAM_ID && k != &TOKEN_2022_PROGRAM_ID {
        return Err(GiftProgramError::InvalidTokenProgram.into());
    }
    Ok(())
}

/// Validates an SPL Token or Token-2022 Mint account and returns its initialized `decimals`.
pub fn validate_mint_decimals(mint: &AccountInfo, expected_decimals: u8) -> Result<u8, ProgramError> {
    if !mint.is_owned_by(&SPL_TOKEN_PROGRAM_ID) && !mint.is_owned_by(&TOKEN_2022_PROGRAM_ID) {
        return Err(GiftProgramError::InvalidMint.into());
    }
    let mint_data = mint.try_borrow_data()?;
    if mint_data.len() < SPL_MINT_MIN_LEN || mint_data[45] != 1 {
        return Err(GiftProgramError::InvalidMint.into());
    }
    let actual_decimals = mint_data[44];
    if actual_decimals > 18 || expected_decimals != actual_decimals {
        return Err(GiftProgramError::InvalidMint.into());
    }
    Ok(actual_decimals)
}

/// Inspects a Token-2022 token account's TLV region (`[166..]`) and returns `(has_fee_ext, withheld_amount)`.
pub fn inspect_token_2022_withheld_fees(account_data: &[u8]) -> (bool, u64) {
    if account_data.len() <= SPL_ACCOUNT_MIN_LEN + 1 {
        return (false, 0);
    }
    if account_data[SPL_ACCOUNT_MIN_LEN] != TOKEN_2022_ACCOUNT_TYPE_ACCOUNT {
        return (false, 0);
    }
    let mut offset = SPL_ACCOUNT_MIN_LEN + 1;
    while offset + 4 <= account_data.len() {
        let ext_type = u16::from_le_bytes([account_data[offset], account_data[offset + 1]]);
        let ext_len = u16::from_le_bytes([account_data[offset + 2], account_data[offset + 3]]) as usize;
        if ext_type == 0 {
            break;
        }
        if offset + 4 + ext_len > account_data.len() {
            break;
        }
        if ext_type == TOKEN_2022_EXT_TRANSFER_FEE_AMOUNT && ext_len == 8 {
            let withheld = u64::from_le_bytes(
                account_data[offset + 4..offset + 12].try_into().unwrap(),
            );
            return (true, withheld);
        }
        offset += 4 + ext_len;
    }
    (false, 0)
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

fn harvest_withheld_fees_if_needed(
    vault_ata: &AccountInfo,
    mint: &AccountInfo,
    token_program: &AccountInfo,
) -> ProgramResult {
    if token_program.key() != &TOKEN_2022_PROGRAM_ID || vault_ata.data_len() <= SPL_ACCOUNT_MIN_LEN {
        return Ok(());
    }
    let (has_fee_ext, withheld) = {
        let raw = vault_ata.try_borrow_data()?;
        inspect_token_2022_withheld_fees(&raw)
    };
    if !has_fee_ext || (withheld == 0 && !mint.is_writable()) {
        return Ok(());
    }
    if !mint.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    let harvest_data = [26u8, 4u8];
    let harvest_metas = [
        AccountMeta::writable(mint.key()),
        AccountMeta::writable(vault_ata.key()),
    ];
    let harvest_ix = Instruction {
        program_id: token_program.key(),
        accounts: &harvest_metas,
        data: &harvest_data,
    };
    token_cpi(&harvest_ix, &[mint, vault_ata], &[])
}

fn zero_and_close_pda(gift_pda: &AccountInfo, sponsor: &AccountInfo) -> ProgramResult {
    if gift_pda.key() == sponsor.key() {
        return Err(GiftProgramError::InvalidSponsor.into());
    }
    {
        let mut raw = gift_pda.try_borrow_mut_data()?;
        raw.fill(0);
    }
    let pda_lamports = gift_pda.lamports();
    unsafe {
        *gift_pda.borrow_mut_lamports_unchecked() = 0;
        *sponsor.borrow_mut_lamports_unchecked() = sponsor
            .lamports()
            .checked_add(pda_lamports)
            .ok_or(ProgramError::ArithmeticOverflow)?;
    }
    #[cfg(target_os = "solana")]
    {
        gift_pda.close()
    }
    #[cfg(not(target_os = "solana"))]
    {
        svm_harness::simulate_close_account_header(gift_pda)
    }
}

/// Instruction 0: `InitGift`
fn process_init_gift(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if (data.len() != 25 && data.len() != 57 && data.len() != 65) || accounts.len() < 5 {
        return Err(GiftProgramError::InvalidInstruction.into());
    }
    let [sponsor, authority, gift_pda, mint, system_program] = &accounts[..5] else {
        return Err(GiftProgramError::InvalidInstruction.into());
    };

    if !sponsor.is_signer() || !authority.is_signer() {
        return Err(GiftProgramError::Unauthorized.into());
    }
    if !sponsor.is_writable() || !gift_pda.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    check_system_program(system_program)?;

    let mut gift_id = [0u8; 16];
    gift_id.copy_from_slice(&data[0..16]);
    let expected_amount = u64::from_le_bytes(data[16..24].try_into().unwrap());
    if expected_amount == 0 {
        return Err(GiftProgramError::InvalidAmount.into());
    }

    let actual_decimals = validate_mint_decimals(mint, data[24])?;

    let mut sender = *sponsor.key();
    if data.len() >= 57 {
        sender.copy_from_slice(&data[25..57]);
        if sender == [0u8; 32] {
            return Err(GiftProgramError::InvalidInstruction.into());
        }
    }
    let expiry_slots = if data.len() == 65 {
        let custom = u64::from_le_bytes(data[57..65].try_into().unwrap());
        if custom == 0 { EXPIRY_SLOTS } else { custom }
    } else {
        EXPIRY_SLOTS
    };

    let (expected_pda, bump) = pda_find(&[GIFT_SEED, &gift_id], program_id);
    if gift_pda.key() != &expected_pda {
        return Err(GiftProgramError::InvalidPda.into());
    }
    if gift_pda.data_len() > 0 {
        return Err(GiftProgramError::AlreadyInitialized.into());
    }

    let slot = clock_get()?.slot;
    let expires_at_slot = slot
        .checked_add(expiry_slots)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    let bump_slice = [bump];
    let seeds = [
        Seed::from(GIFT_SEED),
        Seed::from(gift_id.as_slice()),
        Seed::from(bump_slice.as_slice()),
    ];
    create_pda(sponsor, gift_pda, GIFT_ESCROW_LEN, program_id, &seeds)?;

    let mut dst = gift_pda.try_borrow_mut_data()?;
    encode_escrow_state(
        &mut dst,
        &GiftEscrowData {
            version: ESCROW_VERSION_V2,
            status: STATUS_ACTIVE,
            decimals: actual_decimals,
            bump,
            gift_id,
            authority: *authority.key(),
            mint: *mint.key(),
            sponsor: *sponsor.key(),
            expected_amount,
            created_slot: slot,
            sender,
            expires_at_slot,
        },
    )?;
    Ok(())
}

/// Instructions 1 (`ClaimGift`) & 2 (`ReleaseForCancel`)
fn process_settle_gift(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 24 || accounts.len() < 7 {
        return Err(GiftProgramError::InvalidInstruction.into());
    }
    let [sponsor, authority, gift_pda, vault_ata, destination_ata, mint, token_program] =
        &accounts[..7]
    else {
        return Err(GiftProgramError::InvalidInstruction.into());
    };

    if !sponsor.is_signer() || !authority.is_signer() {
        return Err(GiftProgramError::Unauthorized.into());
    }
    if !sponsor.is_writable()
        || !gift_pda.is_writable()
        || !vault_ata.is_writable()
        || !destination_ata.is_writable()
    {
        return Err(ProgramError::InvalidAccountData);
    }
    if vault_ata.key() == destination_ata.key() {
        return Err(GiftProgramError::InvalidDestination.into());
    }
    check_token_program(token_program)?;
    if !mint.is_owned_by(token_program.key()) {
        return Err(GiftProgramError::InvalidMint.into());
    }

    let mut gift_id = [0u8; 16];
    gift_id.copy_from_slice(&data[0..16]);
    let amount = u64::from_le_bytes(data[16..24].try_into().unwrap());
    if amount == 0 {
        return Err(GiftProgramError::InvalidAmount.into());
    }

    if !gift_pda.is_owned_by(program_id) {
        return Err(GiftProgramError::InvalidPda.into());
    }

    let state = {
        let raw = gift_pda.try_borrow_data()?;
        decode_escrow_state(&raw)?
    };
    if state.status != STATUS_ACTIVE {
        return Err(GiftProgramError::NotActive.into());
    }
    if state.gift_id != gift_id {
        return Err(GiftProgramError::InvalidPda.into());
    }
    if &state.authority != authority.key() {
        return Err(GiftProgramError::Unauthorized.into());
    }
    if &state.mint != mint.key() {
        return Err(GiftProgramError::InvalidMint.into());
    }
    if &state.sponsor != sponsor.key() {
        return Err(GiftProgramError::InvalidSponsor.into());
    }

    let (expected_pda, bump) = pda_find(&[GIFT_SEED, &gift_id], program_id);
    if gift_pda.key() != &expected_pda || bump != state.bump {
        return Err(GiftProgramError::InvalidPda.into());
    }

    if !vault_ata.is_owned_by(token_program.key()) || !destination_ata.is_owned_by(token_program.key()) {
        return Err(GiftProgramError::InvalidAccountData.into());
    }
    let live_balance = {
        let vault_data = vault_ata.try_borrow_data()?;
        if vault_data.len() < SPL_ACCOUNT_MIN_LEN
            || vault_data[0..32] != state.mint
            || vault_data[32..64] != *gift_pda.key()
            || vault_data[108] != 1
        {
            return Err(GiftProgramError::InvalidAccountData.into());
        }
        u64::from_le_bytes(vault_data[64..72].try_into().unwrap())
    };
    if live_balance < amount || live_balance < state.expected_amount {
        return Err(GiftProgramError::InvalidAmount.into());
    }
    {
        let dst_data = destination_ata.try_borrow_data()?;
        if dst_data.len() < SPL_ACCOUNT_MIN_LEN
            || dst_data[0..32] != state.mint
            || dst_data[108] != 1
        {
            return Err(GiftProgramError::InvalidDestination.into());
        }
    }

    let bump_slice = [bump];
    let seeds = [
        Seed::from(GIFT_SEED),
        Seed::from(gift_id.as_slice()),
        Seed::from(bump_slice.as_slice()),
    ];
    let signer = [Signer::from(&seeds)];

    // 1. CPI TransferChecked sweeping 100% of `live_balance` so dust griefing can never leave residual balance.
    let mut transfer_data = [0u8; 10];
    transfer_data[0] = 12;
    transfer_data[1..9].copy_from_slice(&live_balance.to_le_bytes());
    transfer_data[9] = state.decimals;
    let transfer_metas = [
        AccountMeta::writable(vault_ata.key()),
        AccountMeta::readonly(mint.key()),
        AccountMeta::writable(destination_ata.key()),
        AccountMeta::readonly_signer(gift_pda.key()),
    ];
    let transfer_ix = Instruction {
        program_id: token_program.key(),
        accounts: &transfer_metas,
        data: &transfer_data,
    };
    token_cpi(
        &transfer_ix,
        &[vault_ata, mint, destination_ata, gift_pda],
        &signer,
    )?;

    // 2. Harvest Token-2022 withheld transfer fees to mint (if present) so CloseAccount never locks up.
    harvest_withheld_fees_if_needed(vault_ata, mint, token_program)?;

    // 3. CPI CloseAccount (SPL Token & Token-2022 tag = 9) — returns 100% of ATA rent to sponsor.
    let close_data = [9u8; 1];
    let close_metas = [
        AccountMeta::writable(vault_ata.key()),
        AccountMeta::writable(sponsor.key()),
        AccountMeta::readonly_signer(gift_pda.key()),
    ];
    let close_ix = Instruction {
        program_id: token_program.key(),
        accounts: &close_metas,
        data: &close_data,
    };
    token_cpi(&close_ix, &[vault_ata, sponsor, gift_pda], &signer)?;

    // 4. Zero & close GiftEscrow PDA — returns 100% of PDA rent to sponsor.
    zero_and_close_pda(gift_pda, sponsor)
}

/// Instruction 3: `ExpireClawback` (Permissionless Post-TTL Escape Hatch)
fn process_expire_clawback(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 16 || accounts.len() < 6 {
        return Err(GiftProgramError::InvalidInstruction.into());
    }
    let [sponsor, gift_pda, vault_ata, sender_ata, mint, token_program] = &accounts[..6] else {
        return Err(GiftProgramError::InvalidInstruction.into());
    };

    if !sponsor.is_writable()
        || !gift_pda.is_writable()
        || !vault_ata.is_writable()
        || !sender_ata.is_writable()
    {
        return Err(ProgramError::InvalidAccountData);
    }
    if vault_ata.key() == sender_ata.key() {
        return Err(GiftProgramError::InvalidDestination.into());
    }
    check_token_program(token_program)?;
    if !mint.is_owned_by(token_program.key()) {
        return Err(GiftProgramError::InvalidMint.into());
    }
    if !gift_pda.is_owned_by(program_id) {
        return Err(GiftProgramError::InvalidPda.into());
    }

    let mut gift_id = [0u8; 16];
    gift_id.copy_from_slice(&data[0..16]);

    let state = {
        let raw = gift_pda.try_borrow_data()?;
        decode_escrow_state(&raw)?
    };
    if state.status != STATUS_ACTIVE {
        return Err(GiftProgramError::NotActive.into());
    }
    if state.gift_id != gift_id {
        return Err(GiftProgramError::InvalidPda.into());
    }
    if &state.mint != mint.key() {
        return Err(GiftProgramError::InvalidMint.into());
    }
    if &state.sponsor != sponsor.key() {
        return Err(GiftProgramError::InvalidSponsor.into());
    }

    let (expected_pda, bump) = pda_find(&[GIFT_SEED, &gift_id], program_id);
    if gift_pda.key() != &expected_pda || bump != state.bump {
        return Err(GiftProgramError::InvalidPda.into());
    }

    let clock = clock_get()?;
    if clock.slot < state.expires_at_slot {
        return Err(GiftProgramError::NotExpired.into());
    }

    let (canonical_vault_ata, _) = pda_find(
        &[gift_pda.key(), token_program.key(), mint.key()],
        &ASSOCIATED_TOKEN_PROGRAM_ID,
    );
    let is_canonical_ata = vault_ata.key() == &canonical_vault_ata;
    let vault_initialized = !(is_canonical_ata && vault_ata.lamports() == 0 && vault_ata.data_is_empty());

    if vault_initialized {
        if !vault_ata.is_owned_by(token_program.key()) {
            return Err(GiftProgramError::InvalidAccountData.into());
        }
        let live_balance = {
            let vault_data = vault_ata.try_borrow_data()?;
            if vault_data.len() < SPL_ACCOUNT_MIN_LEN
                || vault_data[0..32] != state.mint
                || vault_data[32..64] != *gift_pda.key()
                || vault_data[108] != 1
            {
                return Err(GiftProgramError::InvalidAccountData.into());
            }
            u64::from_le_bytes(vault_data[64..72].try_into().unwrap())
        };

        if !is_canonical_ata && live_balance < state.expected_amount {
            return Err(GiftProgramError::InvalidPda.into());
        }

        let bump_slice = [bump];
        let seeds = [
            Seed::from(GIFT_SEED),
            Seed::from(gift_id.as_slice()),
            Seed::from(bump_slice.as_slice()),
        ];
        let signer = [Signer::from(&seeds)];

        if live_balance > 0 {
            if !sender_ata.is_owned_by(token_program.key()) {
                return Err(GiftProgramError::InvalidDestination.into());
            }
            {
                let dst_data = sender_ata.try_borrow_data()?;
                if dst_data.len() < SPL_ACCOUNT_MIN_LEN
                    || dst_data[0..32] != state.mint
                    || dst_data[32..64] != state.sender
                    || dst_data[108] != 1
                {
                    return Err(GiftProgramError::InvalidDestination.into());
                }
            }

            let mut transfer_data = [0u8; 10];
            transfer_data[0] = 12;
            transfer_data[1..9].copy_from_slice(&live_balance.to_le_bytes());
            transfer_data[9] = state.decimals;
            let transfer_metas = [
                AccountMeta::writable(vault_ata.key()),
                AccountMeta::readonly(mint.key()),
                AccountMeta::writable(sender_ata.key()),
                AccountMeta::readonly_signer(gift_pda.key()),
            ];
            let transfer_ix = Instruction {
                program_id: token_program.key(),
                accounts: &transfer_metas,
                data: &transfer_data,
            };
            token_cpi(
                &transfer_ix,
                &[vault_ata, mint, sender_ata, gift_pda],
                &signer,
            )?;
        }

        harvest_withheld_fees_if_needed(vault_ata, mint, token_program)?;

        let close_data = [9u8; 1];
        let close_metas = [
            AccountMeta::writable(vault_ata.key()),
            AccountMeta::writable(sponsor.key()),
            AccountMeta::readonly_signer(gift_pda.key()),
        ];
        let close_ix = Instruction {
            program_id: token_program.key(),
            accounts: &close_metas,
            data: &close_data,
        };
        token_cpi(&close_ix, &[vault_ata, sponsor, gift_pda], &signer)?;
    }

    zero_and_close_pda(gift_pda, sponsor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiftEscrowData {
    pub version: u8,
    pub status: u8,
    pub decimals: u8,
    pub bump: u8,
    pub gift_id: [u8; 16],
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub sponsor: Pubkey,
    pub expected_amount: u64,
    pub created_slot: u64,
    pub sender: Pubkey,
    pub expires_at_slot: u64,
}

pub fn encode_escrow_state(dst: &mut [u8], s: &GiftEscrowData) -> Result<(), ProgramError> {
    if dst.len() < GIFT_ESCROW_LEN {
        return Err(GiftProgramError::InvalidAccountData.into());
    }
    dst[0..8].copy_from_slice(&GIFT_DISCRIMINATOR);
    dst[8] = s.version;
    dst[9] = s.status;
    dst[10] = s.decimals;
    dst[11] = s.bump;
    dst[12..28].copy_from_slice(&s.gift_id);
    dst[28..60].copy_from_slice(&s.authority);
    dst[60..92].copy_from_slice(&s.mint);
    dst[92..124].copy_from_slice(&s.sponsor);
    dst[124..132].copy_from_slice(&s.expected_amount.to_le_bytes());
    dst[132..140].copy_from_slice(&s.created_slot.to_le_bytes());
    dst[140..172].copy_from_slice(&s.sender);
    dst[172..180].copy_from_slice(&s.expires_at_slot.to_le_bytes());
    Ok(())
}

pub fn decode_escrow_state(src: &[u8]) -> Result<GiftEscrowData, ProgramError> {
    if src.len() < GIFT_ESCROW_V1_LEN || src[0..8] != GIFT_DISCRIMINATOR {
        return Err(GiftProgramError::InvalidAccountData.into());
    }
    let version = src[8];
    if version != ESCROW_VERSION_V1 && version != ESCROW_VERSION_V2 {
        return Err(GiftProgramError::InvalidAccountData.into());
    }
    let mut gift_id = [0u8; 16];
    gift_id.copy_from_slice(&src[12..28]);
    let mut authority = [0u8; 32];
    authority.copy_from_slice(&src[28..60]);
    let mut mint = [0u8; 32];
    mint.copy_from_slice(&src[60..92]);
    let mut sponsor = [0u8; 32];
    sponsor.copy_from_slice(&src[92..124]);
    let expected_amount = u64::from_le_bytes(src[124..132].try_into().unwrap());
    let created_slot = u64::from_le_bytes(src[132..140].try_into().unwrap());

    let (sender, expires_at_slot) = if src.len() >= GIFT_ESCROW_LEN && version == ESCROW_VERSION_V2 {
        let mut snd = [0u8; 32];
        snd.copy_from_slice(&src[140..172]);
        let exp = u64::from_le_bytes(src[172..180].try_into().unwrap());
        (snd, exp)
    } else {
        (sponsor, created_slot.saturating_add(EXPIRY_SLOTS))
    };

    Ok(GiftEscrowData {
        version,
        status: src[9],
        decimals: src[10],
        bump: src[11],
        gift_id,
        authority,
        mint,
        sponsor,
        expected_amount,
        created_slot,
        sender,
        expires_at_slot,
    })
}

/// Deterministic Pinocchio SVM AccountInfo & SPL Token / Token-2022 runtime simulator for host `cargo test`
/// (compiled ONLY when `not(target_os = "solana")`; zero bytes included in SBF `.so`).
#[cfg(not(target_os = "solana"))]
pub mod svm_harness {
    use std::cell::Cell;

    use curve25519_dalek::edwards::CompressedEdwardsY;
    use pinocchio::{
        account_info::AccountInfo,
        instruction::{Instruction, Seed, Signer},
        program_error::ProgramError,
        pubkey::Pubkey,
        sysvars::clock::Clock,
        ProgramResult,
    };
    use sha2::{Digest, Sha256};

    use super::{
        inspect_token_2022_withheld_fees, ID, SPL_TOKEN_PROGRAM_ID, TOKEN_2022_ACCOUNT_TYPE_ACCOUNT,
        TOKEN_2022_EXT_TRANSFER_FEE_AMOUNT, TOKEN_2022_PROGRAM_ID,
    };

    const MAX_CAP: usize = 512;
    const TOKEN_2022_ACCOUNT_TYPE_MINT: u8 = 1;
    const TOKEN_2022_EXT_TRANSFER_FEE_CONFIG: u16 = 1;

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

        pub fn spl_mint(key: Pubkey, program_owner: Pubkey, decimals: u8, is_writable: bool) -> Self {
            let mut data = [0u8; 82];
            data[44] = decimals;
            data[45] = 1; // is_initialized = true
            Self::new(key, program_owner, rent_exempt_minimum(82), &data, false, is_writable)
        }

        pub fn token_2022_transfer_fee_mint(
            key: Pubkey,
            decimals: u8,
            fee_bps: u16,
            max_fee: u64,
            is_writable: bool,
        ) -> Self {
            // 165 padded base + 1 account_type + 4 TLV header + 24 fee config summary
            let mut data = vec![0u8; 194];
            data[44] = decimals;
            data[45] = 1;
            data[165] = TOKEN_2022_ACCOUNT_TYPE_MINT;
            data[166..168].copy_from_slice(&TOKEN_2022_EXT_TRANSFER_FEE_CONFIG.to_le_bytes());
            data[168..170].copy_from_slice(&24u16.to_le_bytes());
            data[170..172].copy_from_slice(&fee_bps.to_le_bytes());
            data[172..180].copy_from_slice(&max_fee.to_le_bytes());
            data[180..188].copy_from_slice(&0u64.to_le_bytes()); // withheld_amount on mint
            Self::new(
                key,
                TOKEN_2022_PROGRAM_ID,
                rent_exempt_minimum(data.len()),
                &data,
                false,
                is_writable,
            )
        }

        pub fn token_account(
            key: Pubkey,
            program_owner: Pubkey,
            mint: Pubkey,
            owner: Pubkey,
            amount: u64,
            is_writable: bool,
        ) -> Self {
            let mut data = [0u8; 165];
            data[0..32].copy_from_slice(&mint);
            data[32..64].copy_from_slice(&owner);
            data[64..72].copy_from_slice(&amount.to_le_bytes());
            data[108] = 1; // AccountState::Initialized
            Self::new(
                key,
                program_owner,
                rent_exempt_minimum(165),
                &data,
                false,
                is_writable,
            )
        }

        pub fn token_2022_fee_account(
            key: Pubkey,
            mint: Pubkey,
            owner: Pubkey,
            amount: u64,
            withheld_fee: u64,
            is_writable: bool,
        ) -> Self {
            let mut data = vec![0u8; 178];
            data[0..32].copy_from_slice(&mint);
            data[32..64].copy_from_slice(&owner);
            data[64..72].copy_from_slice(&amount.to_le_bytes());
            data[108] = 1;
            data[165] = TOKEN_2022_ACCOUNT_TYPE_ACCOUNT;
            data[166..168].copy_from_slice(&TOKEN_2022_EXT_TRANSFER_FEE_AMOUNT.to_le_bytes());
            data[168..170].copy_from_slice(&8u16.to_le_bytes());
            data[170..178].copy_from_slice(&withheld_fee.to_le_bytes());
            Self::new(
                key,
                TOKEN_2022_PROGRAM_ID,
                rent_exempt_minimum(data.len()),
                &data,
                false,
                is_writable,
            )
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

        pub fn token_balance(&self) -> u64 {
            u64::from_le_bytes(self.data()[64..72].try_into().unwrap())
        }

        pub fn mint_withheld_fees(&self) -> u64 {
            u64::from_le_bytes(self.data()[180..188].try_into().unwrap())
        }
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

    pub(crate) fn simulate_close_account_header(acc: &AccountInfo) -> ProgramResult {
        unsafe {
            let raw = *(acc as *const AccountInfo as *const *mut RawTestAccount);
            (*raw).owner = [0u8; 32];
            (*raw).lamports = 0;
            (*raw).data_len = 0;
        }
        Ok(())
    }

    fn signer_matches(target_key: &Pubkey, acc: &AccountInfo, signers: &[Signer]) -> bool {
        if acc.is_signer() && acc.key() == target_key {
            return true;
        }
        #[repr(C)]
        struct RawSigner<'a> {
            seeds: *const Seed<'a>,
            len: u64,
        }
        for s in signers {
            let raw = unsafe { &*(s as *const Signer as *const RawSigner) };
            let seeds = unsafe { core::slice::from_raw_parts(raw.seeds, raw.len as usize) };
            let slices: Vec<&[u8]> = seeds.iter().map(|sd| &**sd).collect();
            if create_program_address_host(&slices, &ID).as_ref() == Some(target_key) {
                return true;
            }
        }
        false
    }

    pub(crate) fn simulate_token_cpi<const ACCOUNTS: usize>(
        instruction: &Instruction,
        account_infos: &[&AccountInfo; ACCOUNTS],
        signers: &[Signer],
    ) -> ProgramResult {
        let prog = instruction.program_id;
        if prog != &SPL_TOKEN_PROGRAM_ID && prog != &TOKEN_2022_PROGRAM_ID {
            return Err(ProgramError::IncorrectProgramId);
        }
        for (meta, info) in instruction.accounts.iter().zip(account_infos.iter()) {
            if meta.pubkey != info.key() {
                return Err(ProgramError::InvalidArgument);
            }
            if meta.is_writable && !info.is_writable() {
                return Err(ProgramError::InvalidAccountData);
            }
        }

        match instruction.data {
            // TransferChecked: [12, amount(8), decimals(1)]
            d if d.len() == 10 && d[0] == 12 => {
                let src = account_infos[0];
                let mint = account_infos[1];
                let dst = account_infos[2];
                let auth = account_infos[3];
                if !src.is_writable() || !dst.is_writable() {
                    return Err(ProgramError::InvalidAccountData);
                }
                if !signer_matches(auth.key(), auth, signers) {
                    return Err(ProgramError::MissingRequiredSignature);
                }
                let amount = u64::from_le_bytes(d[1..9].try_into().unwrap());
                let decimals = d[9];
                let fee = {
                    let mdata = mint.try_borrow_data()?;
                    if mdata[44] != decimals || mdata[45] != 1 {
                        return Err(ProgramError::Custom(20)); // MintDecimalsMismatch
                    }
                    if prog == &TOKEN_2022_PROGRAM_ID
                        && mdata.len() >= 194
                        && mdata[165] == TOKEN_2022_ACCOUNT_TYPE_MINT
                    {
                        let bps = u16::from_le_bytes([mdata[170], mdata[171]]) as u128;
                        let max_f = u64::from_le_bytes(mdata[172..180].try_into().unwrap()) as u128;
                        (((amount as u128) * bps) / 10_000).min(max_f) as u64
                    } else {
                        0
                    }
                };
                {
                    let mut sdata = src.try_borrow_mut_data()?;
                    if &sdata[32..64] != auth.key().as_ref() {
                        return Err(ProgramError::Custom(4)); // OwnerMismatch
                    }
                    let cur = u64::from_le_bytes(sdata[64..72].try_into().unwrap());
                    if cur < amount {
                        return Err(ProgramError::Custom(1)); // InsufficientFunds
                    }
                    sdata[64..72].copy_from_slice(&(cur - amount).to_le_bytes());
                }
                {
                    let mut ddata = dst.try_borrow_mut_data()?;
                    let cur = u64::from_le_bytes(ddata[64..72].try_into().unwrap());
                    let net = amount - fee;
                    ddata[64..72].copy_from_slice(&(cur + net).to_le_bytes());
                    if fee > 0 && ddata.len() >= 178 {
                        let w = u64::from_le_bytes(ddata[170..178].try_into().unwrap());
                        ddata[170..178].copy_from_slice(&(w + fee).to_le_bytes());
                    }
                }
                Ok(())
            }
            // Token-2022 HarvestWithheldTokensToMint: [26, 4]
            [26, 4] => {
                if prog != &TOKEN_2022_PROGRAM_ID {
                    return Err(ProgramError::InvalidInstructionData);
                }
                let mint = account_infos[0];
                let src = account_infos[1];
                if !mint.is_writable() || !src.is_writable() {
                    return Err(ProgramError::InvalidAccountData);
                }
                let harvested = {
                    let mut sdata = src.try_borrow_mut_data()?;
                    let (has_ext, withheld) = inspect_token_2022_withheld_fees(&sdata);
                    if !has_ext {
                        return Err(ProgramError::InvalidAccountData);
                    }
                    sdata[170..178].copy_from_slice(&0u64.to_le_bytes());
                    withheld
                };
                {
                    let mut mdata = mint.try_borrow_mut_data()?;
                    if mdata.len() < 188 || mdata[165] != TOKEN_2022_ACCOUNT_TYPE_MINT {
                        return Err(ProgramError::InvalidAccountData);
                    }
                    let cur = u64::from_le_bytes(mdata[180..188].try_into().unwrap());
                    mdata[180..188].copy_from_slice(&(cur + harvested).to_le_bytes());
                }
                Ok(())
            }
            // CloseAccount: [9]
            [9] => {
                let src = account_infos[0];
                let dst = account_infos[1];
                let auth = account_infos[2];
                if !src.is_writable() || !dst.is_writable() {
                    return Err(ProgramError::InvalidAccountData);
                }
                if !signer_matches(auth.key(), auth, signers) {
                    return Err(ProgramError::MissingRequiredSignature);
                }
                {
                    let sdata = src.try_borrow_data()?;
                    if &sdata[32..64] != auth.key().as_ref() {
                        return Err(ProgramError::Custom(4));
                    }
                    let bal = u64::from_le_bytes(sdata[64..72].try_into().unwrap());
                    if bal != 0 {
                        // Real SPL Token NonNativeHasBalance (fails if 1-unit dust wasn't swept!)
                        return Err(ProgramError::Custom(17));
                    }
                    if prog == &TOKEN_2022_PROGRAM_ID {
                        let (_, withheld) = inspect_token_2022_withheld_fees(&sdata);
                        if withheld != 0 {
                            // Real Token-2022 AccountHasWithheldTransferFees!
                            return Err(ProgramError::Custom(37));
                        }
                    }
                }
                {
                    let mut sdata = src.try_borrow_mut_data()?;
                    sdata.fill(0);
                }
                let lamports = src.lamports();
                unsafe {
                    *dst.borrow_mut_lamports_unchecked() += lamports;
                }
                simulate_close_account_header(src)
            }
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_base58_32(bytes: &[u8; 32]) -> String {
        const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut digits = vec![0u8; 1];
        for &byte in bytes {
            let mut carry = byte as u32;
            for d in digits.iter_mut() {
                carry += (*d as u32) << 8;
                *d = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let mut out = String::new();
        for &byte in bytes {
            if byte == 0 {
                out.push('1');
            } else {
                break;
            }
        }
        for &d in digits.iter().rev() {
            out.push(ALPHABET[d as usize] as char);
        }
        out
    }

    #[test]
    fn program_id_matches_base58_and_enforces_entrypoint_gate() {
        assert_eq!(ID, STAMPED_GIFTS_PROGRAM_ID);
        assert_eq!(encode_base58_32(&ID), STAMPED_GIFTS_PROGRAM_ID_B58);
        assert_eq!(
            encode_base58_32(&SPL_TOKEN_PROGRAM_ID),
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        );
        assert_eq!(
            encode_base58_32(&TOKEN_2022_PROGRAM_ID),
            "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
        );
        assert_eq!(
            encode_base58_32(&ASSOCIATED_TOKEN_PROGRAM_ID),
            "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
        );

        let wrong_id: Pubkey = [0xEE; 32];
        assert_eq!(
            process_instruction(&wrong_id, &[], &[0]),
            Err(ProgramError::IncorrectProgramId)
        );
        assert_eq!(
            process_instruction(&ID, &[], &[]),
            Err(ProgramError::Custom(GiftProgramError::InvalidInstruction as u32))
        );
        assert_eq!(
            process_instruction(&ID, &[], &[99]),
            Err(ProgramError::Custom(GiftProgramError::InvalidInstruction as u32))
        );
    }

    #[test]
    fn escrow_state_roundtrip_v2_and_v1_backwards_compat() {
        let state = GiftEscrowData {
            version: ESCROW_VERSION_V2,
            status: STATUS_ACTIVE,
            decimals: 5,
            bump: 254,
            gift_id: *b"g7Xk92mPqR4v0000",
            authority: [1u8; 32],
            mint: [2u8; 32],
            sponsor: [3u8; 32],
            expected_amount: 12_315_270_000_000,
            created_slot: 345_678_901,
            sender: [4u8; 32],
            expires_at_slot: 345_678_901 + EXPIRY_SLOTS,
        };
        let mut buf = [0u8; GIFT_ESCROW_LEN];
        encode_escrow_state(&mut buf, &state).expect("encode v2");
        let decoded = decode_escrow_state(&buf).expect("decode v2");
        assert_eq!(decoded, state);

        let mut v1_buf = [0u8; GIFT_ESCROW_V1_LEN];
        v1_buf.copy_from_slice(&buf[0..GIFT_ESCROW_V1_LEN]);
        v1_buf[8] = ESCROW_VERSION_V1;
        let v1_decoded = decode_escrow_state(&v1_buf).expect("decode v1");
        assert_eq!(v1_decoded.sender, [3u8; 32]);
        assert_eq!(v1_decoded.expires_at_slot, 345_678_901 + EXPIRY_SLOTS);

        buf[0] ^= 0xff;
        assert_eq!(
            decode_escrow_state(&buf).unwrap_err(),
            ProgramError::Custom(GiftProgramError::InvalidAccountData as u32)
        );
    }

    #[test]
    fn token_2022_tlv_withheld_fee_inspector_parses_extensions() {
        let mut raw = vec![0u8; 165 + 1 + 4 + 8];
        raw[165] = TOKEN_2022_ACCOUNT_TYPE_ACCOUNT;
        raw[166..168].copy_from_slice(&TOKEN_2022_EXT_TRANSFER_FEE_AMOUNT.to_le_bytes());
        raw[168..170].copy_from_slice(&8u16.to_le_bytes());
        raw[170..178].copy_from_slice(&42_500u64.to_le_bytes());
        assert_eq!(inspect_token_2022_withheld_fees(&raw), (true, 42_500));

        let plain_spl = vec![0u8; 165];
        assert_eq!(inspect_token_2022_withheld_fees(&plain_spl), (false, 0));
    }
}
