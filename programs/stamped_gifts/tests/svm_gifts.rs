use pinocchio::{program_error::ProgramError, pubkey::Pubkey};
use stamped_gifts::{
    decode_escrow_state, process_instruction,
    svm_harness::{find_pda_host, set_clock, TestAccount},
    GiftProgramError, ASSOCIATED_TOKEN_PROGRAM_ID, ESCROW_VERSION_V2, EXPIRY_SLOTS,
    GIFT_ESCROW_LEN, GIFT_SEED, ID, SPL_TOKEN_PROGRAM_ID, STATUS_ACTIVE, TOKEN_2022_PROGRAM_ID,
};

fn derive_ata(owner: &Pubkey, token_program: &Pubkey, mint: &Pubkey) -> Pubkey {
    find_pda_host(&[owner, token_program, mint], &ASSOCIATED_TOKEN_PROGRAM_ID).0
}

#[test]
fn svm_init_gift_6dec_usdc_5dec_bonk_wrong_decimals_and_writable_checks() {
    set_clock(450_000_000, 1_795_000_000);

    let sponsor_key = [0x11; 32];
    let auth_key = [0x22; 32];
    let usdc_mint_key = [0x33; 32];
    let bonk_mint_key = [0x44; 32];
    let trailing_key = [0x99; 32];

    let mut sponsor = TestAccount::system_wallet(sponsor_key, 10_000_000_000, true, true);
    let mut authority = TestAccount::system_wallet(auth_key, 1_000_000_000, true, false);
    let mut usdc_mint = TestAccount::spl_mint(usdc_mint_key, SPL_TOKEN_PROGRAM_ID, 6, false);
    let mut bonk_mint = TestAccount::spl_mint(bonk_mint_key, SPL_TOKEN_PROGRAM_ID, 5, false);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut trailing = TestAccount::system_wallet(trailing_key, 0, false, false);

    // 1. 6-decimal USDC InitGift succeeds (+ trailing account tolerated)
    let gift_usdc = *b"usdc_gift_000001";
    let (pda_usdc_key, bump_usdc) = find_pda_host(&[GIFT_SEED, &gift_usdc], &ID);
    let mut pda_usdc = TestAccount::system_wallet(pda_usdc_key, 0, false, true);

    let mut ix_usdc = vec![0u8];
    ix_usdc.extend_from_slice(&gift_usdc);
    ix_usdc.extend_from_slice(&5_000_000u64.to_le_bytes());
    ix_usdc.push(6u8);

    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            pda_usdc.info(),
            usdc_mint.info(),
            sys_prog.info(),
            trailing.info(),
        ],
        &ix_usdc,
    )
    .expect("InitGift 6-decimal USDC succeeds");

    assert_eq!(pda_usdc.owner(), ID);
    assert_eq!(pda_usdc.data().len(), GIFT_ESCROW_LEN);
    let state_usdc = decode_escrow_state(pda_usdc.data()).unwrap();
    assert_eq!(state_usdc.version, ESCROW_VERSION_V2);
    assert_eq!(state_usdc.status, STATUS_ACTIVE);
    assert_eq!(state_usdc.decimals, 6);
    assert_eq!(state_usdc.bump, bump_usdc);
    assert_eq!(state_usdc.expected_amount, 5_000_000);
    assert_eq!(state_usdc.sender, sponsor_key);
    assert_eq!(state_usdc.expires_at_slot, 450_000_000 + EXPIRY_SLOTS);

    // 2. 5-decimal BONK InitGift succeeds
    let gift_bonk = *b"bonk_gift_000002";
    let (pda_bonk_key, _) = find_pda_host(&[GIFT_SEED, &gift_bonk], &ID);
    let mut pda_bonk = TestAccount::system_wallet(pda_bonk_key, 0, false, true);

    let mut ix_bonk = vec![0u8];
    ix_bonk.extend_from_slice(&gift_bonk);
    ix_bonk.extend_from_slice(&250_000_000_000u64.to_le_bytes());
    ix_bonk.push(5u8);

    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            pda_bonk.info(),
            bonk_mint.info(),
            sys_prog.info(),
        ],
        &ix_bonk,
    )
    .expect("InitGift 5-decimal BONK succeeds");
    assert_eq!(decode_escrow_state(pda_bonk.data()).unwrap().decimals, 5);

    // 3. Wrong decimals (passing 9 for 6-decimal USDC) rejected with InvalidMint
    let gift_bad = *b"bad_dec_gift_003";
    let (pda_bad_key, _) = find_pda_host(&[GIFT_SEED, &gift_bad], &ID);
    let mut pda_bad = TestAccount::system_wallet(pda_bad_key, 0, false, true);

    let mut ix_bad = vec![0u8];
    ix_bad.extend_from_slice(&gift_bad);
    ix_bad.extend_from_slice(&5_000_000u64.to_le_bytes());
    ix_bad.push(9u8);

    assert_eq!(
        process_instruction(
            &ID,
            &[
                sponsor.info(),
                authority.info(),
                pda_bad.info(),
                usdc_mint.info(),
                sys_prog.info(),
            ],
            &ix_bad,
        ),
        Err(ProgramError::Custom(GiftProgramError::InvalidMint as u32))
    );

    // 4. Readonly gift_pda rejected with InvalidAccountData
    let mut pda_ro = TestAccount::system_wallet(pda_bad_key, 0, false, false);
    ix_bad[25] = 6u8;
    assert_eq!(
        process_instruction(
            &ID,
            &[
                sponsor.info(),
                authority.info(),
                pda_ro.info(),
                usdc_mint.info(),
                sys_prog.info(),
            ],
            &ix_bad,
        ),
        Err(ProgramError::InvalidAccountData)
    );
}

#[test]
fn svm_claim_gift_sweeps_1_unit_dust_griefing_and_recovers_100_percent_rent() {
    set_clock(450_000_100, 1_795_000_040);

    let sponsor_key = [0x11; 32];
    let auth_key = [0x22; 32];
    let recipient_key = [0x55; 32];
    let usdc_mint_key = [0x33; 32];

    let initial_sponsor_lamports = 10_000_000_000u64;
    let mut sponsor = TestAccount::system_wallet(sponsor_key, initial_sponsor_lamports, true, true);
    let mut authority = TestAccount::system_wallet(auth_key, 1_000_000_000, true, false);
    let mut usdc_mint = TestAccount::spl_mint(usdc_mint_key, SPL_TOKEN_PROGRAM_ID, 6, false);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut token_prog = TestAccount::program(SPL_TOKEN_PROGRAM_ID);

    let gift_id = *b"dust_grief_00001";
    let (gift_pda_key, _) = find_pda_host(&[GIFT_SEED, &gift_id], &ID);
    let mut gift_pda = TestAccount::system_wallet(gift_pda_key, 0, false, true);
    let expected_amount = 10_000_000u64;

    let mut init_ix = vec![0u8];
    init_ix.extend_from_slice(&gift_id);
    init_ix.extend_from_slice(&expected_amount.to_le_bytes());
    init_ix.push(6u8);
    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            gift_pda.info(),
            usdc_mint.info(),
            sys_prog.info(),
        ],
        &init_ix,
    )
    .unwrap();

    // Vault ATA holds expected_amount + 1 unit of dust injected by griefer!
    let vault_ata_key = derive_ata(&gift_pda_key, &SPL_TOKEN_PROGRAM_ID, &usdc_mint_key);
    let recipient_ata_key = derive_ata(&recipient_key, &SPL_TOKEN_PROGRAM_ID, &usdc_mint_key);
    let mut vault_ata = TestAccount::token_account(
        vault_ata_key,
        SPL_TOKEN_PROGRAM_ID,
        usdc_mint_key,
        gift_pda_key,
        expected_amount + 1,
        true,
    );
    let mut recipient_ata = TestAccount::token_account(
        recipient_ata_key,
        SPL_TOKEN_PROGRAM_ID,
        usdc_mint_key,
        recipient_key,
        0,
        true,
    );
    let ata_rent = vault_ata.lamports();

    // Readonly destination_ata must be rejected before any CPI or unsafe lamport mutation!
    recipient_ata.set_flags(false, false);
    let mut claim_ix = vec![1u8];
    claim_ix.extend_from_slice(&gift_id);
    claim_ix.extend_from_slice(&expected_amount.to_le_bytes());
    assert_eq!(
        process_instruction(
            &ID,
            &[
                sponsor.info(),
                authority.info(),
                gift_pda.info(),
                vault_ata.info(),
                recipient_ata.info(),
                usdc_mint.info(),
                token_prog.info(),
            ],
            &claim_ix,
        ),
        Err(ProgramError::InvalidAccountData)
    );

    // Writable ClaimGift sweeps full `live_balance` (expected_amount + 1) and closes both accounts!
    recipient_ata.set_flags(false, true);
    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            gift_pda.info(),
            vault_ata.info(),
            recipient_ata.info(),
            usdc_mint.info(),
            token_prog.info(),
        ],
        &claim_ix,
    )
    .expect("ClaimGift sweeps dust and closes cleanly");

    assert_eq!(recipient_ata.token_balance(), expected_amount + 1);
    assert_eq!(vault_ata.lamports(), 0);
    assert_eq!(vault_ata.data().len(), 0);
    assert_eq!(gift_pda.lamports(), 0);
    assert_eq!(gift_pda.data().len(), 0);
    assert_eq!(gift_pda.owner(), pinocchio_system::ID);
    assert_eq!(sponsor.lamports(), initial_sponsor_lamports + ata_rent);
}

#[test]
fn svm_token_2022_transfer_fee_harvests_withheld_tokens_and_closes_vault() {
    set_clock(450_000_200, 1_795_000_080);

    let sponsor_key = [0x11; 32];
    let auth_key = [0x22; 32];
    let recipient_key = [0x55; 32];
    let t22_mint_key = [0x77; 32];

    let mut sponsor = TestAccount::system_wallet(sponsor_key, 10_000_000_000, true, true);
    let mut authority = TestAccount::system_wallet(auth_key, 1_000_000_000, true, false);
    let mut t22_mint =
        TestAccount::token_2022_transfer_fee_mint(t22_mint_key, 6, 500, 1_000_000_000, true);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut t22_prog = TestAccount::program(TOKEN_2022_PROGRAM_ID);

    let gift_id = *b"t22_fee_gift_001";
    let (gift_pda_key, _) = find_pda_host(&[GIFT_SEED, &gift_id], &ID);
    let mut gift_pda = TestAccount::system_wallet(gift_pda_key, 0, false, true);
    let net_expected = 950_000u64;

    let mut init_ix = vec![0u8];
    init_ix.extend_from_slice(&gift_id);
    init_ix.extend_from_slice(&net_expected.to_le_bytes());
    init_ix.push(6u8);
    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            gift_pda.info(),
            t22_mint.info(),
            sys_prog.info(),
        ],
        &init_ix,
    )
    .unwrap();

    // Vault ATA holds 950_000 spendable + 50_000 withheld transfer fees from inbound swap!
    let vault_ata_key = derive_ata(&gift_pda_key, &TOKEN_2022_PROGRAM_ID, &t22_mint_key);
    let recipient_ata_key = derive_ata(&recipient_key, &TOKEN_2022_PROGRAM_ID, &t22_mint_key);
    let mut vault_ata = TestAccount::token_2022_fee_account(
        vault_ata_key,
        t22_mint_key,
        gift_pda_key,
        net_expected,
        50_000,
        true,
    );
    let mut recipient_ata = TestAccount::token_2022_fee_account(
        recipient_ata_key,
        t22_mint_key,
        recipient_key,
        0,
        0,
        true,
    );

    let mut cancel_ix = vec![2u8]; // ReleaseForCancel
    cancel_ix.extend_from_slice(&gift_id);
    cancel_ix.extend_from_slice(&net_expected.to_le_bytes());

    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            gift_pda.info(),
            vault_ata.info(),
            recipient_ata.info(),
            t22_mint.info(),
            t22_prog.info(),
        ],
        &cancel_ix,
    )
    .expect("Token-2022 ReleaseForCancel harvests 50_000 withheld fees to mint and closes vault");

    assert_eq!(t22_mint.mint_withheld_fees(), 50_000);
    assert_eq!(recipient_ata.token_balance(), 902_500);
    assert_eq!(vault_ata.lamports(), 0);
    assert_eq!(gift_pda.lamports(), 0);
}

#[test]
fn svm_expire_clawback_rejects_early_and_recovers_permissionlessly_to_sender() {
    let start_slot = 450_000_000u64;
    set_clock(start_slot, 1_795_000_000);

    let sponsor_key = [0x11; 32];
    let auth_key = [0x22; 32];
    let sender_key = [0x66; 32];
    let attacker_key = [0x88; 32];
    let bonk_mint_key = [0x44; 32];

    let mut sponsor = TestAccount::system_wallet(sponsor_key, 10_000_000_000, true, true);
    let mut authority = TestAccount::system_wallet(auth_key, 1_000_000_000, true, false);
    let mut bonk_mint = TestAccount::spl_mint(bonk_mint_key, SPL_TOKEN_PROGRAM_ID, 5, false);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut token_prog = TestAccount::program(SPL_TOKEN_PROGRAM_ID);

    let gift_id = *b"clawback_gift_01";
    let (gift_pda_key, _) = find_pda_host(&[GIFT_SEED, &gift_id], &ID);
    let mut gift_pda = TestAccount::system_wallet(gift_pda_key, 0, false, true);
    let amount = 50_000_000u64;
    let custom_expiry_slots = 500u64;

    let mut init_ix = vec![0u8];
    init_ix.extend_from_slice(&gift_id);
    init_ix.extend_from_slice(&amount.to_le_bytes());
    init_ix.push(5u8);
    init_ix.extend_from_slice(&sender_key);
    init_ix.extend_from_slice(&custom_expiry_slots.to_le_bytes());

    process_instruction(
        &ID,
        &[
            sponsor.info(),
            authority.info(),
            gift_pda.info(),
            bonk_mint.info(),
            sys_prog.info(),
        ],
        &init_ix,
    )
    .unwrap();

    // Sponsor is NOT a signer during permissionless ExpireClawback!
    sponsor.set_flags(false, true);

    let vault_ata_key = derive_ata(&gift_pda_key, &SPL_TOKEN_PROGRAM_ID, &bonk_mint_key);
    let sender_ata_key = derive_ata(&sender_key, &SPL_TOKEN_PROGRAM_ID, &bonk_mint_key);
    let attacker_ata_key = derive_ata(&attacker_key, &SPL_TOKEN_PROGRAM_ID, &bonk_mint_key);

    let mut vault_ata = TestAccount::token_account(
        vault_ata_key,
        SPL_TOKEN_PROGRAM_ID,
        bonk_mint_key,
        gift_pda_key,
        amount + 3,
        true,
    );
    let mut sender_ata = TestAccount::token_account(
        sender_ata_key,
        SPL_TOKEN_PROGRAM_ID,
        bonk_mint_key,
        sender_key,
        0,
        true,
    );
    let mut attacker_ata = TestAccount::token_account(
        attacker_ata_key,
        SPL_TOKEN_PROGRAM_ID,
        bonk_mint_key,
        attacker_key,
        0,
        true,
    );

    let mut claw_ix = vec![3u8];
    claw_ix.extend_from_slice(&gift_id);

    // 1. Before expiry slot -> NotExpired
    set_clock(start_slot + custom_expiry_slots - 1, 1_795_000_199);
    assert_eq!(
        process_instruction(
            &ID,
            &[
                sponsor.info(),
                gift_pda.info(),
                vault_ata.info(),
                sender_ata.info(),
                bonk_mint.info(),
                token_prog.info(),
            ],
            &claw_ix,
        ),
        Err(ProgramError::Custom(GiftProgramError::NotExpired as u32))
    );

    // 2. At expiry slot: attacker passing their own ATA rejected with InvalidDestination
    set_clock(start_slot + custom_expiry_slots, 1_795_000_200);
    assert_eq!(
        process_instruction(
            &ID,
            &[
                sponsor.info(),
                gift_pda.info(),
                vault_ata.info(),
                attacker_ata.info(),
                bonk_mint.info(),
                token_prog.info(),
            ],
            &claw_ix,
        ),
        Err(ProgramError::Custom(GiftProgramError::InvalidDestination as u32))
    );

    // 3. Permissionless recovery sweeps tokens -> sender_ata and rent -> sponsor!
    let sponsor_before = sponsor.lamports();
    let pda_rent = gift_pda.lamports();
    let ata_rent = vault_ata.lamports();

    process_instruction(
        &ID,
        &[
            sponsor.info(),
            gift_pda.info(),
            vault_ata.info(),
            sender_ata.info(),
            bonk_mint.info(),
            token_prog.info(),
        ],
        &claw_ix,
    )
    .expect("permissionless ExpireClawback succeeds");

    assert_eq!(sender_ata.token_balance(), amount + 3);
    assert_eq!(sponsor.lamports(), sponsor_before + pda_rent + ata_rent);
    assert_eq!(vault_ata.lamports(), 0);
    assert_eq!(gift_pda.lamports(), 0);
}
