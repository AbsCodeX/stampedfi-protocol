use pinocchio::program_error::ProgramError;
use stamped_protocol::{
    process_instruction,
    svm_harness::{find_pda_host, set_clock, TestAccount},
    StampedError, BATCH_DISCRIMINATOR, BATCH_SEED, CARD_GENOME_V1_LEN,
    HOLDER_STATUS_CLOSED_AFTER_HORIZON, HOLDER_STATUS_EXITED_BEFORE_HORIZON,
    HOLDER_STATUS_HOLDING, HOLDER_STATUS_SHIELD_2X_TRIMMED, ID, REGISTRY_DISCRIMINATOR,
    REGISTRY_LEN, REGISTRY_SEED, STAMP_DISCRIMINATOR, STAMP_RECORD_LEN, STAMP_SEED,
};

fn make_card_genome_v1(
    stamp_id: &[u8; 8],
    horizon_days: u8,
    issued_at_sec: i64,
) -> [u8; CARD_GENOME_V1_LEN] {
    let mut g = [0u8; CARD_GENOME_V1_LEN];
    g[0] = 1; // version
    g[1] = 0; // buy_call
    g[2] = 4; // Whale
    g[3] = horizon_days;
    g[4..12].copy_from_slice(stamp_id);
    g[12..44].copy_from_slice(&[0x11; 32]); // mint
    g[44..76].copy_from_slice(&[0x22; 32]); // walletCommitment
    g[76..108].copy_from_slice(&[0x33; 32]); // thesisSha256
    g[116..124].copy_from_slice(&500_000u64.to_le_bytes()); // slot
    g[124..132].copy_from_slice(&issued_at_sec.to_le_bytes()); // issuedAtUnixSec
    g[132..140].copy_from_slice(&180_000_000_00u64.to_le_bytes()); // entryMcapUsdCents
    g[140..148].copy_from_slice(&24_150u64.to_le_bytes()); // entryPriceUsdE9
    g[148..152].copy_from_slice(b"BONK");
    g
}

#[test]
fn svm_initialize_and_update_registry_rotates_admin_and_rejects_unauthorized() {
    set_clock(450_000_000, 1_795_000_000);

    let admin_1_key = [0x11; 32];
    let admin_2_key = [0x22; 32];
    let rogue_key = [0x99; 32];
    let issuer_1_key = [0x33; 32];
    let issuer_2_key = [0x44; 32];
    let treasury_1_key = [0x55; 32];
    let treasury_2_key = [0x66; 32];

    let mut admin_1 = TestAccount::system_wallet(admin_1_key, 5_000_000_000, true, true);
    let mut admin_2 = TestAccount::system_wallet(admin_2_key, 5_000_000_000, true, false);
    let mut rogue = TestAccount::system_wallet(rogue_key, 5_000_000_000, true, false);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut trailing = TestAccount::system_wallet([0xFE; 32], 0, false, false);

    let (reg_pda_key, reg_bump) = find_pda_host(&[REGISTRY_SEED], &ID);
    let mut registry_pda = TestAccount::system_wallet(reg_pda_key, 0, false, true);

    // 1. InitializeRegistry (tag = 0) with trailing Lighthouse/ComputeBudget account
    let mut init_ix = vec![0u8];
    init_ix.extend_from_slice(&issuer_1_key);
    init_ix.extend_from_slice(&treasury_1_key);
    init_ix.extend_from_slice(&500_000u64.to_le_bytes());

    process_instruction(
        &ID,
        &[
            admin_1.info(),
            registry_pda.info(),
            sys_prog.info(),
            trailing.info(),
        ],
        &init_ix,
    )
    .expect("InitializeRegistry succeeds");

    assert_eq!(registry_pda.owner(), ID);
    assert_eq!(registry_pda.data().len(), REGISTRY_LEN);
    assert_eq!(&registry_pda.data()[0..8], &REGISTRY_DISCRIMINATOR);
    assert_eq!(&registry_pda.data()[8..40], &admin_1_key);
    assert_eq!(&registry_pda.data()[40..72], &issuer_1_key);
    assert_eq!(&registry_pda.data()[72..104], &treasury_1_key);
    assert_eq!(registry_pda.data()[120], reg_bump);

    // 2. Unauthorized signer rejected on UpdateRegistry (tag = 4)
    let mut update_ix = vec![4u8];
    update_ix.extend_from_slice(&admin_2_key);
    update_ix.extend_from_slice(&issuer_2_key);
    update_ix.extend_from_slice(&treasury_2_key);
    update_ix.extend_from_slice(&750_000u64.to_le_bytes());

    assert_eq!(
        process_instruction(&ID, &[rogue.info(), registry_pda.info()], &update_ix),
        Err(ProgramError::Custom(StampedError::Unauthorized as u32))
    );

    // 3. Authorized admin_1 rotates admin -> admin_2, issuer -> issuer_2, treasury -> treasury_2
    process_instruction(
        &ID,
        &[admin_1.info(), registry_pda.info(), trailing.info()],
        &update_ix,
    )
    .expect("UpdateRegistry by admin_1 succeeds");

    assert_eq!(&registry_pda.data()[8..40], &admin_2_key);
    assert_eq!(&registry_pda.data()[40..72], &issuer_2_key);
    assert_eq!(&registry_pda.data()[72..104], &treasury_2_key);
    assert_eq!(
        u64::from_le_bytes(registry_pda.data()[104..112].try_into().unwrap()),
        750_000
    );

    // 4. Former admin_1 can no longer update after rotation; new admin_2 CAN update!
    assert_eq!(
        process_instruction(&ID, &[admin_1.info(), registry_pda.info()], &update_ix),
        Err(ProgramError::Custom(StampedError::Unauthorized as u32))
    );
    process_instruction(&ID, &[admin_2.info(), registry_pda.info()], &update_ix)
        .expect("New admin_2 authorized after rotation");
}

#[test]
fn svm_mint_atomic_stamp_merkle_batch_and_holder_status_monotonicity_and_horizon_clock() {
    let base_ts = 1_795_000_000i64;
    set_clock(450_000_000, base_ts);

    let admin_key = [0x11; 32];
    let issuer_key = [0x33; 32];
    let caller_key = [0x44; 32];
    let treasury_key = [0x55; 32];

    let mut admin = TestAccount::system_wallet(admin_key, 10_000_000_000, true, true);
    let mut issuer = TestAccount::system_wallet(issuer_key, 2_000_000_000, true, false);
    let mut caller = TestAccount::system_wallet(caller_key, 1_000_000_000, true, false);
    let mut treasury = TestAccount::system_wallet(treasury_key, 1_000_000_000, false, true);
    let mut sys_prog = TestAccount::program(pinocchio_system::ID);
    let mut trailing = TestAccount::system_wallet([0xFE; 32], 0, false, false);

    let (reg_pda_key, _) = find_pda_host(&[REGISTRY_SEED], &ID);
    let mut registry_pda = TestAccount::system_wallet(reg_pda_key, 0, false, true);

    let b2b_fee = 500_000u64;
    let mut init_ix = vec![0u8];
    init_ix.extend_from_slice(&issuer_key);
    init_ix.extend_from_slice(&treasury_key);
    init_ix.extend_from_slice(&b2b_fee.to_le_bytes());
    process_instruction(
        &ID,
        &[admin.info(), registry_pda.info(), sys_prog.info()],
        &init_ix,
    )
    .unwrap();

    // 1. MintAtomicStamp A (partner_id = 42 -> transfers b2b_fee to treasury, 7-day horizon)
    let stamp_a_id = b"k9X2mP4q";
    let (stamp_a_key, stamp_a_bump) = find_pda_host(&[STAMP_SEED, stamp_a_id], &ID);
    let mut stamp_a_pda = TestAccount::system_wallet(stamp_a_key, 0, false, true);
    let genome_a = make_card_genome_v1(stamp_a_id, 7, base_ts);

    let mut mint_a_ix = vec![1u8];
    mint_a_ix.extend_from_slice(&42u16.to_le_bytes());
    mint_a_ix.extend_from_slice(&genome_a);

    let treasury_before = treasury.lamports();
    process_instruction(
        &ID,
        &[
            admin.info(),
            issuer.info(),
            caller.info(),
            registry_pda.info(),
            stamp_a_pda.info(),
            treasury.info(),
            sys_prog.info(),
            trailing.info(),
        ],
        &mint_a_ix,
    )
    .expect("MintAtomicStamp A succeeds");

    assert_eq!(treasury.lamports(), treasury_before + b2b_fee);
    assert_eq!(stamp_a_pda.data().len(), STAMP_RECORD_LEN);
    assert_eq!(&stamp_a_pda.data()[0..8], &STAMP_DISCRIMINATOR);
    assert_eq!(stamp_a_pda.data()[226], HOLDER_STATUS_HOLDING);
    assert_eq!(stamp_a_pda.data()[227], stamp_a_bump);

    // 2. MintAtomicStamp B (partner_id = 0 -> native free stamp)
    let stamp_b_id = b"Sl4b9Q2w";
    let (stamp_b_key, _) = find_pda_host(&[STAMP_SEED, stamp_b_id], &ID);
    let mut stamp_b_pda = TestAccount::system_wallet(stamp_b_key, 0, false, true);
    let genome_b = make_card_genome_v1(stamp_b_id, 7, base_ts);

    let mut mint_b_ix = vec![1u8];
    mint_b_ix.extend_from_slice(&0u16.to_le_bytes());
    mint_b_ix.extend_from_slice(&genome_b);

    process_instruction(
        &ID,
        &[
            admin.info(),
            issuer.info(),
            caller.info(),
            registry_pda.info(),
            stamp_b_pda.info(),
            treasury.info(),
            sys_prog.info(),
        ],
        &mint_b_ix,
    )
    .expect("MintAtomicStamp B succeeds");
    assert_eq!(
        u64::from_le_bytes(registry_pda.data()[112..120].try_into().unwrap()),
        2
    );

    // 3. AnchorMerkleBatch (tag = 2)
    let (batch_key, _) = find_pda_host(&[BATCH_SEED, &1u64.to_le_bytes()], &ID);
    let mut batch_pda = TestAccount::system_wallet(batch_key, 0, false, true);
    let mut batch_ix = vec![2u8];
    batch_ix.extend_from_slice(&1u64.to_le_bytes());
    batch_ix.extend_from_slice(&[0xAB; 32]);
    batch_ix.extend_from_slice(&128u32.to_le_bytes());
    process_instruction(
        &ID,
        &[
            admin.info(),
            issuer.info(),
            registry_pda.info(),
            batch_pda.info(),
            sys_prog.info(),
        ],
        &batch_ix,
    )
    .expect("AnchorMerkleBatch succeeds");
    assert_eq!(&batch_pda.data()[0..8], &BATCH_DISCRIMINATOR);

    // 4. Spoofed stamp_pda key (owned by ID, valid discriminator, wrong PDA address for stored stamp_id) rejected!
    let mut spoof_stamp = TestAccount::new([0xCC; 32], ID, 2_000_000, stamp_a_pda.data(), false, true);
    let mut slash_ix = vec![3u8, HOLDER_STATUS_EXITED_BEFORE_HORIZON];
    slash_ix.extend_from_slice(&[0xDE; 32]);
    assert_eq!(
        process_instruction(
            &ID,
            &[issuer.info(), registry_pda.info(), spoof_stamp.info()],
            &slash_ix,
        ),
        Err(ProgramError::Custom(StampedError::InvalidPda as u32))
    );

    // 5. Stamp B transitions to ExitedBeforeHorizon (3) and is permanently terminal!
    process_instruction(
        &ID,
        &[issuer.info(), registry_pda.info(), stamp_b_pda.info()],
        &slash_ix,
    )
    .expect("UpdateHolderStatus -> ExitedBeforeHorizon succeeds");
    assert_eq!(stamp_b_pda.data()[226], HOLDER_STATUS_EXITED_BEFORE_HORIZON);

    let mut revert_ix = vec![3u8, HOLDER_STATUS_HOLDING];
    revert_ix.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        process_instruction(
            &ID,
            &[issuer.info(), registry_pda.info(), stamp_b_pda.info()],
            &revert_ix,
        ),
        Err(ProgramError::Custom(StampedError::InvalidHolderStatus as u32))
    );

    // 6. Stamp A: Shield2xTrimmed (2) succeeds before horizon; ClosedAfterHorizon (4) rejected until 7 days elapse!
    let mut trim_ix = vec![3u8, HOLDER_STATUS_SHIELD_2X_TRIMMED];
    trim_ix.extend_from_slice(&[0x22; 32]);
    process_instruction(
        &ID,
        &[issuer.info(), registry_pda.info(), stamp_a_pda.info()],
        &trim_ix,
    )
    .expect("Shield2xTrimmed succeeds before horizon");

    let mut complete_ix = vec![3u8, HOLDER_STATUS_CLOSED_AFTER_HORIZON];
    complete_ix.extend_from_slice(&[0x44; 32]);
    set_clock(450_500_000, base_ts + 7 * 86_400 - 1);
    assert_eq!(
        process_instruction(
            &ID,
            &[issuer.info(), registry_pda.info(), stamp_a_pda.info()],
            &complete_ix,
        ),
        Err(ProgramError::Custom(StampedError::HorizonNotElapsed as u32))
    );

    // Advance Clock to exact 7-day horizon -> ClosedAfterHorizon succeeds!
    set_clock(451_512_000, base_ts + 7 * 86_400);
    process_instruction(
        &ID,
        &[
            issuer.info(),
            registry_pda.info(),
            stamp_a_pda.info(),
            trailing.info(),
        ],
        &complete_ix,
    )
    .expect("ClosedAfterHorizon succeeds once 7-day Clock horizon has elapsed");
    assert_eq!(stamp_a_pda.data()[226], HOLDER_STATUS_CLOSED_AFTER_HORIZON);
}
