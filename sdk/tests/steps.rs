// The rules the program and the client share for a moment in three steps: the stage byte, the slot of a step and its window, how far back a chain value is, and the hash of an action.
// The program and the client both call these, so a test here holds for both.



use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_nostd_sha256::hashv;
use vector_tunneling_sdk::{
    action_of, depth, forward, in_window, slot_drawn, ActionHash, Identity, Stage, Tunnel,
    ACTION_AT, KEY4_AT, STAGE_AT, STATE_LEN,
};



#[test]
fn the_state_holds_the_stage_and_the_action_after_key_4() {
    assert_eq!(KEY4_AT, 72);
    assert_eq!(STAGE_AT, 104);
    assert_eq!(ACTION_AT, 105);
    assert_eq!(STATE_LEN, 137);
}



#[test]
fn a_stage_byte_gives_back_the_stage_it_was_made_of() {
    assert_eq!(Stage::IDLE.to_byte(), 0);
    assert_eq!(Stage::from_byte(0), Some(Stage::IDLE));
    for step in 1..=2 {
        for first in 1..=2 {
            for d0 in 1..=4 {
                for d1 in 1..=4 {
                    let stage = Stage {
                        step,
                        first,
                        depths: [d0, d1],
                    };
                    assert_eq!(Stage::from_byte(stage.to_byte()), Some(stage), "{stage:?}");
                }
            }
        }
    }
}



#[test]
fn a_stage_byte_that_names_no_stage_is_refused() {
    // step 3 does not exist, the top bit is never set, and no step means nothing else is set either.
    for byte in [3, 7, 0x80, 0x81, 0b100, 0b1000, 0b10_0000] {
        assert_eq!(Stage::from_byte(byte), None, "{byte:#b}");
    }
}



#[test]
fn a_step_may_land_from_its_drawn_slot_to_late_slots_after_it_in_every_span() {
    for (slot, open) in [
        (4, false),
        (5, true),
        (13, true),
        (14, false),
        (37, true),
        (45, true),
        (46, false),
    ] {
        assert_eq!(in_window(slot, 5, 32, 8), open, "slot {slot} with x 5");
    }
    // A window that runs past the end of one span goes on at the start of the next.
    for (slot, open) in [
        (27, false),
        (28, true),
        (31, true),
        (32, true),
        (36, true),
        (37, false),
        (60, true),
    ] {
        assert_eq!(in_window(slot, 28, 32, 8), open, "slot {slot} with x 28");
    }
}



#[test]
fn the_drawn_slot_is_the_hash_of_the_step_the_round_and_both_values() {
    let tunnel = Address::new_from_array([7; 32]);
    let randomness = [3; 32];
    let values = [[1; 32], [2; 32]];
    for step in [2u8, 3] {
        let draw = hashv(&[
            b"vector-tunnel/slot",
            tunnel.as_ref(),
            &[step],
            &randomness,
            &values[0],
            &values[1],
        ]);
        let draw = u64::from_be_bytes(*draw.first_chunk().unwrap());
        for span in [1u32, 2, 32, 128] {
            let x = slot_drawn(&tunnel, step, &randomness, &values, span);
            assert_eq!(x, draw % u64::from(span));
            assert!(x < u64::from(span));
        }
    }
}


#[test]
fn how_far_back_a_value_is_counts_one_to_four_hashes() {
    let chain: Vec<[u8; 32]> = (0..=6).map(|k| forward(&[9; 32], k)).collect();
    let end = chain[6];
    for back in 1..=4 {
        assert_eq!(depth(&chain[6 - back], &end), Some(back as u8));
    }
    assert_eq!(depth(&chain[1], &end), None);
    assert_eq!(depth(&end, &end), None);
    assert_eq!(forward(&chain[2], 3), chain[5]);
}



fn hash(tunnel: &Address, run: &[([u8; 32], Vec<[u8; 32]>, Vec<u8>)]) -> [u8; 32] {
    let mut action = ActionHash::new(tunnel);
    for (program, accounts, data) in run {
        action.instruction(program, accounts.len() as u8, data);
        for account in accounts {
            action.account(account);
        }
    }
    action.finish()
}


#[test]
fn the_hash_of_an_action_changes_with_each_program_account_data_and_their_order() {
    let tunnel = Address::new_from_array([5; 32]);
    let one = ([1; 32], vec![[2; 32], [3; 32]], vec![4, 5]);
    let base = hash(&tunnel, &[one.clone()]);
    assert_eq!(base, hash(&tunnel, &[one.clone()]));
    let others = [
        hash(&Address::new_from_array([6; 32]), &[one.clone()]),
        hash(&tunnel, &[([9; 32], one.1.clone(), one.2.clone())]),
        hash(&tunnel, &[([1; 32], vec![[3; 32], [2; 32]], one.2.clone())]),
        hash(&tunnel, &[([1; 32], vec![[2; 32]], one.2.clone())]),
        hash(&tunnel, &[([1; 32], one.1.clone(), vec![4, 6])]),
        hash(&tunnel, &[([1; 32], one.1.clone(), vec![4, 5, 0])]),
        hash(&tunnel, &[one.clone(), one.clone()]),
    ];
    for other in others {
        assert_ne!(other, base);
    }
}


#[test]
fn the_client_hashes_the_instructions_it_will_run_as_the_program_reads_them() {
    let tunnel = Address::new_from_array([5; 32]);
    let run = [
        Instruction {
            program_id: Address::new_from_array([1; 32]),
            accounts: vec![
                AccountMeta::new([2; 32].into(), true),
                AccountMeta::new_readonly([3; 32].into(), false),
            ],
            data: vec![4, 5],
        },
        Instruction {
            program_id: Address::new_from_array([8; 32]),
            accounts: vec![AccountMeta::new([3; 32].into(), false)],
            data: vec![],
        },
    ];
    let expected = hash(
        &tunnel,
        &[
            ([1; 32], vec![[2; 32], [3; 32]], vec![4, 5]),
            ([8; 32], vec![[3; 32]], vec![]),
        ],
    );
    assert_eq!(action_of(&tunnel, &run), expected);
    // the signer and writable flags of an account are not in the hash.
    let mut flags = run.clone();
    flags[0].accounts[0] = AccountMeta::new_readonly([2; 32].into(), false);
    assert_eq!(action_of(&tunnel, &flags), expected);
}



fn identity(span: u32, late: u32, life: u32) -> Vec<u8> {
    let accounts: Vec<Address> = (10..15).map(|n| Address::new_from_array([n; 32])).collect();
    Tunnel::new(
        0,
        [[1; 32], [0; 32]],
        &Address::new_from_array([99; 32]),
        16,
        3,
        span,
        late,
        life,
        1,
        &accounts,
    )
    .unwrap()
    .identity_bytes()
    .to_vec()
}



#[test]
fn an_identity_names_its_span_its_late_slots_and_its_life() {
    let tunnel = Address::new_from_array([5; 32]);
    let held = identity(32, 8, 20);
    let key = Identity::parse(&tunnel, &held).unwrap();
    assert_eq!((key.odds, key.window), (16, 3));
    assert_eq!((key.span, key.late, key.life), (32, 8, 20));
    assert_eq!((key.stage, *key.action), (0, [0; 32]));
    assert_eq!(held.len(), usize::from(STATE_LEN) + 8 + 4 * 4 + 1 + 5 * 32);
    // a span of 0, a window as long as the span and a life of 0 are refused: no step could keep to them.
    for (span, late, life) in [(0, 0, 20), (32, 32, 20), (32, 8, 0)] {
        assert_eq!(Identity::parse(&tunnel, &identity(span, late, life)), None);
    }
}



#[test]
fn the_hash_of_an_action_holds_the_length_of_each_instructions_data() {
    // the chain the program on Edgenet works out, written here byte by byte: tag and tunnel, then program, number of accounts, length of the data and the data, then each account.
    let tunnel = Address::new_from_array([5; 32]);
    let start = hashv(&[b"vector-tunnel/action", tunnel.as_ref()]);
    let instruction = hashv(&[&start, &[1; 32], &[2], &2u32.to_le_bytes(), &[4, 5]]);
    let account = hashv(&[&instruction, &[2; 32]]);
    let expected = hashv(&[&account, &[3; 32]]);
    let run = [([1; 32], vec![[2; 32], [3; 32]], vec![4, 5])];
    assert_eq!(hash(&tunnel, &run), expected);
}


#[test]
fn an_identity_whose_stage_byte_names_no_stage_is_refused() {
    let tunnel = Address::new_from_array([5; 32]);
    let mut held = identity(32, 8, 20);
    assert!(Identity::parse(&tunnel, &held).is_some());
    for byte in [3, 0x80, 0b1000] {
        held[usize::from(STAGE_AT)] = byte;
        assert_eq!(Identity::parse(&tunnel, &held), None, "{byte:#b}");
    }
}
