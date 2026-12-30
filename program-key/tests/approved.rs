// when the program key verifier takes a program's word, tried on the bytes of the instructions sysvar as the runtime gives them.
// The word must be an instruction of the account's own program, before the check that runs, with exactly the word and the account as its data.


use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;
use vector_interface::ID as VECTOR;
use vector_tunneling_program_key::{approved, signs, ID};


const PROGRAM: [u8; 32] = [202; 32];
const ACCOUNT: [u8; 32] = [77; 32];



// The data of the instructions sysvar for `instructions`, while the one at `running` runs.
fn sysvar(instructions: &[Instruction], running: u16) -> Vec<u8> {
    let borrowed: Vec<BorrowedInstruction> = instructions
        .iter()
        .map(|instruction| BorrowedInstruction {
            program_id: &instruction.program_id,
            accounts: instruction
                .accounts
                .iter()
                .map(|meta| BorrowedAccountMeta {
                    pubkey: &meta.pubkey,
                    is_signer: meta.is_signer,
                    is_writable: meta.is_writable,
                })
                .collect(),
            data: &instruction.data,
        })
        .collect();
    let mut data = construct_instructions_data(&borrowed).unwrap();
    let len = data.len();
    data[len - 2..].copy_from_slice(&running.to_le_bytes());
    data
}



fn instruction(program: [u8; 32], data: &[u8]) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(program),
        accounts: vec![AccountMeta::new_readonly(
            Address::new_from_array([5; 32]),
            false,
        )],
        data: data.to_vec(),
    }
}



fn word() -> Vec<u8> {
    [&b"approve:"[..], &ACCOUNT].concat()
}



// Any other instruction, as a check of some key would stand in the transaction...
fn other() -> Instruction {
    instruction([9; 32], &[1, 2, 3])
}



#[test]
fn the_word_of_the_accounts_own_program_before_the_check_is_taken() {
    let said = instruction(PROGRAM, &word());
    assert_eq!(said.data.len(), 40);
    // right before the check, and with other instructions between the two.
    assert!(approved(
        &sysvar(&[said.clone(), other()], 1),
        &PROGRAM,
        &ACCOUNT
    ));
    let apart = [other(), said.clone(), other(), other(), other()];
    assert!(approved(&sysvar(&apart, 4), &PROGRAM, &ACCOUNT));
    assert!(approved(&sysvar(&apart, 2), &PROGRAM, &ACCOUNT));
}



#[test]
fn a_word_that_does_not_stand_before_the_check_is_not_taken() {
    let said = instruction(PROGRAM, &word());
    // The word is the running instruction itself, or stands after it.
    assert!(!approved(
        &sysvar(&[said.clone(), other()], 0),
        &PROGRAM,
        &ACCOUNT
    ));
    let after = [other(), other(), said.clone()];
    assert!(!approved(&sysvar(&after, 1), &PROGRAM, &ACCOUNT));
    assert!(!approved(&sysvar(&after, 2), &PROGRAM, &ACCOUNT));
    // no word in the transaction at all.
    assert!(!approved(
        &sysvar(&[other(), other()], 1),
        &PROGRAM,
        &ACCOUNT
    ));
    assert!(!approved(&sysvar(&[], 0), &PROGRAM, &ACCOUNT));
}



#[test]
fn only_the_exact_word_for_this_account_from_this_program_is_taken() {
    let longer = [&word()[..], &[0]].concat();
    let mut for_another = word();
    for_another[39] ^= 1;
    let mut misspelled = word();
    misspelled[7] = b';';
    let mut near = PROGRAM;
    near[31] ^= 1;
    let wrong = [
        // Another program says the right word, and one whose address differs in one bit.
        instruction([203; 32], &word()),
        instruction(near, &word()),
        // the right program says it for another account, with one byte more or less, misspelled, or says nothing.
        instruction(PROGRAM, &for_another),
        instruction(PROGRAM, &longer),
        instruction(PROGRAM, &word()[..39]),
        instruction(PROGRAM, &misspelled),
        instruction(PROGRAM, b"approve:"),
        instruction(PROGRAM, &ACCOUNT),
        instruction(PROGRAM, &[]),
    ];
    for said in &wrong {
        let data = sysvar(&[said.clone(), other()], 1);
        assert!(!approved(&data, &PROGRAM, &ACCOUNT), "{said:?}");
    }
    // the same checks take the right word, and take it among the wrong ones.
    let right = instruction(PROGRAM, &word());
    assert!(approved(
        &sysvar(&[right.clone(), other()], 1),
        &PROGRAM,
        &ACCOUNT
    ));
    let mut all = wrong.to_vec();
    all.push(right);
    all.push(other());
    assert!(approved(&sysvar(&all, 10), &PROGRAM, &ACCOUNT));
    // Asked for another account or anohter program, the same transaction holds no word.
    assert!(!approved(&sysvar(&all, 10), &PROGRAM, &[78; 32]));
    assert!(!approved(&sysvar(&all, 10), &[204; 32], &ACCOUNT));
}


#[test]
fn a_sysvar_that_is_cut_short_holds_no_word() {
    let said = instruction(PROGRAM, &word());
    let whole = sysvar(&[other(), said, other()], 2);
    assert!(approved(&whole, &PROGRAM, &ACCOUNT));
    // with its end cut off the place of the running instruction is lost or wronng, and nothing in it is taken as a word.
    for len in 0..whole.len() {
        let mut cut = whole[..len].to_vec();
        // the last two bytes say which instruction runs: here they say the last one, as in the whole sysvar...
        if len >= 2 {
            cut[len - 2..].copy_from_slice(&2u16.to_le_bytes());
        }
        let taken = approved(&cut, &PROGRAM, &ACCOUNT);
        // a cut that still holds the whole word before the running instruction may take it. A shorter one may not.
        let holds_word = len >= word_end(&whole);
        assert!(!taken || holds_word, "{len} bytes");
    }
}



// Where the word's instruction ends in the sysvar: the start of the instruction after it.
fn word_end(sysvar: &[u8]) -> usize {
    usize::from(u16::from_le_bytes([sysvar[2 + 2 * 2], sysvar[3 + 2 * 2]]))
}


// The key of the account: its program and one byte. And the hash the account holds of it once it has moved.
fn identity() -> Vec<u8> {
    [&PROGRAM[..], &[2]].concat()
}



fn own_hash() -> [u8; 32] {
    Sha256::new()
        .chain_update(ID)
        .chain_update(identity())
        .finalize()
        .into()
}



// Vector's Migrate of the account to the key with `hash` under `verifier`, with a state of `state` bytes.
fn moves(verifier: [u8; 32], state: u16, hash: [u8; 32]) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(VECTOR.to_bytes()),
        accounts: vec![
            AccountMeta::new(Address::new_from_array(ACCOUNT), true),
            AccountMeta::new_readonly(Address::new_from_array(verifier), false),
            AccountMeta::new(Address::new_from_array([6; 32]), true),
            AccountMeta::new_readonly(Address::new_from_array([0; 32]), false),
        ],
        data: [&[7][..], &state.to_le_bytes(), &hash].concat(),
    }
}



// A Passthrough of Vector in which the account signs and that runs `run`.
fn passthrough(run: &[Instruction]) -> Instruction {
    let mut accounts = vec![
        AccountMeta::new_readonly(Address::new_from_array([5; 32]), false),
        AccountMeta::new(Address::new_from_array(ACCOUNT), false),
    ];
    let mut data = vec![1, 1, 0, run.len() as u8];
    for instruction in run {
        accounts.push(AccountMeta::new_readonly(instruction.program_id, false));
        accounts.extend(instruction.accounts.iter().cloned());
        data.push(instruction.accounts.len() as u8);
        data.extend([1, 0]);
        data.extend((instruction.data.len() as u16).to_le_bytes());
        data.extend(&instruction.data);
    }
    Instruction {
        program_id: Address::new_from_array(VECTOR.to_bytes()),
        accounts,
        data,
    }
}


//whether the account signs a transaction of the program's word, the check that runs, and `rest`.
fn signed(rest: &[Instruction]) -> bool {
    let mut all = vec![instruction(PROGRAM, &word()), other()];
    all.extend(rest.iter().cloned());
    signs(&sysvar(&all, 1), &ID.to_bytes(), &identity(), &ACCOUNT)
}



#[test]
fn the_account_signs_when_its_program_said_the_word_and_it_moves_to_its_own_key_or_not_at_all() {
    let right = moves(ID.to_bytes(), 0, own_hash());
    assert!(signed(&[]));
    assert!(signed(&[passthrough(&[right.clone()])]));
    assert!(signed(&[passthrough(&[other(), right.clone(), other()])]));
    assert!(signed(&[
        passthrough(&[right.clone()]),
        passthrough(&[right])
    ]));
}


#[test]
fn the_account_does_not_sign_when_it_is_moved_to_another_key() {
    let right = moves(ID.to_bytes(), 0, own_hash());
    let mut another = own_hash();
    another[0] ^= 1;
    let wrong = [
        // Another hash, another verifier, a key with a state.
        moves(ID.to_bytes(), 0, another),
        moves([44; 32], 0, own_hash()),
        moves(ID.to_bytes(), 1, own_hash()),
        //the hash of its key without the verifier, and of another byte after the program.
        moves(ID.to_bytes(), 0, Sha256::digest(identity()).into()),
        moves(
            ID.to_bytes(),
            0,
            Sha256::new()
                .chain_update(ID)
                .chain_update(PROGRAM)
                .chain_update([3])
                .finalize()
                .into(),
        ),
    ];
    for moved in &wrong {
        assert!(!signed(&[passthrough(&[moved.clone()])]), "{moved:?}");
        // beside the right move, in the same Passthrough and in another, before it and after it.
        let pairs = [
            [moved.clone(), right.clone()],
            [right.clone(), moved.clone()],
        ];
        for pair in pairs {
            assert!(!signed(&[passthrough(&pair)]), "{moved:?}");
            let [one, two] = pair;
            assert!(
                !signed(&[passthrough(&[one]), passthrough(&[two])]),
                "{moved:?}"
            );
        }
    }
}


#[test]
fn the_account_does_not_sign_a_transaction_that_cannot_be_read() {
    let right = moves(ID.to_bytes(), 0, own_hash());
    let good = passthrough(&[right]);
    assert!(signed(&[good.clone()]));
    // a Passthrough of Vector cut short at every length: nobody can tell what it would move.
    for len in 1..good.data.len() {
        let mut cut = good.clone();
        cut.data.truncate(len);
        assert!(!signed(&[cut]), "{len} bytes of data");
    }
    let mut more = good.clone();
    more.accounts
        .push(AccountMeta::new(Address::new_from_array([8; 32]), false));
    assert!(!signed(&[more]));
}



#[test]
fn only_a_key_of_33_bytes_with_the_word_of_its_own_program_signs() {
    let right = moves(ID.to_bytes(), 0, own_hash());
    let all = [
        instruction(PROGRAM, &word()),
        other(),
        passthrough(&[right.clone()]),
    ];
    let data = sysvar(&all, 1);
    assert!(signs(&data, &ID.to_bytes(), &identity(), &ACCOUNT));
    // a key that is shorter or longer, even when it starts with the program, with the move and in a transaction that moves nothing.
    let unmoved = sysvar(&[instruction(PROGRAM, &word()), other()], 1);
    assert!(signs(&unmoved, &ID.to_bytes(), &identity(), &ACCOUNT));
    let longer = [&identity()[..], &[0]].concat();
    for key in [&PROGRAM[..], &longer[..], &PROGRAM[..31], &[][..]] {
        for transaction in [&data, &unmoved] {
            assert!(
                !signs(transaction, &ID.to_bytes(), key, &ACCOUNT),
                "{} bytes",
                key.len()
            );
        }
    }
    // the right move without the program's word, and asked under another verifier.
    let unsaid = [other(), other(), passthrough(&[right])];
    assert!(!signs(
        &sysvar(&unsaid, 1),
        &ID.to_bytes(),
        &identity(),
        &ACCOUNT
    ));
    assert!(!signs(&data, &[45; 32], &identity(), &ACCOUNT));
}
