// what the reader tells a program about the transaction it is in, tried on transactions as the client builds them and on ones made by hand.
// A program must be able to trust the answer, so every case that the reader does not know for sure must give no answer at all.


use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;
use vector_signer::{
    create_withdraw_instruction, Account, Key, Options, SignError, VectorInstruction, ID as VECTOR,
};
use vector_tunneling_client::prepare;
use vector_tunneling_reader::{keeps_key, pays, Pays};


const SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");
const SYSTEM: Address = Address::new_from_array([0; 32]);
const LAMPORTS: u64 = 1_500_000;


// a key of any verifier, for an account that only has to stand in a transaction.
#[derive(Clone)]
struct AnyKey {
    verifier: Address,
    identity: Vec<u8>,
    signature_len: usize,
}



impl Key for AnyKey {
    type Update = ();

    fn verifier(&self) -> Address {
        self.verifier
    }

    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    fn update(&self, _: &()) -> Result<Vec<u8>, SignError> {
        Ok(vec![])
    }

    fn signature_len(&self) -> usize {
        self.signature_len
    }
}


fn on_curve() -> Address {
    std::iter::repeat_with(Address::new_unique)
        .find(Address::is_on_curve)
        .unwrap()
}



// The data of the instructions sysvar for a transaction of `instructions`.
fn sysvar(instructions: &[Instruction]) -> Vec<u8> {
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
    construct_instructions_data(&borrowed).unwrap()
}


fn read(instructions: &[Instruction]) -> Option<Pays> {
    pays(&sysvar(instructions), VECTOR.as_array())
}



struct Scene {
    // Two accounts that sign beside the tunnel, and the tunnel itself.
    accounts: Vec<Account<AnyKey>>,
    payer: Address,
    to: Address,
}



impl Scene {
    fn new() -> Self {
        let accounts = [(3, 40), (5, 41), (0, 42)].map(|(signature_len, byte)| {
            Account::new(AnyKey {
                verifier: Address::new_unique(),
                identity: vec![byte; 40],
                signature_len,
            })
        });
        Self {
            accounts: accounts.into(),
            payer: on_curve(),
            to: Address::new_unique(),
        }
    }

    fn tunnel(&self) -> Address {
        self.accounts[2].address()
    }

    // The moves of the two accounts that sign beside the tunnel, as Vector's SDK builds them.
    fn moves(&self) -> Vec<Instruction> {
        let moved = |account: &Account<AnyKey>| {
            let mut all = account.migrate(&self.payer, account.key()).unwrap();
            all.remove(0)
        };
        self.accounts[..2].iter().map(moved).collect()
    }

    // The whole transaction the client builds when the three accounts sign and Vector's Passthrough runs `run`.
    fn transaction(&self, run: &[Instruction], before: &[Instruction]) -> Vec<Instruction> {
        let signers = self.accounts.iter().map(|account| {
            let len = account.key().signature_len;
            let sign: prepare::Sign = Box::new(move |_: &[u8]| Ok(vec![7; len]));
            (prepare::approval(account, [9; 32], ()).unwrap(), sign)
        });
        let options = Options {
            before,
            after: &[],
            valid_until: u64::MAX,
        };
        prepare::execute(signers.collect(), &self.payer, run, &options).unwrap()
    }
}


// a Passthrough made by hand as Vector reads it: the accounts that sign with what each signs as, then each instruction it runs with the places of its signers.
fn passthrough(signers: &[(Address, u8)], run: &[(&Instruction, &[u8])]) -> Instruction {
    let mut accounts = vec![AccountMeta::new_readonly(SYSVAR, false)];
    let mut data = vec![VectorInstruction::Passthrough as u8, signers.len() as u8];
    for (signer, signs) in signers {
        accounts.push(AccountMeta::new(*signer, false));
        data.push(*signs);
    }
    data.push(run.len() as u8);
    for (instruction, signing) in run {
        accounts.push(AccountMeta::new_readonly(instruction.program_id, false));
        accounts.extend(instruction.accounts.iter().cloned());
        data.push(instruction.accounts.len() as u8);
        data.push(signing.len() as u8);
        data.extend(*signing);
        data.extend((instruction.data.len() as u16).to_le_bytes());
        data.extend(&instruction.data);
    }
    Instruction {
        program_id: VECTOR,
        accounts,
        data,
    }
}



#[test]
fn the_codes_it_reads_are_the_ones_vector_gives_its_instructions() {
    assert_eq!(VectorInstruction::Passthrough as u8, 1);
    assert_eq!(VectorInstruction::Withdraw as u8, 3);
    assert_eq!(VectorInstruction::Migrate as u8, 7);
    let scene = Scene::new();
    let withdraw = create_withdraw_instruction(&scene.tunnel(), &scene.to, LAMPORTS);
    assert_eq!(withdraw.program_id, VECTOR);
    assert_eq!(withdraw.data, [&[3][..], &LAMPORTS.to_le_bytes()].concat());
    assert_eq!(withdraw.accounts.len(), 2);
    let moves = scene.moves();
    assert_eq!(moves[0].program_id, VECTOR);
    assert_eq!((moves[0].data[0], moves[0].data.len()), (7, 35));
}



#[test]
fn a_transaction_as_the_client_builds_it_pays_once_from_the_tunnel_to_the_receiver() {
    let scene = Scene::new();
    let mut run = vec![create_withdraw_instruction(
        &scene.tunnel(),
        &scene.to,
        LAMPORTS,
    )];
    run.extend(scene.moves());
    let once = Pays::Once {
        from: scene.tunnel().to_bytes(),
        lamports: LAMPORTS,
        to: scene.to.to_bytes(),
    };
    assert_eq!(read(&scene.transaction(&run, &[])), Some(once));

    // An instruction of another program before the checks, as a program person's own word stands there, changes nothing.
    let word = Instruction {
        program_id: Address::new_unique(),
        accounts: vec![AccountMeta::new_readonly(SYSVAR, false)],
        data: vec![1; 40],
    };
    let with_word = scene.transaction(&run, &[word.clone()]);
    assert_eq!(with_word[0], word);
    assert_eq!(read(&with_word), Some(once));

    // Every amount is read as it stands, the smallest and the largest too.
    for lamports in [0, 1, u64::MAX] {
        let mut run = vec![create_withdraw_instruction(
            &scene.tunnel(),
            &scene.to,
            lamports,
        )];
        run.extend(scene.moves());
        let paid = read(&scene.transaction(&run, &[]));
        let expected = Pays::Once {
            from: scene.tunnel().to_bytes(),
            lamports,
            to: scene.to.to_bytes(),
        };
        assert_eq!(paid, Some(expected));
    }
}



#[test]
fn a_transaction_that_only_moves_keys_or_runs_no_passthrough_pays_nothing() {
    let scene = Scene::new();
    // The recovery path: the accounts move to their next keys and the tunnel signs for nothing.
    assert_eq!(
        read(&scene.transaction(&scene.moves(), &[])),
        Some(Pays::Nothing)
    );
    // No instruction of Vector at all, and no instruction at all.
    let other = Instruction {
        program_id: Address::new_unique(),
        accounts: vec![AccountMeta::new(scene.to, false)],
        data: vec![1, 0, 0],
    };
    assert_eq!(read(&[other.clone(), other]), Some(Pays::Nothing));
    assert_eq!(read(&[]), Some(Pays::Nothing));
}


#[test]
fn two_withdraws_give_no_answer_in_one_passthrough_or_in_two() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    let first = create_withdraw_instruction(&tunnel, &scene.to, LAMPORTS);
    let second = create_withdraw_instruction(&tunnel, &Address::new_unique(), 1);
    let mut run = vec![first.clone(), second.clone()];
    run.extend(scene.moves());
    assert_eq!(read(&scene.transaction(&run, &[])), None);

    // By hand: each alone is read, the two in one Passthrough are not, and neither are two Passthroughs with one each.
    let signers = [(tunnel, 0)];
    let one = passthrough(&signers, &[(&first, &[0])]);
    let other = passthrough(&signers, &[(&second, &[0])]);
    assert!(matches!(read(&[one.clone()]), Some(Pays::Once { .. })));
    assert!(matches!(read(&[other.clone()]), Some(Pays::Once { .. })));
    let both = passthrough(&signers, &[(&first, &[0]), (&second, &[0])]);
    assert_eq!(read(&[both]), None);
    assert_eq!(read(&[one.clone(), other]), None);
    assert_eq!(read(&[one.clone(), one]), None);
}


#[test]
fn a_transaction_that_moves_the_account_that_pays_gives_no_answer() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    let withdraw = create_withdraw_instruction(&tunnel, &scene.to, 1);
    // The tunnel is moved in the transaction that pays out of it: to the key of someone else, which would hand over all it holds, and to its own key again.
    let theirs = AnyKey {
        verifier: Address::new_unique(),
        identity: vec![77; 40],
        signature_len: 3,
    };
    let held = &scene.accounts[2];
    let taken = held.migrate(&scene.payer, &theirs).unwrap().remove(0);
    let again = held.migrate(&scene.payer, held.key()).unwrap().remove(0);
    for moved in [&taken, &again] {
        // as the client builds a transaction, with the move after the withdraw and before it.
        for run in [[&withdraw, moved], [moved, &withdraw]] {
            let mut run: Vec<Instruction> = run.into_iter().cloned().collect();
            run.extend(scene.moves());
            assert_eq!(read(&scene.transaction(&run, &[])), None);
        }
        // By hand, with the move in a Passthrough of its own that stands after the one that pays and before it.
        let signers = [(tunnel, 0)];
        let paying = passthrough(&signers, &[(&withdraw, &[0])]);
        let moving = passthrough(&signers, &[(moved, &[0])]);
        assert_eq!(read(&[paying.clone(), moving.clone()]), None);
        assert_eq!(read(&[moving.clone(), paying.clone()]), None);
        // a transaction that pays nothing is still ansewred, since the answer is about what is paid. Such a move is for the program itself to look at.
        assert_eq!(read(&[moving]), Some(Pays::Nothing));
        assert!(matches!(read(&[paying]), Some(Pays::Once { .. })));
    }
    // The moves of the accounts that sign beside the tunnel leave the answer as it was.
    let mut run = vec![withdraw];
    run.extend(scene.moves());
    let paid = read(&scene.transaction(&run, &[]));
    assert!(matches!(paid, Some(Pays::Once { .. })));
}


#[test]
fn a_move_paid_by_the_system_pda_of_a_vector_account_leaves_the_answer_as_it_was() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    // the move of another account names the tunnel's system PDA as its payer, the account Vector takes a rent top-up from.
    let pda = scene.accounts[2].system_address();
    let moved = |payer: &Address| {
        let account = &scene.accounts[0];
        account.migrate(payer, account.key()).unwrap().remove(0)
    };
    let withdraw = create_withdraw_instruction(&tunnel, &scene.to, LAMPORTS);
    let once = Pays::Once {
        from: tunnel.to_bytes(),
        lamports: LAMPORTS,
        to: scene.to.to_bytes(),
    };
    // The answer is the withdraw alone, with the system PDA as the payer of that move and with the usual payer.
    for payer in [&pda, &scene.payer] {
        let run = [withdraw.clone(), moved(payer), scene.moves().remove(1)];
        assert_eq!(read(&scene.transaction(&run, &[])), Some(once));
    }
    // in the transaction the client builds, the tunnel signs in the Passthrough as itself and as its system PDA, which stands among the accounts.
    let run = [withdraw, moved(&pda), scene.moves().remove(1)];
    let built = scene.transaction(&run, &[]);
    let passthrough = &built[4];
    assert_eq!(passthrough.data[..6], [1, 4, 0, 0, 0, 1]);
    assert!(passthrough.accounts.iter().any(|meta| meta.pubkey == pda));
    // A transaction that pays nothing is answered as before too.
    let only = [moved(&pda), scene.moves().remove(1)];
    assert_eq!(read(&scene.transaction(&only, &[])), Some(Pays::Nothing));
}


#[test]
fn anything_else_a_passthrough_runs_gives_no_answer() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    let signers = [(tunnel, 0)];
    let withdraw = create_withdraw_instruction(&tunnel, &scene.to, LAMPORTS);
    let vector = |code: VectorInstruction, accounts: Vec<AccountMeta>, rest: &[u8]| Instruction {
        program_id: VECTOR,
        accounts,
        data: [&[code as u8][..], rest].concat(),
    };
    let two = || {
        vec![
            AccountMeta::new(tunnel, true),
            AccountMeta::new(scene.to, false),
        ]
    };
    let wrong = [
        // a transfer by the System program, as the tunnel's system address wolud sign it.
        Instruction {
            program_id: SYSTEM,
            accounts: two(),
            data: [&2u32.to_le_bytes()[..], &LAMPORTS.to_le_bytes()].concat(),
        },
        // Another program, with data that reads like a withdraw.
        Instruction {
            program_id: Address::new_unique(),
            accounts: two(),
            data: withdraw.data.clone(),
        },
        // Vector's Close, which empties an account, and its other instructions.
        vector(VectorInstruction::Close, two(), &[]),
        vector(VectorInstruction::CloseNonce, two(), &[]),
        vector(VectorInstruction::Advance, two(), &[0; 8]),
        // a withdraw with a byte too few or too many, or with another number of accounts.
        vector(VectorInstruction::Withdraw, two(), &[0; 7]),
        vector(VectorInstruction::Withdraw, two(), &[0; 9]),
        vector(
            VectorInstruction::Withdraw,
            vec![AccountMeta::new(tunnel, true)],
            &[0; 8],
        ),
        vector(
            VectorInstruction::Withdraw,
            [two(), two()].concat(),
            &[0; 8],
        ),
        // A move whose data is not that of a move.
        vector(VectorInstruction::Migrate, two(), &[0; 33]),
        vector(VectorInstruction::Migrate, two(), &[0; 35]),
        // no data at all.
        Instruction {
            program_id: VECTOR,
            accounts: two(),
            data: vec![],
        },
    ];
    for instruction in &wrong {
        let alone = passthrough(&signers, &[(instruction, &[0])]);
        assert_eq!(read(&[alone]), None, "{instruction:?}");
        // the same after a withdraw that would be read alone, and with no signer of its own.
        let after = passthrough(&signers, &[(&withdraw, &[0]), (instruction, &[])]);
        assert_eq!(read(&[after]), None, "{instruction:?}");
    }
    // the withdraw alone is read, so each case above was refused for what stood beside it.
    let alone = passthrough(&signers, &[(&withdraw, &[0])]);
    assert!(matches!(read(&[alone]), Some(Pays::Once { .. })));
}


#[test]
fn a_passthrough_that_vector_itself_would_not_read_gives_no_answer() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    let withdraw = create_withdraw_instruction(&tunnel, &scene.to, LAMPORTS);
    let good = passthrough(&[(tunnel, 0)], &[(&withdraw, &[0])]);
    assert!(matches!(read(&[good.clone()]), Some(Pays::Once { .. })));

    //data cut short at every length, and one byte more than it should have.
    for len in 1..good.data.len() {
        let mut cut = good.clone();
        cut.data.truncate(len);
        assert_eq!(read(&[cut]), None, "{len} bytes of data");
    }
    let mut longer = good.clone();
    longer.data.push(0);
    assert_eq!(read(&[longer]), None);

    // an account too few, and one too many.
    let mut fewer = good.clone();
    fewer.accounts.pop();
    assert_eq!(read(&[fewer]), None);
    let mut more = good.clone();
    more.accounts.push(AccountMeta::new(scene.to, false));
    assert_eq!(read(&[more]), None);

    // It says it runs two instructions and holds one.
    let mut counted = good.clone();
    counted.data[3] = 2;
    assert_eq!(read(&[counted]), None);
}


#[test]
fn only_the_vector_program_named_is_read() {
    let scene = Scene::new();
    let tunnel = scene.tunnel();
    let withdraw = create_withdraw_instruction(&tunnel, &scene.to, LAMPORTS);
    let good = passthrough(&[(tunnel, 0)], &[(&withdraw, &[0])]);
    let data = sysvar(&[good.clone()]);
    assert!(matches!(
        pays(&data, VECTOR.as_array()),
        Some(Pays::Once { .. })
    ));
    // for another program's address this transaction runs no Passthrough.
    assert_eq!(pays(&data, &[7; 32]), Some(Pays::Nothing));

    // a Passthrough of another program is not Vector's, whatever it holds.
    let mut other = good;
    other.program_id = Address::new_unique();
    assert_eq!(read(&[other]), Some(Pays::Nothing));
}


#[test]
fn a_sysvar_that_is_cut_short_gives_no_answer_and_never_stops_the_program() {
    let scene = Scene::new();
    let mut run = vec![create_withdraw_instruction(
        &scene.tunnel(),
        &scene.to,
        LAMPORTS,
    )];
    run.extend(scene.moves());
    let whole = sysvar(&scene.transaction(&run, &[]));
    assert!(matches!(
        pays(&whole, VECTOR.as_array()),
        Some(Pays::Once { .. })
    ));
    // The Passthrough is the last instruction, so every shorter sysvar has lost a part of it.
    for len in 0..whole.len() - 2 {
        assert_eq!(pays(&whole[..len], VECTOR.as_array()), None, "{len} bytes");
    }
}



// the hash an account holds of the key it has: SHA-256 of the key's verifier and the key..
fn hash_of(account: &Account<AnyKey>) -> [u8; 32] {
    let key = account.key();
    Sha256::new()
        .chain_update(key.verifier)
        .chain_update(&key.identity)
        .finalize()
        .into()
}


// Whether the account at `n` of the scene keeps its key in the transaction of `instructions`.
fn keeps(scene: &Scene, n: usize, instructions: &[Instruction]) -> Option<bool> {
    let account = &scene.accounts[n];
    keeps_key(
        &sysvar(instructions),
        VECTOR.as_array(),
        account.address().as_array(),
        account.key().verifier.as_array(),
        &hash_of(account),
    )
}



#[test]
fn an_account_that_moves_to_its_own_key_again_keeps_it() {
    let scene = Scene::new();
    let mut run = vec![create_withdraw_instruction(
        &scene.tunnel(),
        &scene.to,
        LAMPORTS,
    )];
    run.extend(scene.moves());
    let transaction = scene.transaction(&run, &[]);
    // Both accounts move to the key they have, and the tunnel does not move at all.
    for n in 0..3 {
        assert_eq!(keeps(&scene, n, &transaction), Some(true), "account {n}");
    }
    // The hash asked for is the one Vector's own move carries.
    let moves = scene.moves();
    assert_eq!(moves[0].data[3..], hash_of(&scene.accounts[0]));
    assert_eq!(moves[0].data[1..3], [0, 0]);
    assert_eq!(
        moves[0].accounts[1].pubkey,
        scene.accounts[0].key().verifier
    );
    assert_eq!(read(&[]), Some(Pays::Nothing));
    assert_eq!(keeps(&scene, 0, &[]), Some(true));
}



#[test]
fn an_account_that_is_moved_to_any_other_key_does_not_keep_it() {
    let scene = Scene::new();
    let first = &scene.accounts[0];
    let at = first.address();
    let signers = [(at, 0)];
    let right = scene.moves().remove(0);
    let alone = |moves: &Instruction| passthrough(&signers, &[(moves, &[0])]);
    assert_eq!(keeps(&scene, 0, &[alone(&right)]), Some(true));

    // To the key of someone else, under another verifier.
    let other = Account::new(AnyKey {
        verifier: Address::new_unique(),
        identity: vec![9; 40],
        signature_len: 3,
    });
    let stolen = first.migrate(&scene.payer, other.key()).unwrap().remove(0);
    assert_eq!(keeps(&scene, 0, &[alone(&stolen)]), Some(false));
    //To another key under its own verifier, and to its own key under another verifier.
    let same_verifier = AnyKey {
        identity: vec![9; 40],
        ..first.key().clone()
    };
    let moved = first
        .migrate(&scene.payer, &same_verifier)
        .unwrap()
        .remove(0);
    assert_eq!(keeps(&scene, 0, &[alone(&moved)]), Some(false));
    let mut another_verifier = right.clone();
    another_verifier.accounts[1].pubkey = Address::new_unique();
    assert_eq!(keeps(&scene, 0, &[alone(&another_verifier)]), Some(false));
    // To its own key with a state, and with the verifier's account left out.
    let mut with_state = right.clone();
    with_state.data[1] = 1;
    assert_eq!(keeps(&scene, 0, &[alone(&with_state)]), Some(false));
    let mut bare = right.clone();
    bare.accounts.truncate(1);
    assert_eq!(keeps(&scene, 0, &[alone(&bare)]), Some(false));

    // One wrong move among right ones is enough, in the same Passthrough or in another, before or after.
    for pair in [[&right, &stolen], [&stolen, &right]] {
        let both = passthrough(&signers, &[(pair[0], &[0]), (pair[1], &[0])]);
        assert_eq!(keeps(&scene, 0, &[both]), Some(false));
        let apart = [alone(pair[0]), alone(pair[1])];
        assert_eq!(keeps(&scene, 0, &apart), Some(false));
    }
    // The move of another account says nothing about this one.
    assert_eq!(keeps(&scene, 1, &[alone(&stolen)]), Some(true));
    // And what is no move of Vector's is not a move: another program, another code, another length.
    let mut elsewhere = stolen.clone();
    elsewhere.program_id = Address::new_unique();
    let mut longer = stolen.clone();
    longer.data.push(0);
    for not_a_move in [&elsewhere, &longer] {
        assert_eq!(keeps(&scene, 0, &[alone(not_a_move)]), Some(true));
    }
}



#[test]
fn a_passthrough_that_cannot_be_read_gives_no_answer_about_the_moves_either() {
    let scene = Scene::new();
    let at = scene.accounts[0].address();
    let right = scene.moves().remove(0);
    let good = passthrough(&[(at, 0)], &[(&right, &[0])]);
    assert_eq!(keeps(&scene, 0, &[good.clone()]), Some(true));
    for len in 1..good.data.len() {
        let mut cut = good.clone();
        cut.data.truncate(len);
        assert_eq!(keeps(&scene, 0, &[cut]), None, "{len} bytes of data");
    }
    let mut more = good.clone();
    more.accounts.push(AccountMeta::new(scene.to, false));
    assert_eq!(keeps(&scene, 0, &[more]), None);
    let whole = sysvar(&[good]);
    for len in 0..whole.len() - 2 {
        let account = &scene.accounts[0];
        let answer = keeps_key(
            &whole[..len],
            VECTOR.as_array(),
            account.address().as_array(),
            account.key().verifier.as_array(),
            &hash_of(account),
        );
        assert_eq!(answer, None, "{len} bytes");
    }
}
