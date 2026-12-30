//What every scheme's offline test shares: Mollusk with our builds of Vector and one verifier, and the steps of create, fund and withdraw.
// It follows Blueshift's own harness, which is a pleasure to work with, so the programs see the same instructions they see on Edgenet.


#![allow(dead_code)]


use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program, loader_keys},
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{Account as Vector, Key, VectorAccount, ID as VECTOR};
use vector_testing::{load_vector, outer_signer, process_transaction};
use vector_tunneling_client::{
    ops,
    sealed::{self, FolderKey},
};



// The world of the tunnel's own tests: Vector, the tunnel as it is deployed and the ML-DSA-44 verifier.
#[path = "../../../verifier/tests/common/mod.rs"]
pub mod world;



pub const FUNDED: u64 = 10_000_000;


// the passphrase of the tests' key folders.
pub const PASS: &[u8] = b"a passphrase for the tests";


// a key folder of the run with its folder key, as vt opens one at the start of a command.
pub fn keyed() -> tempfile::TempDir {
    keyed_with_key().0
}


pub fn keyed_with_key() -> (tempfile::TempDir, std::sync::Arc<FolderKey>) {
    let folder = tempfile::tempdir().unwrap();
    let key = sealed::register(FolderKey::create(folder.path(), PASS).unwrap());
    (folder, key)
}
pub const WITHDRAWN: u64 = 5_000_000;


pub fn mollusk(verifier: &Address, program: &str) -> Mollusk {
    let mut mollusk = Mollusk::new(verifier, program);
    load_vector(&mut mollusk);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    mollusk
}


///That world with the other three verifiers added, so an account of any schemme can sign with the tunnel.
pub fn ledger() -> world::World {
    let mut world = world::World::new();
    for (id, name) in [
        (vector_falcon512::ID, "falcon512"),
        (vector_mayo2::ID, "mayo2"),
        (vector_xmss::ID, "xmss"),
    ] {
        let path = format!(
            "{}/../vendor/blueshift/vector-{name}/target/deploy/vector_{name}_program.so",
            env!("CARGO_MANIFEST_DIR")
        );
        let program = std::fs::read(path).expect("build the verifiers first");
        world
            .mollusk
            .add_program_with_loader_and_elf(&id, &loader_keys::LOADER_V3, &program);
        world
            .accounts
            .push((id, create_program_account_loader_v3(&id)));
    }
    world
}



// Creates the account with the client's instructions, each Initialize aolne, and funds it.
pub fn create_and_fund<K: Key>(
    mollusk: &Mollusk,
    vector: &Vector<K>,
    identity_len: usize,
) -> Account {
    let payer = outer_signer();
    let verifier = vector.key().verifier();
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let mut accounts = vec![
        (payer, Account::new(10_000_000_000, 0, &system_program)),
        (vector.address(), Account::default()),
        (system_program, system_program_account),
        (verifier, create_program_account_loader_v3(&verifier)),
    ];
    for initialize in ops::create(&payer, vector).unwrap() {
        let result =
            mollusk.process_and_validate_instruction(&initialize, &accounts, &[Check::success()]);
        accounts = result.resulting_accounts;
    }
    let created = accounts[1].1.clone();
    assert_eq!(created.owner, VECTOR);
    assert_eq!(created.data.len(), VectorAccount::HEADER_LEN + identity_len);
    assert_ne!(
        created.data[..32],
        [0; 32],
        "a finished account has a nonce"
    );

    let fund = ops::fund(&payer, &vector.address(), FUNDED);
    let after = created.lamports + FUNDED;
    let address = vector.address();
    let checks = [
        Check::success(),
        Check::account(&address).lamports(after).build(),
    ];
    let result = mollusk.process_and_validate_instruction(&fund, &accounts, &checks);
    result.resulting_accounts[1].1.clone()
}



pub fn nonce(account: &Account) -> [u8; 32] {
    account.data[..32].try_into().unwrap()
}



// Runs a withdraw to `receiver` and checks that it lands, or that it is refused and mvoes nothing. It returns the account after it.
pub fn withdraw(
    mollusk: &Mollusk,
    vector: &Address,
    account: &Account,
    receiver: &Address,
    instructions: &[Instruction],
    lands: bool,
) -> Account {
    let accounts = [
        (*vector, account.clone()),
        (*receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let result = process_transaction(mollusk, instructions, &accounts, &[]);
    let after = |address: &Address| {
        result
            .resulting_accounts
            .iter()
            .find(|(a, _)| a == address)
            .unwrap()
            .1
            .clone()
    };
    if lands {
        assert_eq!(result.program_result, TransactionProgramResult::Success);
        assert_eq!(after(vector).lamports, account.lamports - WITHDRAWN);
        assert_eq!(after(receiver).lamports, 1_000_000 + WITHDRAWN);
        after(vector)
    } else {
        assert_ne!(result.program_result, TransactionProgramResult::Success);
        assert_eq!(after(vector), *account);
        account.clone()
    }
}
