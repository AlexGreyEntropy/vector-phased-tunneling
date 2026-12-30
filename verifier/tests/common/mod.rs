// what the tunnel tessts share: Vector, the tunnel and the ML-DSA-44 verifier in Mollusk, the accounts as the last landed transaction left them, and real quicknet rounds.
// The programs are our own builds.



#![allow(dead_code)]



use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program, loader_keys},
    result::types::TransactionProgramResult,
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_quicknet::{GENESIS, PERIOD};
use vector_signer::{Account as Vector, Key, ID as VECTOR};
use vector_testing::{load_vector, outer_signer};
use vector_tunneling_sdk::{ID as TUNNEL, INSTRUCTIONS_SYSVAR};


const PROGRAM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../target/deploy/vector_tunneling_verifier.so"
);
const MLDSA44: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../vendor/blueshift/vector-mldsa44/target/deploy/vector_mldsa44_program.so"
);


pub struct World {
    pub mollusk: Mollusk,
    pub accounts: Vec<(Address, Account)>,
    pub payer: Address,
    // The round quicknet is at by the Solana clock.
    pub round: u64,
    pub slot: u64,
}



impl World {
    pub fn new() -> Self {
        let mut mollusk = Mollusk::default();
        load_vector(&mut mollusk);
        let tunnel = std::fs::read(PROGRAM).expect("build the verifier first");
        mollusk.add_program_with_loader_and_elf(&TUNNEL, &loader_keys::LOADER_V3, &tunnel);
        let mldsa44 = std::fs::read(MLDSA44).expect("build the ML-DSA-44 verifier first");
        mollusk.add_program_with_loader_and_elf(
            &vector_mldsa44::ID,
            &loader_keys::LOADER_V3,
            &mldsa44,
        );
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let payer = outer_signer();
        let accounts = vec![
            (payer, Account::new(100_000_000_000, 0, &Address::default())),
            keyed_account_for_system_program(),
            (VECTOR, create_program_account_loader_v3(&VECTOR)),
            (TUNNEL, create_program_account_loader_v3(&TUNNEL)),
            (
                vector_mldsa44::ID,
                create_program_account_loader_v3(&vector_mldsa44::ID),
            ),
        ];
        Self {
            mollusk,
            accounts,
            payer,
            round: 1,
            slot: 1,
        }
    }

    /// runs `instructions` as one transaction. If it lands the accounts are what it left, if not nothing changes.
    pub fn send(&mut self, instructions: &[Instruction]) -> Result<u64, TransactionProgramResult> {
        for meta in instructions
            .iter()
            .flat_map(|instruction| &instruction.accounts)
        {
            if meta.pubkey != INSTRUCTIONS_SYSVAR && self.account(&meta.pubkey).is_none() {
                self.accounts.push((meta.pubkey, Account::default()));
            }
        }
        self.mollusk.warp_to_slot(self.slot);
        self.mollusk.sysvars.clock.unix_timestamp = GENESIS + (PERIOD * (self.round - 1)) as i64;
        let result = self.mollusk.process_transaction_instructions(
            instructions,
            &self.accounts,
            Some(&self.payer),
        );
        if result.program_result != TransactionProgramResult::Success {
            return Err(result.program_result);
        }
        for (address, account) in result.resulting_accounts {
            if let Some(held) = self.accounts.iter_mut().find(|(held, _)| *held == address) {
                held.1 = account;
            }
        }
        self.slot += 1;
        Ok(result.compute_units_consumed)
    }

    //createes an account, each Initialize alone, and puts `lamports` in it above its rent.
    pub fn create<K: Key>(
        &mut self,
        account: &Vector<K>,
        lamports: u64,
    ) -> Result<(), TransactionProgramResult> {
        for initialize in account.initialize(&self.payer).unwrap() {
            self.send(&[initialize])?;
        }
        let address = account.address();
        let held = self.accounts.iter_mut().find(|(held, _)| *held == address);
        held.expect("it was just created").1.lamports += lamports;
        Ok(())
    }

    pub fn account(&self, address: &Address) -> Option<&Account> {
        self.accounts
            .iter()
            .find(|(held, _)| held == address)
            .map(|(_, account)| account)
    }

    pub fn lamports(&self, address: &Address) -> u64 {
        self.account(address).map_or(0, |account| account.lamports)
    }

    pub fn nonce(&self, address: &Address) -> [u8; 32] {
        *self
            .account(address)
            .expect("no such account")
            .data
            .first_chunk()
            .unwrap()
    }

    pub fn identity(&self, address: &Address) -> Vec<u8> {
        self.account(address).expect("no such account").data
            [vector_signer::VectorAccount::HEADER_LEN..]
            .to_vec()
    }
}


// A round of quicknet, as drand's API gives it.
pub struct Round {
    pub number: u64,
    pub signature: [u8; 48],
}


impl Round {
    pub fn randomness(&self) -> [u8; 32] {
        solana_quicknet::Proof::new(self.number, &self.signature).randomness()
    }

    pub fn proof(&self) -> Vec<u8> {
        solana_quicknet::Proof::new(self.number, &self.signature)
            .as_bytes()
            .to_vec()
    }
}


// The real rounds of quicknet in the fixutre file, oldest first.
pub fn rounds() -> Vec<Round> {
    include_str!("../../../quicknet/fixtures/beacons.txt")
        .lines()
        .map(|line| {
            let (number, signature) = line.split_once(' ').unwrap();
            let mut bytes = [0; 48];
            for (byte, digits) in bytes.iter_mut().zip(signature.as_bytes().chunks(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
            }
            Round {
                number: number.parse().unwrap(),
                signature: bytes,
            }
        })
        .collect()
}
