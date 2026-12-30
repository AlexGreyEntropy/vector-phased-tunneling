// a person of a tunnel that is an on-chain program and not a key.
// Its four accounts are Vector accounts whoose key is the program's address and one byte, checked by the program key verifier.
// Such an account signs only if the program itself runs an instruction in the same transaction, before the checks, that names the account, and only if every move of the account in it is to the same key again.
// A program holds no secret, so the chain of a program person is public: whoever sends the transaction wokrs out its next value.


use solana_address::{address, Address};
use solana_nostd_sha256::hashv;


// The verifier of accounts whose key is a program.
pub const PROGRAM_KEY: Address = address!("7xm5Qb6CxSv2svYDA9hxmDvg7y8rW1JszMGkXvUvumQK");


// what the program's instruction says: this word, then the address of the account it speaks for, and nothing more.
pub const APPROVE: &[u8; 8] = b"approve:";
pub const APPROVE_LEN: usize = 8 + 32;


// the key of such an account: the program's addrress, then one byte that tells the program's accounts apart.
pub const PROGRAM_IDENTITY_LEN: usize = 32 + 1;



const CHAIN_TAG: &[u8] = b"vector-tunnel/program-chain";



/// The seed of a program's chain, which anyone can work out from the program's address.
pub fn chain_seed(program: &Address) -> [u8; 32] {
    hashv(&[CHAIN_TAG, program.as_ref()])
}



#[cfg(feature = "client")]
pub use client::{approve, ProgramKey};



#[cfg(feature = "client")]
mod client {
    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};
    use vector_signer::{Key, SignError};

    use super::{APPROVE, PROGRAM_KEY};
    use crate::INSTRUCTIONS_SYSVAR;

    // the key of an account that `program` speaks for. `tag` tells the accounts of one program apart.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProgramKey {
        pub program: Address,
        pub tag: u8,
    }

    impl Key for ProgramKey {
        type Update = ();

        fn verifier(&self) -> Address {
            PROGRAM_KEY
        }

        fn identity(&self) -> Vec<u8> {
            [&self.program.to_bytes()[..], &[self.tag]].concat()
        }

        fn update(&self, _: &()) -> Result<Vec<u8>, SignError> {
            Ok(vec![])
        }

        // The program's instruction is its word, so the check carries no signature.
        fn signature_len(&self) -> usize {
            0
        }

        fn verify_accounts(&self) -> Vec<AccountMeta> {
            vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)]
        }
    }

    // the instruction of `program` that speaks for `account`. It gets the instructions sysvar, so the program can read the transaction it is in...
    pub fn approve(program: &Address, account: &Address) -> Instruction {
        Instruction {
            program_id: *program,
            accounts: vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)],
            data: [&APPROVE[..], &account.to_bytes()].concat(),
        }
    }
}
