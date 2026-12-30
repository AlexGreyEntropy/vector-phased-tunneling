// The verifier for Vector accounts whose key is an on-chain program.
// The key of such an account is the program's address and one byte, and no signature is ever made for it.
// Its check passes only if that program itself runs an instruction earlier in the same transaction whose data is the word "approve:" and then the account's address.
// So the program decidees inside the transaction, where it can read all of it, and Vector's digest covers its instruction like every other.
// The account can never leave its program: every move of it in the transaction must be to this same key again.


#![no_std]


use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::hashv;
use vector_interface::{ID as VECTOR, IDENTITY};
use vector_tunneling_reader::keeps_key;
use vector_tunneling_sdk::{
    program::{APPROVE, APPROVE_LEN, PROGRAM_IDENTITY_LEN},
    INSTRUCTIONS_SYSVAR,
};



pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();



pub use vector_tunneling_sdk::program::PROGRAM_KEY as ID;



pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let accounts = &*accounts;
    // with the vector account alone this is an Expand, as Vector creates the account or gives it this key. It refuses a key of another length.
    if let [vector] = accounts {
        vector_interface::verify(program_id, 0, accounts, instruction_data, |_, _| Ok(()))?;
        let account = vector.try_borrow()?;
        return match account.get(IDENTITY..).map(<[u8]>::len) {
            Some(PROGRAM_IDENTITY_LEN) => Ok(()),
            _ => Err(ProgramError::InvalidAccountData),
        };
    }
    vector_interface::verify(
        program_id,
        0,
        accounts,
        instruction_data,
        |identity, entry| {
            let [vector, _, sysvar, ..] = accounts else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            if sysvar.address() != &INSTRUCTIONS_SYSVAR {
                return Err(ProgramError::UnsupportedSysvar);
            }
            if !entry.signature.is_empty() {
                return Err(ProgramError::InvalidInstructionData);
            }
            // only a whole key speaks for a program. An account that has moved holds a hash, which is no program's address.
            if identity.len() != PROGRAM_IDENTITY_LEN {
                return Err(ProgramError::InvalidAccountData);
            }
            let sysvar = sysvar.try_borrow()?;
            let account = vector.address().as_array();
            match signs(&sysvar, program_id.as_array(), identity, account) {
                true => Ok(()),
                false => Err(ProgramError::MissingRequiredSignature),
            }
        },
    )
}



// whether the account at `account` signs the transaction in `sysvar`, when its key under this `verifier` is `identity`: its program must have said the word.
// Since the tunnel makes every signer move, and whoever builds the transaction writes that move, each move of the account must be to the hash of this same key under this verifier.
// A transaction that cannot be read is not signed.
pub fn signs(sysvar: &[u8], verifier: &[u8; 32], identity: &[u8], account: &[u8; 32]) -> bool {
    let Some(program) = identity.first_chunk::<32>() else {
        return false;
    };
    let own = hashv(&[verifier, identity]);
    let stays = keeps_key(sysvar, VECTOR.as_array(), account, verifier, &own);
    identity.len() == PROGRAM_IDENTITY_LEN
        && approved(sysvar, program, account)
        && stays == Some(true)
}



// whether an instruction of `program` stands before the running one with the word and then `vector` as its whole data.
// The sysvar lists only what the transaction istelf runs, so a program called from inside another one does not count.
pub fn approved(sysvar: &[u8], program: &[u8; 32], vector: &[u8; 32]) -> bool {
    let Some(running) = sysvar.last_chunk::<2>() else {
        return false;
    };
    for index in 0..usize::from(u16::from_le_bytes(*running)) {
        let Some((held, data)) = load(sysvar, index) else {
            return false;
        };
        let says = data.len() == APPROVE_LEN
            && data[..APPROVE.len()] == APPROVE[..]
            && data[APPROVE.len()..] == vector[..];
        if held == program && says {
            return true;
        }
    }
    false
}



// the program and the data of instruction `index`, as the instructions sysvar holds them:
// the number of its accounts (u16 LE), 33 bytes for each, its program, the length of its data (u16 LE), its data.
fn load(sysvar: &[u8], index: usize) -> Option<(&[u8; 32], &[u8])> {
    let start = u16_at(sysvar, 2 + 2 * index)?;
    let program = start + 2 + 33 * u16_at(sysvar, start)?;
    let held = sysvar.get(program..)?.first_chunk::<32>()?;
    let data = sysvar
        .get(program + 34..)?
        .get(..u16_at(sysvar, program + 32)?)?;
    Some((held, data))
}


fn u16_at(sysvar: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*sysvar.get(at..)?.first_chunk()?).into())
}
