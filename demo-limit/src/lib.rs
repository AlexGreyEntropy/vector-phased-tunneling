// a demo of a program that is a person of a tunnel: a spending limit, like the limit on a bank card.
// Its one instruction is the word "approve:" and the account it speaks for, and it gets the instructions sysvar to read the transaction it is in.
// It ageres only if the Vector accounts of that transaction pay once, at most 2,000,000 lamports, out of an account that the transaction does not move.
// A transaction that pays nothing is refused too, so a tunnel with this program as a person can never name a new key 4.



#![no_std]


use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use vector_interface::ID as VECTOR;
use vector_tunneling_reader::{pays, Pays};
use vector_tunneling_sdk::{
    program::{APPROVE, APPROVE_LEN},
    INSTRUCTIONS_SYSVAR,
};



pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();



// The most lamports it lets one transaction pay, and what it answeers to a transaction it does not agree to.
pub const LIMIT: u64 = 2_000_000;
pub const REFUSED: u32 = 1;



pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let [sysvar] = &*accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if sysvar.address() != &INSTRUCTIONS_SYSVAR {
        return Err(ProgramError::UnsupportedSysvar);
    }
    if instruction_data.len() != APPROVE_LEN || instruction_data[..APPROVE.len()] != APPROVE[..] {
        return Err(ProgramError::InvalidInstructionData);
    }
    // It agrees to one withdraw within the limit, from whichever Vector account pays it, as long as that account is not moveed.
    // Everything else is refused, and so is a transaction the reader cannot read.
    match pays(&sysvar.try_borrow()?, VECTOR.as_array()) {
        Some(Pays::Once { lamports, .. }) if lamports <= LIMIT => Ok(()),
        _ => Err(ProgramError::Custom(REFUSED)),
    }
}
