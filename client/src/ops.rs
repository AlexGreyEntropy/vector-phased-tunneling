// What the client does with a Vector account of any of the four keys: creatte it, fund it and withdraw from it.
// The instructions come from Blueshift's SDK, so the program sees exxactly what their tests send.



use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{create_withdraw_instruction, execute, Account, Key, Options, SignError};


//eveery Initialize the key needs. Each one goes in a transaction of its own.
pub fn create<K: Key>(
    payer: &Address,
    account: &Account<K>,
) -> Result<Vec<Instruction>, SignError> {
    account.initialize(payer)
}



pub fn fund(payer: &Address, vector: &Address, lamports: u64) -> Instruction {
    solana_system_interface::instruction::transfer(payer, vector, lamports)
}


// the account signs a Withdraw at its current nonce, with the update its key names. The signature is over the digest Blueshift's SDK computes for the whole transaction.
#[allow(clippy::too_many_arguments)]
pub fn withdraw<K: Key + Send + Sync + 'static>(
    account: &Account<K>,
    update: K::Update,
    sign: impl FnMut(&[u8]) -> Result<Vec<u8>, SignError>,
    nonce: [u8; 32],
    fee_payer: &Address,
    to: &Address,
    lamports: u64,
    valid_until: u64,
) -> Result<Vec<Instruction>, SignError> {
    let withdraw = create_withdraw_instruction(&account.address(), to, lamports);
    let mut signers = [account.at(nonce, update).sign_with(sign)];
    let options = Options {
        before: &[],
        after: &[],
        valid_until,
    };
    Ok(execute(&mut signers, fee_payer, &[withdraw], &options)?.instructions)
}
