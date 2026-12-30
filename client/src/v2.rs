// Turns instructions into a V2 transaction, the format Edgenet takes up to 8,192 bytes.
// The fee payer is an Ed25519 key and the only signer of the transaction itself.
// The layout: a V1 message with version byte 130, and a type byte before each signature.


use ed25519_dalek::{Signer, SigningKey};
use solana_address::Address;
use solana_instruction::Instruction;


pub const VERSION: u8 = 130;
pub const COMPUTE_LIMIT: u32 = 1_400_000;
pub const LOADED_DATA_LIMIT: u32 = 64 * 1024 * 1024;
pub const MAX_SIZE: usize = 8_192;


/// The two limtis the message carries: compute units and loaded account data.
const CONFIG_MASK: u32 = 12;


// The type byte of an Ed25519 signature in a V2 transaction.
const ED25519_SIGNATURE: u8 = 0;


struct Meta {
    address: Address,
    signer: bool,
    writable: bool,
}


pub fn compile(
    payer: &SigningKey,
    instructions: &[Instruction],
    compute: u32,
    loaded: u32,
    blockhash: [u8; 32],
) -> Result<Vec<u8>, String> {
    let payer_address = Address::new_from_array(payer.verifying_key().to_bytes());
    let message = message(&payer_address, instructions, compute, loaded, blockhash)?;
    let signature = payer.sign(&message);
    let mut tx = message;
    tx.push(ED25519_SIGNATURE);
    tx.extend(signature.to_bytes());
    if tx.len() > MAX_SIZE {
        return Err(format!(
            "the transaction is {} bytes, over the {MAX_SIZE} of a V2 transaction",
            tx.len()
        ));
    }
    Ok(tx)
}


// the size of the V2 transaction that `fee_payer` would sign, with its one signature.
pub fn size(fee_payer: &Address, instructions: &[Instruction]) -> Result<usize, String> {
    Ok(message(
        fee_payer,
        instructions,
        COMPUTE_LIMIT,
        LOADED_DATA_LIMIT,
        [0; 32],
    )?
    .len()
        + 1
        + 64)
}


fn message(
    payer_address: &Address,
    instructions: &[Instruction],
    compute: u32,
    loaded: u32,
    blockhash: [u8; 32],
) -> Result<Vec<u8>, String> {
    let payer_address = *payer_address;
    let mut metas = vec![Meta {
        address: payer_address,
        signer: true,
        writable: true,
    }];
    let mut add = |address: Address, signer: bool, writable: bool| match metas
        .iter_mut()
        .find(|meta| meta.address == address)
    {
        Some(meta) => {
            meta.signer |= signer;
            meta.writable |= writable;
        }
        None => metas.push(Meta {
            address,
            signer,
            writable,
        }),
    };
    for ix in instructions {
        for account in &ix.accounts {
            add(account.pubkey, account.is_signer, account.is_writable);
        }
        add(ix.program_id, false, false);
    }

    // the payer first, then signers that write, signers that only read, the other writable accounts and the rest, each gruop in the order first seen.
    let (payer_meta, rest) = metas.split_first().ok_or("no payer")?;
    let mut order = vec![payer_meta];
    for (signer, writable) in [(true, true), (true, false), (false, true), (false, false)] {
        order.extend(
            rest.iter()
                .filter(|meta| meta.signer == signer && meta.writable == writable),
        );
    }
    if let Some(other) = order.iter().skip(1).find(|meta| meta.signer) {
        return Err(format!("no key here signs for {}", other.address));
    }
    let index = |address: &Address| order.iter().position(|meta| &meta.address == address);
    let count = |pick: fn(&Meta) -> bool| order.iter().filter(|meta| pick(meta)).count();
    let signers = count(|meta| meta.signer);
    let read_only_signers = count(|meta| meta.signer && !meta.writable);
    let read_only_unsigned = count(|meta| !meta.signer && !meta.writable);
    let small = |n: usize, what: &str| u8::try_from(n).map_err(|_| format!("over 255 {what}"));

    let mut message = vec![
        VERSION,
        small(signers, "signers")?,
        small(read_only_signers, "signers")?,
        small(read_only_unsigned, "accounts")?,
    ];
    message.extend(CONFIG_MASK.to_le_bytes());
    message.extend(blockhash);
    message.push(small(instructions.len(), "instructions")?);
    message.push(small(order.len(), "accounts")?);
    for meta in &order {
        message.extend(meta.address.to_bytes());
    }
    message.extend(compute.to_le_bytes());
    message.extend(loaded.to_le_bytes());
    let mut payloads = vec![];
    for ix in instructions {
        let program = index(&ix.program_id).ok_or("a program is missing from the accounts")?;
        let data_len =
            u16::try_from(ix.data.len()).map_err(|_| "an instruction over 65,535 bytes")?;
        message.push(small(program, "accounts")?);
        message.push(small(ix.accounts.len(), "accounts in one instruction")?);
        message.extend(data_len.to_le_bytes());
        for account in &ix.accounts {
            let at = index(&account.pubkey).ok_or("an account is missing")?;
            payloads.push(small(at, "accounts")?);
        }
        payloads.extend_from_slice(&ix.data);
    }
    message.extend(payloads);
    Ok(message)
}
