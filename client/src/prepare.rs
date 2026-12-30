// a copy of the transaction builder in Blueshift's Vector SDK (sdk/rust/src/execute.rs), under their MIT licence in vendor/blueshift/vector/LICENSE, Copyright (c) 2026 Blueshift Labs Limited.
// It builds the same instructions and the same digest every key signs, so the programs see exactly what Blueshift's SDK would send.
// Two things dfifer. A transaction may be up to the 8,192 bytes of an Edgenet V2 transaction instead of 4,096, and the approval is built here because Blueshift's keeps its key private to their crate.
// Signatures over a separate nonce account are left out, as this client never uses one.



use std::{collections::HashMap, sync::Arc};



use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;
use vector_interface::{digest_parts, split_verify};
use vector_signer::{
    Account, Key, Options, SignError, VectorInstruction, ID, MAX_PASSTHROUGH_SIGNERS,
};



use crate::v2;



const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");
const BPF_LOADER_UPGRADEABLE: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");
const SYSTEM_PROGRAM: Address = address!("11111111111111111111111111111111");



// The accounts the runtime never write-locks, as Blueshift's SDK lists them.
const RESERVED: [Address; 31] = [
    address!("AddressLookupTab1e1111111111111111111111111"),
    address!("BPFLoader2111111111111111111111111111111111"),
    address!("BPFLoader1111111111111111111111111111111111"),
    BPF_LOADER_UPGRADEABLE,
    address!("ComputeBudget111111111111111111111111111111"),
    address!("Config1111111111111111111111111111111111111"),
    address!("Ed25519SigVerify111111111111111111111111111"),
    address!("Feature111111111111111111111111111111111111"),
    address!("LoaderV411111111111111111111111111111111111"),
    address!("KeccakSecp256k11111111111111111111111111111"),
    address!("Secp256r1SigVerify1111111111111111111111111"),
    address!("StakeConfig11111111111111111111111111111111"),
    address!("Stake11111111111111111111111111111111111111"),
    SYSTEM_PROGRAM,
    address!("Vote111111111111111111111111111111111111111"),
    address!("ZkE1Gama1Proof11111111111111111111111111111"),
    address!("ZkTokenProof1111111111111111111111111111111"),
    address!("SysvarC1ock11111111111111111111111111111111"),
    address!("SysvarEpochRewards1111111111111111111111111"),
    address!("SysvarEpochSchedu1e111111111111111111111111"),
    address!("SysvarFees111111111111111111111111111111111"),
    INSTRUCTIONS_SYSVAR,
    address!("SysvarLastRestartS1ot1111111111111111111111"),
    address!("SysvarRecentB1ockHashes11111111111111111111"),
    address!("SysvarRent111111111111111111111111111111111"),
    address!("SysvarRewards111111111111111111111111111111"),
    address!("SysvarS1otHashes111111111111111111111111111"),
    address!("SysvarS1otHistory11111111111111111111111111"),
    address!("SysvarStakeHistory1111111111111111111111111"),
    address!("NativeLoader1111111111111111111111111111111"),
    address!("Sysvar1111111111111111111111111111111111111"),
];


const MAX_ACCOUNTS: usize = pinocchio::cpi::MAX_STATIC_CPI_ACCOUNTS;


// what a transaction needs of a key, whatever its update.
trait Signs {
    fn verifier(&self) -> Address;
    fn state_len(&self) -> u16;
    fn signature_len(&self) -> usize;
    fn verify_accounts(&self) -> Vec<AccountMeta>;
    fn message(&self, digest: &[u8; 32]) -> Vec<u8>;
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError>;
}


impl<K: Key> Signs for K {
    fn verifier(&self) -> Address {
        Key::verifier(self)
    }
    fn state_len(&self) -> u16 {
        Key::state_len(self)
    }
    fn signature_len(&self) -> usize {
        Key::signature_len(self)
    }
    fn verify_accounts(&self) -> Vec<AccountMeta> {
        Key::verify_accounts(self)
    }
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        Key::message(self, digest)
    }
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        Key::encode(self, update, signature)
    }
}



// One account's part in a transaction: its key, the nonce it signs at and the update its signature writes.
pub struct Approval {
    key: Arc<dyn Signs + Send + Sync>,
    address: Address,
    system_address: Address,
    nonce: [u8; 32],
    update: Vec<u8>,
    updates: Vec<(u16, Vec<u8>)>,
}


impl Approval {
    // What this account's signature writes over the start of its key: the next leaf of an XMSS key, nothing for a key that never changes.
    pub fn writes(&self) -> &[u8] {
        &self.update
    }
}



// The approval of `account` at `nonce`, as Blueshift's `Account::at` makes it. A refused update is an error here, before anything is signed.
pub fn approval<K: Key + Clone + Send + Sync + 'static>(
    account: &Account<K>,
    nonce: [u8; 32],
    update: K::Update,
) -> Result<Approval, SignError> {
    let key = account.key().clone();
    let bytes = key.update(&update)?;
    let updates = key.updates(&update, &bytes)?;
    Ok(Approval {
        key: Arc::new(key),
        address: account.address(),
        system_address: account.system_address(),
        nonce,
        update: bytes,
        updates,
    })
}


// A transaction that waits for its signatures.
pub struct Prepared {
    pub digest: [u8; 32],
    pub messages: Vec<Vec<u8>>,
    keys: Vec<Arc<dyn Signs + Send + Sync>>,
    updates: Vec<Vec<u8>>,
    before: Vec<Instruction>,
    verifies: Vec<Instruction>,
    after: Vec<Instruction>,
}


impl Prepared {
    pub fn finish(self, signatures: &[impl AsRef<[u8]>]) -> Result<Vec<Instruction>, SignError> {
        if signatures.len() != self.verifies.len() {
            return Err("a transaction needs one signature of each signer".into());
        }
        let encoded = (signatures.iter().enumerate())
            .map(|(i, signature)| self.encode(i, signature.as_ref().to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self.assemble(encoded))
    }

    // the signature of signer `i` as its Verify carries it. A side that signs alone sends the other side this.
    pub fn encode(&self, i: usize, signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        let key = &self.keys[i];
        let encoded = key.encode(&self.updates[i], signature)?;
        if encoded.len() != key.signature_len() {
            return Err(format!(
                "signature {i} is {} bytes as its verifier reads it, not {}",
                encoded.len(),
                key.signature_len()
            )
            .into());
        }
        Ok(encoded)
    }

    fn assemble(self, signatures: Vec<Vec<u8>>) -> Vec<Instruction> {
        let Self {
            before,
            mut verifies,
            after,
            ..
        } = self;
        for (verify, signature) in verifies.iter_mut().zip(signatures) {
            verify.data.extend_from_slice(&signature);
        }
        [before, verifies, after].concat()
    }
}


pub type Sign<'a> = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, SignError> + 'a>;


// builds and signs the transaction. Keys that change as they sign (XMSS) sign last, so a one-time key is not spent on a transaction another key then refuses.
pub fn execute(
    signers: Vec<(Approval, Sign)>,
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Vec<Instruction>, SignError> {
    let (approvals, mut signs): (Vec<Approval>, Vec<Sign>) = signers.into_iter().unzip();
    let prepared = prepare(&approvals, fee_payer, instructions, options)?;
    let mut signatures = vec![vec![]; approvals.len()];
    for rotating in [false, true] {
        for (i, approval) in approvals.iter().enumerate() {
            if approval.updates.is_empty() != rotating {
                signatures[i] = prepared.encode(i, (signs[i])(&prepared.messages[i])?)?;
            }
        }
    }
    Ok(prepared.assemble(signatures))
}



pub fn prepare(
    signers: &[Approval],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Prepared, SignError> {
    if signers.is_empty() {
        return Err("a transaction needs at least one signer".into());
    }
    if signers.len() > MAX_PASSTHROUGH_SIGNERS {
        return Err(format!("over {MAX_PASSTHROUGH_SIGNERS} accounts sign").into());
    }
    let mut listed = vec![];
    for approval in signers {
        let address = approval.address;
        verify_head(approval).map_err(|error| format!("{address}: {error}"))?;
        if listed.contains(&address) {
            return Err(format!("{address} is listed twice: it signs a transaction once").into());
        }
        listed.push(address);
        if approval.nonce == [0; 32] {
            return Err(format!("{address} has no nonce: an account is not finished").into());
        }
    }

    let acting = |address: &Address| {
        signers
            .iter()
            .any(|a| &a.address == address || &a.system_address == address)
    };
    let outer = signing(options.before).chain(signing(options.after));
    for address in std::iter::once(fee_payer).chain(outer.clone()) {
        if acting(address) {
            return Err(format!(
                "{address} is a vector account's: it signs only what the accounts run, in the Passthrough"
            )
            .into());
        }
    }
    let inner = signing(instructions).filter(|address| !acting(address));
    for address in std::iter::once(fee_payer).chain(outer).chain(inner) {
        if !address.is_on_curve() {
            return Err(
                format!("{address} is off the curve: no key signs a transaction for it").into(),
            );
        }
    }

    let mut accounts = vec![];
    for approval in signers {
        accounts.push(AccountMeta::new(approval.address, false));
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false));
    let valid_until = options.valid_until;
    let mut after = vec![Instruction {
        program_id: ID,
        accounts,
        data: [
            &[VectorInstruction::Advance as u8][..],
            &valid_until.to_le_bytes(),
        ]
        .concat(),
    }];
    if !instructions.is_empty() {
        after.push(passthrough(signers, instructions)?);
    }
    after.extend_from_slice(options.after);

    let heads = signers
        .iter()
        .map(verify_head)
        .collect::<Result<Vec<_>, _>>()?;
    let mut verifies: Vec<Instruction> = signers
        .iter()
        .zip(&heads)
        .map(|(approval, head)| Instruction {
            program_id: approval.key.verifier(),
            accounts: [
                vec![
                    AccountMeta::new_readonly(approval.address, false),
                    AccountMeta::new_readonly(Address::default(), false),
                ],
                approval.key.verify_accounts(),
            ]
            .concat(),
            data: [&head[..], &vec![0; approval.key.signature_len()]].concat(),
        })
        .collect();
    let state_lens: Vec<u16> = signers.iter().map(|a| a.key.state_len()).collect();

    let first = options.before.len();
    let index = first + signers.len();
    let all: Vec<&Instruction> = (options.before.iter())
        .chain(&verifies)
        .chain(&after)
        .collect();
    let programs: Vec<&Address> = all.iter().map(|ix| &ix.program_id).collect();
    let metas = || all.iter().flat_map(|ix| &ix.accounts);
    let loaded = programs.contains(&&BPF_LOADER_UPGRADEABLE)
        || metas().any(|meta| meta.pubkey == BPF_LOADER_UPGRADEABLE);
    for address in metas()
        .filter(|meta| meta.is_writable)
        .map(|meta| meta.pubkey)
    {
        if RESERVED.contains(&address) {
            return Err(format!(
                "{address} is a sysvar or a builtin program: it is never writable"
            )
            .into());
        }
        if !loaded && programs.contains(&&address) {
            return Err(format!(
                "{address} is a program the transaction runs, without the upgradeable loader: it is never writable"
            )
            .into());
        }
    }
    let mut flags = HashMap::from([(*fee_payer, (true, true))]);
    for meta in all.iter().flat_map(|ix| &ix.accounts) {
        let (is_signer, is_writable) = flags.entry(meta.pubkey).or_default();
        *is_signer |= meta.is_signer;
        *is_writable |= meta.is_writable;
    }
    let borrowed: Vec<BorrowedInstruction> = (all.iter().enumerate())
        .map(|(i, ix)| {
            let verify = (first..index).contains(&i);
            let accounts = ix.accounts.iter().enumerate().map(|(j, meta)| {
                let (is_signer, is_writable) = match verify && j == 1 {
                    true => (false, false),
                    false => flags[&meta.pubkey],
                };
                BorrowedAccountMeta {
                    pubkey: &meta.pubkey,
                    is_signer,
                    is_writable,
                }
            });
            BorrowedInstruction {
                program_id: &ix.program_id,
                accounts: accounts.collect(),
                data: &ix.data,
            }
        })
        .collect();
    let mut sysvar = construct_instructions_data(&borrowed)
        .map_err(|_| "an instruction starts past 64 KiB of the instructions sysvar")?;
    let len = sysvar.len();
    sysvar[len - 2..].copy_from_slice(&(index as u16).to_le_bytes());
    let mut parts = vec![&[][..]; 1 + 3 * verifies.len()];
    if digest_parts(&sysvar, first..index, &state_lens, &mut parts).is_none() {
        return Err("a Verify is not as the instructions sysvar holds one".into());
    }
    let transaction: [u8; 32] = parts
        .iter()
        .fold(Sha256::new(), |hash, part| hash.chain_update(part))
        .finalize()
        .into();
    let digest = signers.iter().fold(transaction, |digest, approval| {
        Sha256::new()
            .chain_update(digest)
            .chain_update(approval.nonce)
            .finalize()
            .into()
    });

    for verify in &mut verifies {
        verify.accounts[1].pubkey = digest.into();
    }
    // the one change of size: the whole V2 transaction, with every signature, within Edgenet's 8,192 bytes.
    let size = v2::size(fee_payer, &[options.before, &verifies, &after].concat())?;
    if size > v2::MAX_SIZE {
        return Err(format!(
            "the transaction is {size} bytes, over the {} of a V2 transaction",
            v2::MAX_SIZE
        )
        .into());
    }
    for (verify, head) in verifies.iter_mut().zip(&heads) {
        verify.data.truncate(head.len());
    }
    Ok(Prepared {
        digest,
        messages: signers.iter().map(|a| a.key.message(&digest)).collect(),
        keys: signers.iter().map(|a| a.key.clone()).collect(),
        updates: signers.iter().map(|a| a.update.clone()).collect(),
        before: options.before.to_vec(),
        verifies,
        after,
    })
}


fn verify_head(approval: &Approval) -> Result<Vec<u8>, SignError> {
    let updates = &approval.updates;
    let state_len = approval.key.state_len();
    if state_len == 0 {
        if !updates.is_empty() {
            return Err("a key that never changes takes no update".into());
        }
        return Ok(vec![]);
    }
    let Ok(count) = u8::try_from(updates.len()) else {
        return Err("over 255 updates".into());
    };
    let mut head = vec![count];
    for (offset, bytes) in updates {
        let Ok(len) = u16::try_from(bytes.len()) else {
            return Err("an update over u16::MAX bytes".into());
        };
        head.extend(offset.to_le_bytes());
        head.extend(len.to_le_bytes());
        head.extend(bytes);
    }
    if split_verify(&head, state_len).is_none() {
        return Err(format!(
            "updates past the key's state_len of {state_len}, out of order or over each other"
        )
        .into());
    }
    Ok(head)
}



fn passthrough(
    signers: &[Approval],
    instructions: &[Instruction],
) -> Result<Instruction, SignError> {
    let acting: Vec<(Address, Address)> = signers
        .iter()
        .map(|approval| (approval.address, approval.system_address))
        .flat_map(|(vector, system)| [(vector, vector), (vector, system)])
        .filter(|(_, signs_as)| {
            let mut metas = instructions.iter().flat_map(|ix| &ix.accounts);
            metas.any(|meta| meta.is_signer && &meta.pubkey == signs_as)
        })
        .collect();
    if acting.is_empty() {
        return Err("no instruction has one of the accounts as a signer".into());
    }
    if acting.len() > MAX_PASSTHROUGH_SIGNERS {
        return Err(
            format!("over {MAX_PASSTHROUGH_SIGNERS} accounts sign the instructions").into(),
        );
    }
    let count = u8::try_from(instructions.len()).map_err(|_| "over 255 instructions")?;

    let mut accounts = vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)];
    let mut data = vec![VectorInstruction::Passthrough as u8, acting.len() as u8];
    for (vector, signs_as) in &acting {
        accounts.push(AccountMeta::new_readonly(*vector, false));
        data.push((vector != signs_as) as u8);
    }
    data.push(count);
    for ix in instructions {
        if ix.accounts.len() > MAX_ACCOUNTS {
            return Err(format!("an instruction has over {MAX_ACCOUNTS} accounts").into());
        }
        let len = u16::try_from(ix.data.len()).map_err(|_| "an instruction has over 64 KiB")?;
        accounts.push(AccountMeta::new_readonly(ix.program_id, false));
        accounts.extend(ix.accounts.iter().cloned().map(|mut meta| {
            meta.is_signer &= !acting.iter().any(|(_, signs_as)| signs_as == &meta.pubkey);
            meta
        }));
        let signing = (0..).zip(&ix.accounts).filter(|(_, meta)| meta.is_signer);
        let signing: Vec<u8> = signing.map(|(i, _)| i).collect();
        data.extend([ix.accounts.len() as u8, signing.len() as u8]);
        data.extend(signing);
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&ix.data);
    }
    Ok(Instruction {
        program_id: ID,
        accounts,
        data,
    })
}



fn signing(ixs: &[Instruction]) -> impl Iterator<Item = &Address> + Clone {
    ixs.iter()
        .flat_map(|ix| &ix.accounts)
        .filter(|meta| meta.is_signer)
        .map(|meta| &meta.pubkey)
}
