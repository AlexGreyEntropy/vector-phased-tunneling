// What a transaction pays out of Vector accounts, for a program that must decide whether it agrees to the transaction it is in.
// A program that is a person of a tunnel gets the instructions sysvar, and this reads from it what Vector's Passthrough runs, which is the only way a Vector account loses lamports.
// It answers only when every such step is one it knows, a withdraw or a move to a next key, so a program can refuse what cannot be read.
// It gives no answer either when the account that pays is moved, since a move hands over the account with all it holds, and a transaction that pays nothing can still move an account, which the program must then ask about itself.
// It also tells whether an account keeps its key through every move of it, which the program key verifier asks before such an account signs.


#![no_std]



// What the Vector accounts of a transaction pay: nothing, or one withdraw from one account to one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pays {
    Nothing,
    Once {
        from: [u8; 32],
        lamports: u64,
        to: [u8; 32],
    },
}


//Vector's codes for what a Passthrough is and for the two steps this reads, with the length of the data of each step.
const PASSTHROUGH: u8 = 1;
const WITHDRAW: u8 = 3;
const WITHDRAW_LEN: usize = 9;
const MIGRATE: u8 = 7;
const MIGRATE_LEN: usize = 35;


/// What the transaction in `sysvar`, the data of the instructions sysvar, pays out of accounts of the Vector program at `vector`.
/// Nothing is answered when it pays more than once, runs anything else for a Vector account, or moves the account that pays.
pub fn pays(sysvar: &[u8], vector: &[u8; 32]) -> Option<Pays> {
    let mut paid = Pays::Nothing;
    steps(sysvar, vector, |program, accounts, step| {
        if program != vector {
            return None;
        }
        match (step.first(), step.len(), accounts) {
            (Some(&MIGRATE), MIGRATE_LEN, _) => {}
            (Some(&WITHDRAW), WITHDRAW_LEN, [from, to]) if paid == Pays::Nothing => {
                paid = Pays::Once {
                    from: *address(from),
                    lamports: u64::from_le_bytes(*step.last_chunk()?),
                    to: *address(to),
                };
            }
            _ => return None,
        }
        Some(())
    })?;
    // A move hands an account and all it holds to another key, so the account that pays must not be moved anywhere in the transaction.
    let Pays::Once { from, .. } = paid else {
        return Some(paid);
    };
    let mut moved = false;
    steps(sysvar, vector, |_, accounts, step| {
        let moves = step.len() == MIGRATE_LEN && step[0] == MIGRATE;
        moved |= moves && accounts.first().map(address) == Some(&from);
        Some(())
    })?;
    (!moved).then_some(paid)
}



// Whether every move of `account` that the transaction runs takes it to the key with `hash` under `verifier`, a key with no state.
// A move is Vector's Migrate: the account, the verifier of its next key, then the length of that key's state and its hash.
// Nothing is answered when a Passthrough cannot be read.
pub fn keeps_key(
    sysvar: &[u8],
    vector: &[u8; 32],
    account: &[u8; 32],
    verifier: &[u8; 32],
    hash: &[u8; 32],
) -> Option<bool> {
    let mut kept = true;
    steps(sysvar, vector, |program, accounts, step| {
        let moved = accounts.first().map(address) == Some(account);
        if program == vector && step.len() == MIGRATE_LEN && step[0] == MIGRATE && moved {
            let to = accounts.get(1).map(address) == Some(verifier);
            kept &= to && step[1..3] == [0, 0] && step[3..] == hash[..];
        }
        Some(())
    })?;
    Some(kept)
}



// Gives `each` every instruction that a Passthrough of the Vector program at `vector` runs: its program, its accounts and its data.
// It stops with nothing when `each` does, and when a Passthrough is not as Vector reads one.
fn steps<'a>(
    sysvar: &'a [u8],
    vector: &[u8; 32],
    mut each: impl FnMut(&'a [u8; 32], &'a [[u8; 33]], &'a [u8]) -> Option<()>,
) -> Option<()> {
    for index in 0..u16_at(sysvar, 0)? {
        let instruction = Instruction::load(sysvar, index)?;
        if instruction.program != vector || instruction.data.first() != Some(&PASSTHROUGH) {
            continue;
        }
        // A Passthrough: how many accounts sign and what each signs as, how many instructions it runs, then each of them.
        // Its accounts are the sysvar, the ones that sign, then for each instruction its program and its accounts.
        let (signers, data) = instruction.data.get(1..)?.split_first()?;
        let (_, data) = data.split_at_checked((*signers).into())?;
        let (count, mut data) = data.split_first()?;
        let mut accounts = instruction.accounts.get(1 + usize::from(*signers)..)?;
        for _ in 0..*count {
            let (&[num_accounts, num_signers], rest) = data.split_first_chunk()?;
            let (_, rest) = rest.split_at_checked(num_signers.into())?;
            let (len, rest) = rest.split_first_chunk::<2>()?;
            let (step, rest) = rest.split_at_checked(u16::from_le_bytes(*len).into())?;
            data = rest;
            let (run, rest) = accounts.split_at_checked(1 + usize::from(num_accounts))?;
            accounts = rest;
            let (program, run) = run.split_first()?;
            each(address(program), run, step)?;
        }
        // Vector refuses a Passthrough with anything left over, and so does this.
        if !data.is_empty() || !accounts.is_empty() {
            return None;
        }
    }
    Some(())
}


fn address([_, address @ ..]: &[u8; 33]) -> &[u8; 32] {
    address
}



// An instruction, as the instructions sysvar holds it.
struct Instruction<'a> {
    accounts: &'a [[u8; 33]],
    program: &'a [u8; 32],
    data: &'a [u8],
}


impl<'a> Instruction<'a> {
    // sysvar: the number of instructions, where each starts (u16 LE each), the instructions, the index of the running one (u16 LE).
    // instruction: the number of its accounts (u16 LE), the accounts with a byte of flags before each, its program, the length of its data (u16 LE), its data.
    fn load(sysvar: &'a [u8], index: usize) -> Option<Self> {
        let start = u16_at(sysvar, 2 + 2 * index)?;
        let accounts = sysvar
            .get(start + 2..)?
            .get(..33 * u16_at(sysvar, start)?)?;
        let program = start + 2 + accounts.len();
        Some(Self {
            accounts: accounts.as_chunks().0,
            program: sysvar.get(program..)?.first_chunk()?,
            data: sysvar
                .get(program + 34..)?
                .get(..u16_at(sysvar, program + 32)?)?,
        })
    }
}


fn u16_at(sysvar: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*sysvar.get(at..)?.first_chunk()?).into())
}
