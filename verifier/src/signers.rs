// Who signs the transaction, read from the instructions sysvar.
// Right before Vector's Advance stands one Verify for each account it lists, and the Advance fails unless every one passed over the one digest.
// So an account whose Verify stands there has signed, or nothing of the transaction lands.
// It also reads what Vector's Passthrough runs: which signers move to a new key, and whether the tunnel itself acts.

use pinocchio::Address;
use vector_interface::ID as VECTOR;
use vector_tunneling_sdk::{ActionHash, TunnelError};

/// Advance's code and the length of its data with it: a u64 follows.
const ADVANCE: u8 = 0;
const ADVANCE_LEN: usize = 9;

// Passthrough's code, and Migrate's with the length of its data: a u16 and a 32-byte hash follow the code.
const PASSTHROUGH: u8 = 1;
const MIGRATE: u8 = 7;
const MIGRATE_LEN: usize = 35;

// The most accounts one Advance lists.
pub const MOST: usize = 16;

pub struct Signers {
    addresses: [[u8; 32]; MOST],
    moved: [bool; MOST],
    len: usize,
    // Whether the tunnel signs for anything a Passthrough runs.
    pub acts: bool,
}

impl Signers {
    pub fn contains(&self, address: &[u8; 32]) -> bool {
        self.addresses[..self.len].contains(address)
    }

    // Whether every account that signs beside the tunnel moves to a new key in this transaction.
    pub fn all_moved(&self) -> bool {
        self.moved[..self.len].iter().all(|moved| *moved)
    }

    // Whether `address` signs alone.
    pub fn only(&self, address: &[u8; 32]) -> bool {
        self.len == 1 && self.addresses[0] == *address
    }

    /// Reads one Passthrough as Vector reads it. A Migrate it runs for a signer marks that signer as moved.
    ///One that Vector cannot read marrks nothing more, and Vector fails the transaction over it.
    fn mark(&mut self, tunnel: &[u8; 32], passthrough: &Instruction) -> Option<()> {
        let (count, data) = passthrough.data.get(1..)?.split_first()?;
        let (_, data) = data.split_at_checked((*count).into())?;
        let accounts = passthrough.accounts.get(1..)?;
        let (acting, mut accounts) = accounts.split_at_checked((*count).into())?;
        self.acts |= acting.iter().any(|account| address(account) == tunnel);
        let (instructions, mut data) = data.split_first()?;
        for _ in 0..*instructions {
            let (&[num_accounts, num_signers], rest) = data.split_first_chunk()?;
            let (_, rest) = rest.split_at_checked(num_signers.into())?;
            let (len, rest) = rest.split_first_chunk::<2>()?;
            let (inner, rest) = rest.split_at_checked(u16::from_le_bytes(*len).into())?;
            data = rest;
            let (run, rest) = accounts.split_at_checked(1 + usize::from(num_accounts))?;
            accounts = rest;
            let (program, run) = run.split_first()?;
            let migrate = address(program) == VECTOR.as_array()
                && inner.len() == MIGRATE_LEN
                && inner[0] == MIGRATE;
            if let (true, Some(account)) = (migrate, run.first()) {
                for (signer, moved) in self.addresses[..self.len].iter().zip(&mut self.moved) {
                    *moved |= signer == address(account);
                }
            }
        }
        Some(())
    }
}

//The accounts that sign with the Advance afetr the running instruction. It fails if `vector` is not one of them,
//and if any other instruction is this program's: a second tunnel would let two moments sign for one another.
pub fn listed(sysvar: &[u8], vector: &Address) -> Result<Signers, TunnelError> {
    let missing = TunnelError::SignerMissing;
    let running = sysvar.last_chunk().ok_or(missing)?;
    let running = usize::from(u16::from_le_bytes(*running));
    let this = Instruction::load(sysvar, running).ok_or(missing)?.program;
    let mut advance = None;
    let count = u16_at(sysvar, 0).ok_or(missing)?;
    for index in 0..count {
        let instruction = Instruction::load(sysvar, index).ok_or(missing)?;
        if index != running && instruction.program == this {
            return Err(TunnelError::SecondTunnel);
        }
        if index > running && advance.is_none() && instruction.is_advance() {
            advance = Some((index, instruction.accounts));
        }
    }
    let (mut verify, accounts) = advance.ok_or(missing)?;
    // Its last account is the instructions sysvar.
    let (_, mut listed) = accounts.split_last().ok_or(missing)?;

    // From the last signer to the first. A signer's nonce account may stand after it, with no Verify of its own.
    let mut signers = Signers {
        addresses: [[0; 32]; MOST],
        moved: [false; MOST],
        len: 0,
        acts: false,
    };
    let mut signs = false;
    while let Some((last, before)) = listed.split_last() {
        verify = verify.checked_sub(1).ok_or(missing)?;
        let signer = Instruction::load(sysvar, verify).ok_or(missing)?.accounts;
        let signer = address(signer.first().ok_or(missing)?);
        listed = match before.split_last() {
            _ if address(last) == signer => before,
            Some((owner, before)) if address(owner) == signer => before,
            _ => return Err(missing),
        };
        signs |= signer == vector.as_array();
        *signers.addresses.get_mut(signers.len).ok_or(missing)? = *signer;
        // The tunnel keeps its key, so it counts as moved.
        signers.moved[signers.len] = signer == vector.as_array();
        signers.len += 1;
    }
    for index in 0..count {
        let instruction = Instruction::load(sysvar, index).ok_or(missing)?;
        if instruction.is_passthrough() {
            signers.mark(vector.as_array(), &instruction);
        }
    }
    match signs {
        true => Ok(signers),
        false => Err(missing),
    }
}

impl Signers {
    /// The hash of what every Passthrough of the transaction runs, read as `mark` reads it, so it matches the hash the client stored for its action.
    /// The move of a signer other than the tunnel is left out, as every signer must move. None for a Passthrough that Vector cannot read, which fails the transaction anywaay.
    pub fn action(&self, sysvar: &[u8], vector: &Address) -> Option<[u8; 32]> {
        let mut hash = ActionHash::new(vector);
        let count = u16_at(sysvar, 0)?;
        for index in 0..count {
            let instruction = Instruction::load(sysvar, index)?;
            if instruction.is_passthrough() {
                self.hash_run(vector.as_array(), &instruction, &mut hash)?;
            }
        }
        Some(hash.finish())
    }

    // Each instruction one Passthrough runs: its program, its number of accounts and its data, then each account's address.
    fn hash_run(
        &self,
        tunnel: &[u8; 32],
        passthrough: &Instruction,
        hash: &mut ActionHash,
    ) -> Option<()> {
        let (count, data) = passthrough.data.get(1..)?.split_first()?;
        let (_, data) = data.split_at_checked((*count).into())?;
        let accounts = passthrough.accounts.get(1..)?;
        let (_, mut accounts) = accounts.split_at_checked((*count).into())?;
        let (instructions, mut data) = data.split_first()?;
        for _ in 0..*instructions {
            let (&[num_accounts, num_signers], rest) = data.split_first_chunk()?;
            let (_, rest) = rest.split_at_checked(num_signers.into())?;
            let (len, rest) = rest.split_first_chunk::<2>()?;
            let (inner, rest) = rest.split_at_checked(u16::from_le_bytes(*len).into())?;
            data = rest;
            let (run, rest) = accounts.split_at_checked(1 + usize::from(num_accounts))?;
            accounts = rest;
            let (program, run) = run.split_first()?;
            let moves_a_signer = address(program) == VECTOR.as_array()
                && inner.len() == MIGRATE_LEN
                && inner[0] == MIGRATE
                && run.first().is_some_and(|account| {
                    address(account) != tunnel && self.contains(address(account))
                });
            if moves_a_signer {
                continue;
            }
            hash.instruction(address(program), num_accounts, inner);
            for account in run {
                hash.account(address(account));
            }
        }
        Some(())
    }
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
    // instruction: the number of its accounts (u16 LE), the accounts, its program, the length of its data (u16 LE), its data.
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

    fn is_advance(&self) -> bool {
        self.program == VECTOR.as_array()
            && self.data.len() == ADVANCE_LEN
            && self.data[0] == ADVANCE
    }

    fn is_passthrough(&self) -> bool {
        self.program == VECTOR.as_array() && self.data.first() == Some(&PASSTHROUGH)
    }
}

fn u16_at(sysvar: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*sysvar.get(at..)?.first_chunk()?).into())
}
