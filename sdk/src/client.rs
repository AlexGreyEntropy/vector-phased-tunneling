//The tunnel as a key of Blueshift's Vector SDK, so the client builds its transactions like any other key's.
// The steps of a moment carry a quicknet proof where another key carries a signature, and the manual, recovery and finish paths carry nothing.


use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use vector_signer::{Key, SignError};


use crate::{ActionHash, ID, INSTRUCTIONS_SYSVAR, KEY4_AT, POOL, PROOF_LEN, STAGE_AT, STATE_LEN};



#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Moment,
    Manual,
    Recovery,
    Finish,
}



// What the tunnel's Verify writes on each path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Update {
    /// The first person's step: the round, that person's revealed chain value, the stage, and the hash of the action the last step must run.
    First {
        round: u64,
        person: u8,
        value: [u8; 32],
        stage: u8,
        action: [u8; 32],
    },
    /// the second person's step: its revealed chain value and the satge.
    Second {
        person: u8,
        value: [u8; 32],
        stage: u8,
    },
    // The last step, which the round's proof alone signs, and key 4's finish: both set the stage and the action back to nohting.
    Last,
    Finish,
    Manual,
    Recovery {
        key4: Address,
    },
}



#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    identity: Vec<u8>,
    path: Path,
}


impl Tunnel {
    // a new tunnel key, with no moment under way. `accounts` are person 1's four, then person 2's four if there are two people, then the recovery account.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        after: u64,
        chains: [[u8; 32]; 2],
        key4: &Address,
        odds: u64,
        window: u32,
        span: u32,
        late: u32,
        life: u32,
        people: u8,
        accounts: &[Address],
    ) -> Result<Self, SignError> {
        if accounts.len() != POOL * usize::from(people) + 1 {
            return Err(
                "a tunnel names four accounts per person, then the recovery account".into(),
            );
        }
        let mut identity = vec![];
        identity.extend(after.to_le_bytes());
        identity.extend(chains[0]);
        identity.extend(chains[1]);
        identity.extend(key4.to_bytes());
        identity.push(0);
        identity.extend([0; 32]);
        identity.extend(odds.to_le_bytes());
        identity.extend(window.to_le_bytes());
        identity.extend(span.to_le_bytes());
        identity.extend(late.to_le_bytes());
        identity.extend(life.to_le_bytes());
        identity.push(people);
        for account in accounts {
            identity.extend(account.to_bytes());
        }
        Ok(Self {
            identity,
            path: Path::Moment,
        })
    }

    // the tunnel of an identity as it was created, on the moment path.
    pub fn from_identity(identity: Vec<u8>) -> Self {
        Self {
            identity,
            path: Path::Moment,
        }
    }

    //The same tunnel, on the path the next transaction takes.
    pub fn on(&self, path: Path) -> Self {
        Self {
            identity: self.identity.clone(),
            path,
        }
    }

    pub fn identity_bytes(&self) -> &[u8] {
        &self.identity
    }
}



// where a person's chain end stands in the state.
fn chain_at(person: u8) -> u16 {
    8 + 32 * (u16::from(person) - 1)
}



impl Key for Tunnel {
    type Update = Update;

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    fn state_len(&self) -> u16 {
        STATE_LEN
    }

    fn update(&self, update: &Update) -> Result<Vec<u8>, SignError> {
        match (self.path, update) {
            (
                Path::Moment,
                Update::First {
                    round,
                    value,
                    stage,
                    action,
                    ..
                },
            ) => Ok([&round.to_le_bytes()[..], value, &[*stage], action].concat()),
            (Path::Moment, Update::Second { value, stage, .. }) => {
                Ok([&value[..], &[*stage]].concat())
            }
            (Path::Moment, Update::Last) | (Path::Finish, Update::Finish) => Ok(vec![0; 33]),
            (Path::Manual, Update::Manual) => Ok(vec![]),
            (Path::Recovery, Update::Recovery { key4 }) => Ok(key4.to_bytes().to_vec()),
            _ => Err("the update is for another path".into()),
        }
    }

    // each update writes only its own parts of the state: the first step `after`, its person's chain end, the stage and the action.
    fn updates(&self, update: &Update, bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, SignError> {
        let short = || SignError::from("the update is shorter than its parts");
        Ok(match update {
            Update::First { person, .. } => {
                let (round, rest) = bytes.split_at_checked(8).ok_or_else(short)?;
                let (value, rest) = rest.split_at_checked(32).ok_or_else(short)?;
                vec![
                    (0, round.to_vec()),
                    (chain_at(*person), value.to_vec()),
                    (STAGE_AT, rest.to_vec()),
                ]
            }
            Update::Second { person, .. } => {
                let (value, stage) = bytes.split_at_checked(32).ok_or_else(short)?;
                vec![
                    (chain_at(*person), value.to_vec()),
                    (STAGE_AT, stage.to_vec()),
                ]
            }
            Update::Last | Update::Finish => vec![(STAGE_AT, bytes.to_vec())],
            Update::Manual => vec![],
            Update::Recovery { .. } => vec![(KEY4_AT, bytes.to_vec())],
        })
    }

    fn signature_len(&self) -> usize {
        match self.path {
            Path::Moment => PROOF_LEN,
            Path::Manual | Path::Recovery | Path::Finish => 0,
        }
    }

    fn verify_accounts(&self) -> Vec<AccountMeta> {
        vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)]
    }
}


// The hash of the action `run` holds, as the program reads it from the transaction: each instruction's program, accounts and data, without the flags.
pub fn action_of(vector: &Address, run: &[Instruction]) -> [u8; 32] {
    let mut action = ActionHash::new(vector);
    for instruction in run {
        action.instruction(
            instruction.program_id.as_array(),
            instruction.accounts.len() as u8,
            &instruction.data,
        );
        for meta in &instruction.accounts {
            action.account(meta.pubkey.as_array());
        }
    }
    action.finish()
}
