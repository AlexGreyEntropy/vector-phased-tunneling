// The tunnel verifier for Vector accounts: with two persons three of four keys must agree before funds move and with one person two of three, and one of the keys is a random moment taken in three steps, or in two with one person.
// When a drand quicknet round opens the tunnel the first person's drawn account signs within the window, then with two persons the second person's in a slot drawn from the round and both persons' values, then the round's proof alone runs the action stored at the first step in a slot of its own, all within the action's life.
// On the manual path there is no round: key 4 signs with one account of each person and the state stays as it is, or key 4 finishes an action both persons approved.
// On the recovery path the recovery account signs with one account of each person, and the transaction can only name a new key 4.
// On every path each account that signs must move to a new key in the same transaction, and Vector's Advance writes the signed state after this program, which writes nothing itself.

#![no_std]

use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_quicknet::{round_at, Proof};
use vector_interface::{Entry, IDENTITY};
use vector_tunneling_sdk::{
    depth, drawn, forward, in_window, slot_drawn, stands_first, Identity, Stage, TunnelError,
    ACTION_AT, AHEAD, INSTRUCTIONS_SYSVAR, KEY4_AT, PROOF_LEN, STAGE_AT, STATE_LEN,
};

mod signers;

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_tunneling_sdk::ID;

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let accounts = &*accounts;
    // With the vector account alone this is an Expand, as Vector creates the account. It refuses a key that could never sign, and one made with a moment under way.
    if let [vector] = accounts {
        vector_interface::verify(program_id, STATE_LEN, accounts, instruction_data, |_, _| {
            Ok(())
        })?;
        let account = vector.try_borrow()?;
        let identity = account
            .get(IDENTITY..)
            .ok_or(ProgramError::InvalidAccountData)?;
        return match Identity::parse(vector.address(), identity) {
            Some(key) if key.stage == 0 && *key.action == [0; 32] => Ok(()),
            _ => Err(TunnelError::BadKey.into()),
        };
    }
    vector_interface::verify(
        program_id,
        STATE_LEN,
        accounts,
        instruction_data,
        |identity, entry| {
            let [vector, _, sysvar, ..] = accounts else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            if sysvar.address() != &INSTRUCTIONS_SYSVAR {
                return Err(ProgramError::UnsupportedSysvar);
            }
            let clock = Clock::get()?;
            let now = Now {
                round: round_at(clock.unix_timestamp),
                slot: clock.slot,
            };
            verify(
                vector.address(),
                identity,
                entry,
                &sysvar.try_borrow()?,
                now,
            )
        },
    )
}

/// the ledger's clock: the round quicknet is at by its time, and its slot.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub round: u64,
    pub slot: u64,
}

// checks the tunnel at `vector`, which holds `identity`, at `now`.
// A proof picks a step of the moment. No signature picks the manual path, or when the state is written the recovery path or key 4's finish.
pub fn verify(
    vector: &Address,
    identity: &[u8],
    entry: Entry,
    sysvar: &[u8],
    now: Now,
) -> ProgramResult {
    let key = Identity::parse(vector, identity).ok_or(TunnelError::BadKey)?;
    let signers = signers::listed(sysvar, vector)?;
    // a key that has signed is public, so every account that signs must leave it for a new one here.
    if !signers.all_moved() {
        return Err(TunnelError::NotMoved.into());
    }
    let held = State::of(&key_state(&key));
    let mut written = key_state(&key);
    entry
        .updates
        .apply(&mut written)
        .ok_or(ProgramError::InvalidInstructionData)?;
    let new = State::of(&written);
    let moment = Moment {
        vector,
        key: &key,
        held: &held,
        new: &new,
        signers: &signers,
        sysvar,
        now,
    };
    match (entry.signature.len(), entry.updates.is_empty()) {
        (0, true) => moment.manual(),
        (0, false) if new.key4 != held.key4 => moment.recovery(),
        (0, false) => moment.finish(),
        (PROOF_LEN, _) => {
            let proof =
                Proof::from_bytes(entry.signature).ok_or(ProgramError::InvalidInstructionData)?;
            moment.step(&proof)
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

// the parts of the state.
struct State {
    after: u64,
    chains: [[u8; 32]; 2],
    key4: [u8; 32],
    stage: u8,
    action: [u8; 32],
}

impl State {
    fn of(state: &[u8; STATE_LEN as usize]) -> Self {
        let at = |from: u16| -> [u8; 32] {
            let from = usize::from(from);
            state[from..from + 32].try_into().unwrap()
        };
        Self {
            after: u64::from_le_bytes(state[..8].try_into().unwrap()),
            chains: [at(8), at(40)],
            key4: at(KEY4_AT),
            stage: state[usize::from(STAGE_AT)],
            action: at(ACTION_AT),
        }
    }
}

///the state as the account holds it now.
fn key_state(key: &Identity) -> [u8; STATE_LEN as usize] {
    let mut state = [0; STATE_LEN as usize];
    state[..8].copy_from_slice(&key.after.to_le_bytes());
    state[8..40].copy_from_slice(&key.chains[0]);
    state[40..72].copy_from_slice(&key.chains[1]);
    state[usize::from(KEY4_AT)..usize::from(STAGE_AT)].copy_from_slice(key.key4);
    state[usize::from(STAGE_AT)] = key.stage;
    state[usize::from(ACTION_AT)..].copy_from_slice(key.action);
    state
}

// One transaction of the tunnel: the key, the state it holds and the state the Verify writes, who signs, and the clock.
struct Moment<'a> {
    vector: &'a Address,
    key: &'a Identity<'a>,
    held: &'a State,
    new: &'a State,
    signers: &'a signers::Signers,
    sysvar: &'a [u8],
    now: Now,
}

impl Moment<'_> {
    fn stage(&self) -> Stage {
        Stage::from_byte(self.key.stage).unwrap_or(Stage::IDLE)
    }

    // Whether the action under way is still alive: within its life of rounds from the round of its first step.
    fn alive(&self) -> bool {
        self.now.round <= self.key.after.saturating_add(self.key.life.into())
    }

    // One account of each person signs.
    fn each_person(&self) -> ProgramResult {
        for n in 1..=self.key.people {
            if !self
                .key
                .person(n)
                .iter()
                .any(|account| self.signers.contains(account))
            {
                return Err(TunnelError::SignerMissing.into());
            }
        }
        Ok(())
    }

    //exactly the drawn account of person `n` signs, and none of its other three.
    fn drawn_signs(&self, n: u8, pick: usize) -> ProgramResult {
        for (i, account) in self.key.person(n).iter().enumerate() {
            if self.signers.contains(account) != (i == pick) {
                return Err(TunnelError::NotDrawnKey.into());
            }
        }
        Ok(())
    }

    fn manual(&self) -> ProgramResult {
        if !self.signers.contains(self.key.key4) {
            return Err(TunnelError::Key4Missing.into());
        }
        self.each_person()
    }

    // the only write is a new key 4, and the tunnel signs for nothing a Passthrough runs, so no value leaves it.
    fn recovery(&self) -> ProgramResult {
        let (held, new) = (self.held, self.new);
        let kept = new.after == held.after
            && new.chains == held.chains
            && new.stage == held.stage
            && new.action == held.action;
        if !kept {
            return Err(TunnelError::StateChanged.into());
        }
        if !self.key.fits_key4(self.vector, &new.key4) {
            return Err(TunnelError::BadKey.into());
        }
        if !self.signers.contains(self.key.recovery()) {
            return Err(TunnelError::RecoveryMissing.into());
        }
        self.each_person()?;
        if self.signers.acts {
            return Err(TunnelError::RecoveryActs.into());
        }
        Ok(())
    }

    // Key 4 runs an action both persons approved, while it is alive, and the stage and the action go back to nothing.
    fn finish(&self) -> ProgramResult {
        if self.stage().step != 2 {
            return Err(TunnelError::NotThisStep.into());
        }
        if !self.alive() {
            return Err(TunnelError::Expired.into());
        }
        self.cleared()?;
        if !self.signers.contains(self.key.key4) {
            return Err(TunnelError::Key4Missing.into());
        }
        self.runs_the_action()
    }

    //the last step and the finish write nothing but a stage and an action of nothing.
    fn cleared(&self) -> ProgramResult {
        let (held, new) = (self.held, self.new);
        match new.after == held.after
            && new.chains == held.chains
            && new.stage == 0
            && new.action == [0; 32]
        {
            true => Ok(()),
            false => Err(TunnelError::StateChanged.into()),
        }
    }

    fn runs_the_action(&self) -> ProgramResult {
        match self.signers.action(self.sysvar, self.vector) {
            Some(action) if action == *self.key.action => Ok(()),
            _ => Err(TunnelError::ActionChanged.into()),
        }
    }

    // A step of the moment. A round after the stored `after` starts an action, the stored round takes the next step, and quicknet's pairing comes last.
    fn step(&self, proof: &Proof) -> ProgramResult {
        // Only the recovery path names a new key 4.
        if self.new.key4 != self.held.key4 {
            return Err(TunnelError::StateChanged.into());
        }
        let round = proof.round();
        let randomness = proof.randomness();
        if round > self.key.after {
            self.first(round, &randomness)?;
        } else if round == self.key.after {
            let proposed = Stage::from_byte(self.new.stage).ok_or(TunnelError::StateChanged)?;
            match (self.stage().step, proposed.step) {
                // A round opens the tunnel once.
                (0, _) => return Err(TunnelError::TooEarly.into()),
                (1, 2) => self.second(&randomness)?,
                (2, 0) => self.last(&randomness)?,
                _ => return Err(TunnelError::NotThisStep.into()),
            }
        } else {
            return Err(TunnelError::TooEarly.into());
        }
        if !proof.verify() {
            return Err(TunnelError::NotQuicknet.into());
        }
        Ok(())
    }

    // The first step: at a round that opens the tunnel, within the window, the first person's drawn account alone. It stores the round, that person's value, the stage and the action.
    fn first(&self, round: u64, randomness: &[u8; 32]) -> ProgramResult {
        let (key, new) = (self.key, self.new);
        if self.stage().step != 0 && self.alive() {
            return Err(TunnelError::NotThisStep.into());
        }
        if new.after != round {
            return Err(TunnelError::AfterNotRound.into());
        }
        if round > self.now.round.saturating_add(AHEAD) {
            return Err(TunnelError::NotYet.into());
        }
        if self.now.round > round.saturating_add(key.window.into()) {
            return Err(TunnelError::Closed.into());
        }
        // who goes first comes from the round and both stored chain ends, so both persons know it before either reveals a value..
        let first = match key.people {
            2 => stands_first(self.vector, randomness, &key.chains),
            _ => 1,
        };
        let f = usize::from(first) - 1;
        if key.people == 2
            && key
                .person(3 - first)
                .iter()
                .any(|account| self.signers.contains(account))
        {
            return Err(TunnelError::WrongOrder.into());
        }
        // The first person's account comes from the round and that person's value one step before its chain end.
        let back = depth(&new.chains[f], &key.chains[f]).ok_or(TunnelError::BadChain)?;
        let mut values = key.chains;
        values[f] = forward(&new.chains[f], back - 1);
        self.drawn_signs(first, drawn(self.vector, first, randomness, &values))?;
        let mut depths = [1, 1];
        depths[f] = back;
        let stage = Stage {
            step: if key.people == 2 { 1 } else { 2 },
            first,
            depths,
        };
        if new.chains[1 - f] != key.chains[1 - f] || new.stage != stage.to_byte() {
            return Err(TunnelError::StateChanged.into());
        }
        if self.signers.acts {
            return Err(TunnelError::StepActs.into());
        }
        if !key.opens(self.vector, randomness) {
            return Err(TunnelError::Barrier.into());
        }
        Ok(())
    }

    // The values one step before each chain end that the action's steps revealed, as the stored ends and the stage give them back.
    fn revealed(&self, depths: [u8; 2]) -> [[u8; 32]; 2] {
        let mut values = self.key.chains;
        for n in 0..usize::from(self.key.people) {
            values[n] = forward(&self.key.chains[n], depths[n] - 1);
        }
        values
    }

    // the second step: the second person's drawn account alone, in its slot, while the action is alive.
    fn second(&self, randomness: &[u8; 32]) -> ProgramResult {
        let (key, new) = (self.key, self.new);
        if !self.alive() {
            return Err(TunnelError::Expired.into());
        }
        let stage = self.stage();
        let (first, second) = (stage.first, 3 - stage.first);
        let (f, s) = (usize::from(first) - 1, usize::from(second) - 1);
        if key
            .person(first)
            .iter()
            .any(|account| self.signers.contains(account))
        {
            return Err(TunnelError::NotThisStep.into());
        }
        let back = depth(&new.chains[s], &key.chains[s]).ok_or(TunnelError::BadChain)?;
        let mut values = self.revealed(stage.depths);
        values[s] = forward(&new.chains[s], back - 1);
        self.drawn_signs(second, drawn(self.vector, second, randomness, &values))?;
        let mut depths = stage.depths;
        depths[s] = back;
        let next = Stage {
            step: 2,
            first,
            depths,
        };
        let kept = new.after == key.after
            && new.chains[f] == key.chains[f]
            && new.action == *key.action
            && new.stage == next.to_byte();
        if !kept {
            return Err(TunnelError::StateChanged.into());
        }
        let x = slot_drawn(self.vector, 2, randomness, &values, key.span);
        if !in_window(self.now.slot, x, key.span, key.late) {
            return Err(TunnelError::NotThisSlot.into());
        }
        if self.signers.acts {
            return Err(TunnelError::StepActs.into());
        }
        Ok(())
    }

    // the last step: the round's proof alone, in its slot, while the action is alive, runs exactly the stored action.
    fn last(&self, randomness: &[u8; 32]) -> ProgramResult {
        let key = self.key;
        if !self.alive() {
            return Err(TunnelError::Expired.into());
        }
        if !self.signers.only(self.vector.as_array()) {
            return Err(TunnelError::NotThisStep.into());
        }
        self.cleared()?;
        let values = self.revealed(self.stage().depths);
        let x = slot_drawn(self.vector, 3, randomness, &values, key.span);
        if !in_window(self.now.slot, x, key.span, key.late) {
            return Err(TunnelError::NotThisSlot.into());
        }
        self.runs_the_action()
    }
}
