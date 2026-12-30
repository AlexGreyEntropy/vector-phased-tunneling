//every rule of a moment in three steps, offline: the first person signs when a round opens the tunnel, the second in a slot drawn from both persons' values, and the round's proof alone runs the stored action in a slot of its own.
// Key 4 can finish an action both persons approved, while it is alive, and the manual and recovery paths stay as they are.
// The people's accounts are ML-DSA-44 here, and the program checks any scheme's account the same way.


mod common;



use common::{rounds, Round, World};
use fips204::ml_dsa_44;
use mollusk_svm::result::types::TransactionProgramResult::{self, Failure};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use vector_mldsa44::MlDsa44;
use vector_signer::{create_withdraw_instruction, Account as Vector, Key, Options, SignError};
use vector_tunneling_client::{keys, prepare, v2};
use vector_tunneling_sdk::{
    action_of, drawn, forward, slot_drawn, stands_first, Identity, Path, Stage, Tunnel,
    TunnelError, Update, ACTION_AT, KEY4_AT, PROOF_LEN, STAGE_AT,
};



const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};
const IN_TUNNEL: u64 = 1_000_000_000;
const WITHDRAWN: u64 = 5_000_000;
const CHAIN: usize = 20;
const WINDOW: u32 = 3;
const SPAN: u32 = 32;
const LATE: u32 = 8;
const LIFE: u32 = 20;



fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


struct Account {
    vector: Vector<MlDsa44>,
    private: ml_dsa_44::PrivateKey,
}


fn account(seed: u8) -> Account {
    let (key, private) = keys::mldsa44_from_seed(&[seed; 32]);
    Account {
        vector: Vector::new(key),
        private,
    }
}


struct Steps {
    world: World,
    people: u8,
    persons: Vec<Vec<Account>>,
    seeds: [[u8; 32]; 2],
    /// how far along each person's chain the tunnel is.
    used: [usize; 2],
    key4: Account,
    recovery: Account,
    tunnel: Vector<Tunnel>,
    round: Round,
    receiver: Address,
    next: u8,
    ///whether the proof's last byte, a hint, is changed: the round and its randomness stay, and only quicknet's check fails.
    flip: bool,
}


// A tunnel of `people` with 1 SOL and every account it names shown, the clock at the newest real round, and odds that every round meets when `odds` is 1.
fn steps(people: u8, odds: u64) -> Steps {
    let mut s = hidden_steps(people, odds);
    for account in s.persons.iter().flatten().chain([&s.key4, &s.recovery]) {
        s.world.create(&account.vector, 0).unwrap();
    }
    s
}



//the same tunnel with none of the accounts it names created, so none of their keys is on the ledger.
fn hidden_steps(people: u8, odds: u64) -> Steps {
    let mut world = World::new();
    let persons: Vec<Vec<Account>> = (0..people)
        .map(|n| (0..4).map(|i| account(10 + 10 * n + i)).collect())
        .collect();
    let key4 = account(99);
    let recovery = account(98);
    let seeds = [[1; 32], [2; 32]];
    let ends = [
        chain(&seeds[0], CHAIN),
        if people == 2 {
            chain(&seeds[1], CHAIN)
        } else {
            [0; 32]
        },
    ];
    let mut addresses: Vec<Address> = persons
        .iter()
        .flatten()
        .map(|a| a.vector.address())
        .collect();
    addresses.push(recovery.vector.address());
    let key = Tunnel::new(
        0,
        ends,
        &key4.vector.address(),
        odds,
        WINDOW,
        SPAN,
        LATE,
        LIFE,
        people,
        &addresses,
    );
    let tunnel = Vector::new(key.unwrap());
    world.create(&tunnel, IN_TUNNEL).unwrap();
    let round = rounds().pop().unwrap();
    world.round = round.number;
    Steps {
        world,
        people,
        persons,
        seeds,
        used: [0, 0],
        key4,
        recovery,
        tunnel,
        round,
        receiver: Address::new_unique(),
        next: 150,
        flip: false,
    }
}


impl Steps {
    fn key(&self) -> (u64, [[u8; 32]; 2], [u8; 32], u8, [u8; 32]) {
        let identity = self.world.identity(&self.tunnel.address());
        let key = Identity::parse(&self.tunnel.address(), &identity).unwrap();
        (key.after, key.chains, *key.key4, key.stage, *key.action)
    }

    // Person `p`'s value `back` hashes before the chain end the tunnel holds now.
    fn value(&self, p: u8, back: usize) -> [u8; 32] {
        let n = usize::from(p) - 1;
        chain(&self.seeds[n], CHAIN - self.used[n] - back)
    }

    fn randomness(&self) -> [u8; 32] {
        self.round.randomness()
    }

    fn proof(&self) -> Vec<u8> {
        let mut proof = self.round.proof();
        if self.flip {
            *proof.last_mut().unwrap() ^= 1;
        }
        proof
    }

    // who goes first: one bit of the round and both stored chain ends.
    fn first(&self) -> u8 {
        match self.people {
            2 => stands_first(&self.tunnel.address(), &self.randomness(), &self.key().1),
            _ => 1,
        }
    }

    fn withdraw(&self) -> Instruction {
        create_withdraw_instruction(&self.tunnel.address(), &self.receiver, WITHDRAWN)
    }

    fn action(&self) -> [u8; 32] {
        action_of(&self.tunnel.address(), &[self.withdraw()])
    }

    fn on(&self, path: Path) -> Vector<Tunnel> {
        Vector::from_address(self.tunnel.address(), self.tunnel.key().on(path))
    }

    /// Vector's Migrate that moves `who` to a fresh key, which then stands in its place.
    fn moving(&mut self, who: (usize, usize)) -> Instruction {
        let next = account(self.next);
        self.next += 1;
        let current = &self.persons[who.0][who.1];
        let mut moves = current
            .vector
            .migrate(&self.world.payer, next.vector.key())
            .unwrap();
        moves.remove(0)
    }

    // the transaction `signers` and the tunnel sign, the tunnel on `path` with `update` and `proof`, whose Passthrough runs `run`.
    fn transaction(
        &self,
        signers: &[&Account],
        path: Path,
        update: Update,
        proof: Vec<u8>,
        run: &[Instruction],
    ) -> Vec<Instruction> {
        let mut approvals: Vec<prepare::Approval> = signers
            .iter()
            .map(|a| {
                prepare::approval(&a.vector, self.world.nonce(&a.vector.address()), ()).unwrap()
            })
            .collect();
        let tunnel = self.on(path);
        let nonce = self.world.nonce(&tunnel.address());
        approvals.push(prepare::approval(&tunnel, nonce, update).unwrap());
        let prepared = prepare::prepare(&approvals, &self.world.payer, run, &OPTIONS).unwrap();
        let mut signatures: Vec<Vec<u8>> = signers
            .iter()
            .zip(&prepared.messages)
            .map(|(a, message)| keys::mldsa44_sign(&a.private, message).unwrap())
            .collect();
        signatures.push(proof);
        prepared.finish(&signatures).unwrap()
    }

    // the account the draw picks for the first person: from the round, its own value and the other's stored chain end.
    fn first_pick(&self) -> usize {
        let first = self.first();
        let mut values = self.key().1;
        values[usize::from(first) - 1] = self.value(first, 1);
        drawn(&self.tunnel.address(), first, &self.randomness(), &values)
    }

    /// What the first step of `person` writes, with its value `back` hashes before its chain end.
    fn first_update(&self, person: u8, back: usize) -> Update {
        let mut depths = [1, 1];
        depths[usize::from(person) - 1] = back as u8;
        let stage = Stage {
            step: if self.people == 2 { 1 } else { 2 },
            first: person,
            depths,
        };
        Update::First {
            round: self.round.number,
            person,
            value: self.value(person, back),
            stage: stage.to_byte(),
            action: self.action(),
        }
    }

    // The first step: the first person's drawn account moves, and the tunnel stores the round, that person's value, the stage and the action.
    fn first_step(
        &mut self,
        who: (usize, usize),
        back: usize,
        run: Option<Vec<Instruction>>,
    ) -> Vec<Instruction> {
        let update = self.first_update(who.0 as u8 + 1, back);
        let run = match run {
            Some(run) => run,
            None => vec![self.moving(who)],
        };
        let signer = &self.persons[who.0][who.1];
        self.transaction(&[signer], Path::Moment, update, self.proof(), &run)
    }

    /// lands the first step of the first person, with a value one step back, and shows its new key.
    fn take_first(&mut self) {
        let first = self.first();
        let who = (usize::from(first) - 1, self.first_pick());
        let transaction = self.first_step(who, 1, None);
        self.world.send(&transaction).unwrap();
        self.used[who.0] += 1;
        self.show(who);
    }

    // The values one step before the old chain ends, after the steps so far.
    fn fixed_now(&self) -> [[u8; 32]; 2] {
        let (_, ends, _, stage, _) = self.key();
        let stage = Stage::from_byte(stage).unwrap();
        let mut values = [[0; 32]; 2];
        for n in 0..usize::from(self.people) {
            let stepped = match stage.step {
                2 => true,
                1 => n + 1 == usize::from(stage.first),
                _ => false,
            };
            values[n] = match stepped {
                true => forward(&ends[n], stage.depths[n] - 1),
                false => chain(&self.seeds[n], CHAIN - self.used[n] - 1),
            };
        }
        values
    }

    fn second_pick(&self, values: &[[u8; 32]; 2]) -> usize {
        let second = 3 - self.first_of_stage();
        drawn(&self.tunnel.address(), second, &self.randomness(), values)
    }

    fn first_of_stage(&self) -> u8 {
        Stage::from_byte(self.key().3).unwrap().first
    }

    // the slot a step may land from, after the steps so far.
    fn slot_of(&self, step: u8) -> u64 {
        slot_drawn(
            &self.tunnel.address(),
            step,
            &self.randomness(),
            &self.fixed_now_with_second(),
            SPAN,
        )
    }

    // For the second step the second person's value is not stored yet: the one it reveals counts.
    fn fixed_now_with_second(&self) -> [[u8; 32]; 2] {
        let mut values = self.fixed_now();
        if Stage::from_byte(self.key().3).unwrap().step == 1 {
            let second = 3 - self.first_of_stage();
            values[usize::from(second) - 1] = self.value(second, 1);
        }
        values
    }

    // A slot at `offset` from the drawn slot of `step`, in the next span from the ledger's slot now.
    fn slot_at(&self, step: u8, offset: i64) -> u64 {
        let x = self.slot_of(step);
        let base = self.world.slot - self.world.slot % u64::from(SPAN) + u64::from(SPAN) * 2;
        (base as i64 + x as i64 + offset) as u64
    }

    fn second_step(&mut self, who: (usize, usize)) -> Vec<Instruction> {
        let person = who.0 as u8 + 1;
        let first = self.first_of_stage();
        let mut depths = [1, 1];
        depths[usize::from(first) - 1] =
            Stage::from_byte(self.key().3).unwrap().depths[usize::from(first) - 1];
        let stage = Stage {
            step: 2,
            first,
            depths,
        };
        let update = Update::Second {
            person,
            value: self.value(person, 1),
            stage: stage.to_byte(),
        };
        let run = vec![self.moving(who)];
        let signer = &self.persons[who.0][who.1];
        self.transaction(&[signer], Path::Moment, update, self.proof(), &run)
    }

    //lands the second step in its slot and shows the new key.
    fn take_second(&mut self) {
        let values = self.fixed_now_with_second();
        let second = 3 - self.first_of_stage();
        let who = (usize::from(second) - 1, self.second_pick(&values));
        self.world.slot = self.slot_at(2, 0);
        let transaction = self.second_step(who);
        self.world.send(&transaction).unwrap();
        self.used[who.0] += 1;
        self.show(who);
    }

    fn last_step(&self, run: &[Instruction], signers: &[&Account]) -> Vec<Instruction> {
        self.transaction(signers, Path::Moment, Update::Last, self.proof(), run)
    }

    // Shows the fresh key `who` moved to, so it can sign again.
    fn show(&mut self, who: (usize, usize)) {
        let next = account(self.next - 1);
        let address = self.persons[who.0][who.1].vector.address();
        let vector = Vector::from_address(address, next.vector.key().clone());
        self.world.create(&vector, 0).unwrap();
        self.persons[who.0][who.1] = Account {
            vector,
            private: next.private,
        };
    }

    // Key 4's finish: key 4 signs and moves, and the Passthrough runs `run`. Without key 4 only the tunnel signs.
    fn finish(&mut self, run: &[Instruction], with_key4: bool) -> Vec<Instruction> {
        let mut run = run.to_vec();
        let mut signers: Vec<&Account> = vec![];
        if with_key4 {
            let next = account(self.next);
            self.next += 1;
            let mut moves = self
                .key4
                .vector
                .migrate(&self.world.payer, next.vector.key())
                .unwrap();
            run.push(moves.remove(0));
            signers.push(&self.key4);
        }
        self.transaction(&signers, Path::Finish, Update::Finish, vec![], &run)
    }

    // the transaction `signers` and a tunnel key that writes `updates` sign, with `proof` when the tunnel carries one, and whose Passthrough runs `run`.
    fn writing(
        &self,
        signers: &[&Account],
        updates: Vec<(u16, Vec<u8>)>,
        proof: Option<Vec<u8>>,
        run: &[Instruction],
    ) -> Vec<Instruction> {
        let writes = Writes {
            tunnel: self.tunnel.key().clone(),
            updates,
            signature_len: proof.as_ref().map_or(0, |_| PROOF_LEN),
        };
        let tunnel = Vector::from_address(self.tunnel.address(), writes);
        let mut approvals: Vec<prepare::Approval> = signers
            .iter()
            .map(|a| {
                prepare::approval(&a.vector, self.world.nonce(&a.vector.address()), ()).unwrap()
            })
            .collect();
        approvals
            .push(prepare::approval(&tunnel, self.world.nonce(&tunnel.address()), ()).unwrap());
        let prepared = prepare::prepare(&approvals, &self.world.payer, run, &OPTIONS).unwrap();
        let mut signatures: Vec<Vec<u8>> = signers
            .iter()
            .zip(&prepared.messages)
            .map(|(a, message)| keys::mldsa44_sign(&a.private, message).unwrap())
            .collect();
        signatures.push(proof.unwrap_or_default());
        prepared.finish(&signatures).unwrap()
    }

    // the second step as `second_step` builds it, from a tunnel key that also writes `extra`.
    fn second_writing(&mut self, extra: (u16, Vec<u8>)) -> Vec<Instruction> {
        let values = self.fixed_now_with_second();
        let first = self.first_of_stage();
        let second = 3 - first;
        let who = (usize::from(second) - 1, self.second_pick(&values));
        self.world.slot = self.slot_at(2, 0);
        let mut depths = [1, 1];
        depths[usize::from(first) - 1] =
            Stage::from_byte(self.key().3).unwrap().depths[usize::from(first) - 1];
        let stage = Stage {
            step: 2,
            first,
            depths,
        };
        let mut updates = vec![
            (chain_of(second), self.value(second, 1).to_vec()),
            (STAGE_AT, vec![stage.to_byte()]),
            extra,
        ];
        updates.sort_by_key(|(at, _)| *at);
        let run = vec![self.moving(who)];
        let signer = &self.persons[who.0][who.1];
        self.writing(&[signer], updates, Some(self.proof()), &run)
    }
}



/// where the chain end of `person` stands in the state.
fn chain_of(person: u8) -> u16 {
    8 + 32 * (u16::from(person) - 1)
}



fn code(result: Result<u64, TransactionProgramResult>) -> Option<u32> {
    match result {
        Err(Failure(_, ProgramError::Custom(code))) => Some(code),
        _ => None,
    }
}



fn refused(result: Result<u64, TransactionProgramResult>, error: TunnelError) {
    assert_eq!(code(result), Some(error as u32), "expected {error:?}");
}



#[test]
fn a_round_that_opens_the_tunnel_lets_the_first_person_step_alone_and_stores_the_stage_and_the_action(
) {
    let mut s = steps(2, 1);
    let first = s.first();
    let (_, ends, key4, _, _) = s.key();
    s.take_first();
    let (after, now, held4, stage, action) = s.key();
    assert_eq!(after, s.round.number);
    let n = usize::from(first) - 1;
    assert_eq!(now[n], chain(&s.seeds[n], CHAIN - 1));
    assert_eq!(now[1 - n], ends[1 - n]);
    assert_eq!(held4, key4);
    let mut depths = [1, 1];
    depths[n] = 1;
    assert_eq!(
        Stage::from_byte(stage),
        Some(Stage {
            step: 1,
            first,
            depths
        })
    );
    assert_eq!(action, s.action());
    assert_eq!(s.world.lamports(&s.receiver), 0);
}



#[test]
fn the_second_person_cannot_take_the_first_step() {
    let mut s = steps(2, 1);
    let second = 3 - s.first();
    let mut values = s.key().1;
    values[usize::from(second) - 1] = s.value(second, 1);
    let pick = drawn(&s.tunnel.address(), second, &s.randomness(), &values);
    let transaction = s.first_step((usize::from(second) - 1, pick), 1, None);
    refused(s.world.send(&transaction), TunnelError::WrongOrder);
}



#[test]
fn an_account_the_draw_did_not_pick_cannot_take_the_first_step() {
    let mut s = steps(2, 1);
    let first = usize::from(s.first()) - 1;
    let other = (s.first_pick() + 1) % 4;
    let transaction = s.first_step((first, other), 1, None);
    refused(s.world.send(&transaction), TunnelError::NotDrawnKey);
}


#[test]
fn the_first_and_second_steps_cannot_act_for_the_tunnel() {
    let mut s = steps(2, 1);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let run = vec![s.withdraw(), s.moving(who)];
    let transaction = s.first_step(who, 1, Some(run));
    refused(s.world.send(&transaction), TunnelError::StepActs);
}


#[test]
fn the_first_step_keeps_the_rules_of_a_round() {
    // a round that is not after the stored `after`, one too far ahead of the clock, one older than the window, one that does not open the tunnel, and a proof quicknet did not make.
    let mut s = steps(2, 1);
    let round = s.round.number;
    let who = (usize::from(s.first()) - 1, s.first_pick());
    s.world.round = round - 3;
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::NotYet);
    s.world.round = round + u64::from(WINDOW) + 1;
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::Closed);
    s.world.round = round + u64::from(WINDOW);
    let transaction = s.first_step(who, 1, None);
    s.world.send(&transaction).unwrap();

    let mut s = steps(2, u64::MAX);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::Barrier);

    let mut s = steps(2, 1);
    s.flip = true;
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::NotQuicknet);
}



#[test]
fn a_first_step_waits_while_an_action_is_alive_and_lands_once_it_is_dead() {
    // The fixture's last three rounds: an old one, then two in a row.
    let at = |n: usize| -> Round {
        let mut all = rounds();
        all.remove(all.len() - n)
    };
    let mut s = steps(2, 1);
    s.round = at(2);
    s.world.round = s.round.number;
    s.take_first();
    s.round = at(1);
    s.world.round = s.round.number;
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::NotThisStep);

    let mut s = steps(2, 1);
    s.round = at(3);
    s.world.round = s.round.number;
    s.take_first();
    let old = s.round.number;
    s.round = at(2);
    s.world.round = s.round.number;
    assert!(s.round.number > old + u64::from(LIFE));
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    s.world.send(&transaction).unwrap();
    assert_eq!(s.key().0, s.round.number);
}



#[test]
fn a_first_step_with_the_round_of_an_action_under_way_is_refused() {
    let mut s = steps(2, 1);
    s.take_first();
    let who = (usize::from(s.first_of_stage()) - 1, 0);
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
}


#[test]
fn the_second_step_lands_only_in_its_drawn_slot_window() {
    let mut s = steps(2, 1);
    s.take_first();
    let values = s.fixed_now_with_second();
    let second = 3 - s.first_of_stage();
    let who = (usize::from(second) - 1, s.second_pick(&values));
    for (offset, lands) in [
        (-1, false),
        (i64::from(LATE) + 1, false),
        (i64::from(LATE), true),
    ] {
        s.world.slot = s.slot_at(2, offset);
        let transaction = s.second_step(who);
        let result = s.world.send(&transaction);
        match lands {
            true => {
                result.unwrap();
            }
            false => refused(result, TunnelError::NotThisSlot),
        }
        s.next -= 1;
    }
}



#[test]
fn the_second_step_needs_the_drawn_account_of_the_second_person() {
    let mut s = steps(2, 1);
    s.take_first();
    let values = s.fixed_now_with_second();
    let second = 3 - s.first_of_stage();
    let pick = s.second_pick(&values);
    s.world.slot = s.slot_at(2, 0);
    let transaction = s.second_step((usize::from(second) - 1, (pick + 1) % 4));
    refused(s.world.send(&transaction), TunnelError::NotDrawnKey);
    // the first person cannot sign the second step.
    let first = usize::from(s.first_of_stage()) - 1;
    let transaction = s.second_step((first, 0));
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
}



#[test]
fn the_second_step_after_the_life_of_the_action_is_refused() {
    let mut s = steps(2, 1);
    s.take_first();
    let values = s.fixed_now_with_second();
    let second = 3 - s.first_of_stage();
    let who = (usize::from(second) - 1, s.second_pick(&values));
    s.world.round = s.round.number + u64::from(LIFE) + 1;
    s.world.slot = s.slot_at(2, 0);
    let transaction = s.second_step(who);
    refused(s.world.send(&transaction), TunnelError::Expired);
}


#[test]
fn the_last_step_runs_the_stored_action_in_its_slot_with_the_proof_alone() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    let (after, ends, _, stage, _) = s.key();
    assert_eq!(Stage::from_byte(stage).unwrap().step, 2);
    s.world.slot = s.slot_at(3, 0);
    let transaction = s.last_step(&[s.withdraw()], &[]);
    s.world.send(&transaction).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), WITHDRAWN);
    assert_eq!(s.key(), (after, ends, s.key().2, 0, [0; 32]));
    // The round opened the tunnel once: it cannot start another action.
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    refused(s.world.send(&transaction), TunnelError::TooEarly);
}



#[test]
fn the_last_step_with_another_action_or_outside_its_slot_is_refused() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    s.world.slot = s.slot_at(3, 0);
    let other = create_withdraw_instruction(&s.tunnel.address(), &s.receiver, WITHDRAWN + 1);
    let transaction = s.last_step(&[other], &[]);
    refused(s.world.send(&transaction), TunnelError::ActionChanged);
    s.world.slot = s.slot_at(3, i64::from(LATE) + 1);
    let transaction = s.last_step(&[s.withdraw()], &[]);
    refused(s.world.send(&transaction), TunnelError::NotThisSlot);
}


#[test]
fn the_tunnels_own_move_stays_in_the_hash_of_the_last_step() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    s.world.slot = s.slot_at(3, 0);
    let mut moves = s
        .tunnel
        .migrate(&s.world.payer, account(250).vector.key())
        .unwrap();
    let transaction = s.last_step(&[s.withdraw(), moves.remove(0)], &[]);
    refused(s.world.send(&transaction), TunnelError::ActionChanged);
}


#[test]
fn the_last_step_is_the_proof_alone_and_comes_after_the_second() {
    let mut s = steps(2, 1);
    s.take_first();
    s.world.slot = s.slot_at(3, 0);
    let transaction = s.last_step(&[s.withdraw()], &[]);
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
    s.take_second();
    s.world.slot = s.slot_at(3, 0);
    // A person that signs moves too, as every signer must, and is still refused.
    let moves = s.moving((0, 0));
    let signer = &s.persons[0][0];
    let transaction = s.last_step(&[s.withdraw(), moves], &[signer]);
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
    s.world.round = s.round.number + u64::from(LIFE) + 1;
    let transaction = s.last_step(&[s.withdraw()], &[]);
    refused(s.world.send(&transaction), TunnelError::Expired);
}


#[test]
fn one_person_steps_once_and_then_the_round_runs_the_action() {
    let mut s = steps(1, 1);
    s.take_first();
    assert_eq!(Stage::from_byte(s.key().3).unwrap().step, 2);
    s.world.slot = s.slot_at(3, 0);
    let transaction = s.last_step(&[s.withdraw()], &[]);
    s.world.send(&transaction).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), WITHDRAWN);
}



#[test]
fn key_4_finishes_an_action_both_persons_approved_while_it_is_alive() {
    let mut s = steps(2, 1);
    s.take_first();
    let run = [s.withdraw()];
    let transaction = s.finish(&run, true);
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
    s.take_second();
    let other = [create_withdraw_instruction(
        &s.tunnel.address(),
        &s.receiver,
        1,
    )];
    let transaction = s.finish(&other, true);
    refused(s.world.send(&transaction), TunnelError::ActionChanged);
    let transaction = s.finish(&run, false);
    refused(s.world.send(&transaction), TunnelError::Key4Missing);
    let round = s.world.round;
    s.world.round = s.round.number + u64::from(LIFE) + 1;
    let transaction = s.finish(&run, true);
    refused(s.world.send(&transaction), TunnelError::Expired);
    s.world.round = round;
    let transaction = s.finish(&run, true);
    s.world.send(&transaction).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), WITHDRAWN);
    assert_eq!(s.key().3, 0);
}


#[test]
fn the_manual_path_lands_while_an_action_waits_and_leaves_it_waiting() {
    let mut s = steps(2, 1);
    s.take_first();
    let before = s.key();
    let next = [account(200), account(201), account(202)];
    let mut run = vec![s.withdraw()];
    for (signer, to) in [&s.key4, &s.persons[0][0], &s.persons[1][0]]
        .iter()
        .zip(&next)
    {
        let mut moves = signer
            .vector
            .migrate(&s.world.payer, to.vector.key())
            .unwrap();
        run.push(moves.remove(0));
    }
    let signers = [&s.key4, &s.persons[0][0], &s.persons[1][0]];
    let transaction = s.transaction(&signers, Path::Manual, Update::Manual, vec![], &run);
    s.world.send(&transaction).unwrap();
    assert_eq!(s.key(), before);
}


#[test]
fn recovery_names_a_new_key_4_and_leaves_the_waiting_action() {
    let mut s = steps(2, 1);
    s.take_first();
    let next = [account(210), account(211), account(212)];
    let mut run = vec![];
    for (signer, to) in [&s.recovery, &s.persons[0][1], &s.persons[1][1]]
        .iter()
        .zip(&next)
    {
        let mut moves = signer
            .vector
            .migrate(&s.world.payer, to.vector.key())
            .unwrap();
        run.push(moves.remove(0));
    }
    let signers = [&s.recovery, &s.persons[0][1], &s.persons[1][1]];
    let key4 = Address::new_unique();
    let transaction = s.transaction(
        &signers,
        Path::Recovery,
        Update::Recovery { key4 },
        vec![],
        &run,
    );
    s.world.send(&transaction).unwrap();
    let (_, _, held4, stage, action) = s.key();
    assert_eq!(held4, key4.to_bytes());
    assert_eq!(Stage::from_byte(stage).unwrap().step, 1);
    assert_eq!(action, s.action());
}


// the hash a moved account holds for `key` until that key is shown.
fn hash_of(key: &MlDsa44) -> [u8; 32] {
    Sha256::new()
        .chain_update(key.verifier())
        .chain_update(key.identity())
        .finalize()
        .into()
}


// A tunnel key that writes whatever updates a test gives it, with a proof or without one: what a step, a recovery or a finish must refuse.
#[derive(Clone)]
struct Writes {
    tunnel: Tunnel,
    updates: Vec<(u16, Vec<u8>)>,
    signature_len: usize,
}



impl Key for Writes {
    type Update = ();
    fn verifier(&self) -> Address {
        self.tunnel.verifier()
    }
    fn identity(&self) -> Vec<u8> {
        self.tunnel.identity()
    }
    fn state_len(&self) -> u16 {
        self.tunnel.state_len()
    }
    fn update(&self, _: &()) -> Result<Vec<u8>, SignError> {
        Ok(vec![])
    }
    fn updates(&self, _: &(), _: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, SignError> {
        Ok(self.updates.clone())
    }
    fn signature_len(&self) -> usize {
        self.signature_len
    }
    fn verify_accounts(&self) -> Vec<AccountMeta> {
        self.tunnel.verify_accounts()
    }
}


#[test]
fn a_second_account_of_the_first_person_is_refused() {
    let mut s = steps(2, 1);
    let first = usize::from(s.first()) - 1;
    let pick = s.first_pick();
    let other = (pick + 1) % 4;
    let run = vec![s.moving((first, pick)), s.moving((first, other))];
    let update = s.first_update(first as u8 + 1, 1);
    let signers = [&s.persons[first][pick], &s.persons[first][other]];
    let transaction = s.transaction(&signers, Path::Moment, update, s.proof(), &run);
    refused(s.world.send(&transaction), TunnelError::NotDrawnKey);
}


#[test]
fn a_value_off_the_chain_or_more_than_four_hashes_back_is_refused() {
    let mut s = steps(2, 1);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 5, None);
    refused(s.world.send(&transaction), TunnelError::BadChain);
    let mut update = s.first_update(who.0 as u8 + 1, 1);
    if let Update::First { value, .. } = &mut update {
        *value = [9; 32];
    }
    let run = vec![s.moving(who)];
    let signer = &s.persons[who.0][who.1];
    let transaction = s.transaction(&[signer], Path::Moment, update, s.proof(), &run);
    refused(s.world.send(&transaction), TunnelError::BadChain);
}



#[test]
fn the_first_step_must_store_its_round_as_after() {
    let mut s = steps(2, 1);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let mut update = s.first_update(who.0 as u8 + 1, 1);
    if let Update::First { round, .. } = &mut update {
        *round -= 1;
    }
    let run = vec![s.moving(who)];
    let signer = &s.persons[who.0][who.1];
    let transaction = s.transaction(&[signer], Path::Moment, update, s.proof(), &run);
    refused(s.world.send(&transaction), TunnelError::AfterNotRound);
}


#[test]
fn a_step_cannot_write_key_4() {
    let mut s = steps(2, 1);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let run = vec![s.moving(who)];
    let writes = Writes {
        tunnel: s.tunnel.key().clone(),
        updates: vec![(KEY4_AT, Address::new_unique().to_bytes().to_vec())],
        signature_len: PROOF_LEN,
    };
    let tunnel = Vector::from_address(s.tunnel.address(), writes);
    let signer = &s.persons[who.0][who.1];
    let approvals = vec![
        prepare::approval(&signer.vector, s.world.nonce(&signer.vector.address()), ()).unwrap(),
        prepare::approval(&tunnel, s.world.nonce(&tunnel.address()), ()).unwrap(),
    ];
    let prepared = prepare::prepare(&approvals, &s.world.payer, &run, &OPTIONS).unwrap();
    let signature = keys::mldsa44_sign(&signer.private, &prepared.messages[0]).unwrap();
    let transaction = prepared.finish(&[signature, s.proof()]).unwrap();
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn a_second_tunnel_in_the_transaction_is_refused() {
    let mut s = steps(2, 1);
    let addresses: Vec<Address> = (s.persons.iter().flatten())
        .chain([&s.recovery])
        .map(|a| a.vector.address())
        .collect();
    let key4 = s.key4.vector.address();
    let other = Tunnel::new(
        0,
        [[3; 32], [4; 32]],
        &key4,
        1,
        WINDOW,
        SPAN,
        LATE,
        LIFE,
        2,
        &addresses,
    );
    let other = Vector::new(other.unwrap());
    s.world.create(&other, 0).unwrap();
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let update = s.first_update(who.0 as u8 + 1, 1);
    let run = vec![s.moving(who)];
    let signer = &s.persons[who.0][who.1];
    let first = s.on(Path::Moment);
    let second = Vector::from_address(other.address(), other.key().on(Path::Moment));
    let approvals = vec![
        prepare::approval(&signer.vector, s.world.nonce(&signer.vector.address()), ()).unwrap(),
        prepare::approval(&first, s.world.nonce(&first.address()), update).unwrap(),
        prepare::approval(&second, s.world.nonce(&second.address()), update).unwrap(),
    ];
    let prepared = prepare::prepare(&approvals, &s.world.payer, &run, &OPTIONS).unwrap();
    let signature = keys::mldsa44_sign(&signer.private, &prepared.messages[0]).unwrap();
    let transaction = prepared.finish(&[signature, s.proof(), s.proof()]).unwrap();
    refused(s.world.send(&transaction), TunnelError::SecondTunnel);
}



#[test]
fn a_tunnel_verify_outside_the_signed_group_is_refused() {
    let mut s = steps(2, 1);
    let who = (usize::from(s.first()) - 1, s.first_pick());
    // the tunnel's own Verify, taken from a first step, then put before a group that only the person signs.
    let step = s.first_step(who, 1, None);
    let tunnel_verify = step
        .iter()
        .find(|ix| ix.program_id == vector_tunneling_sdk::ID)
        .unwrap()
        .clone();
    let run = vec![s.moving(who)];
    let signer = &s.persons[who.0][who.1];
    let options = Options {
        before: std::slice::from_ref(&tunnel_verify),
        after: &[],
        valid_until: u64::MAX,
    };
    let approval =
        prepare::approval(&signer.vector, s.world.nonce(&signer.vector.address()), ()).unwrap();
    let prepared = prepare::prepare(&[approval], &s.world.payer, &run, &options).unwrap();
    let signature = keys::mldsa44_sign(&signer.private, &prepared.messages[0]).unwrap();
    let transaction = prepared.finish(&[signature]).unwrap();
    refused(s.world.send(&transaction), TunnelError::SignerMissing);
}



#[test]
fn a_value_further_back_on_the_chain_does_not_change_the_draw() {
    // The first person sends a value 2, 3 or 4 hashes before its chain end. The draw must still use the value one step before it.
    let mut steering_tried = false;
    for back in 2..=4 {
        let mut s = steps(2, 1);
        let first = s.first();
        let f = usize::from(first) - 1;
        let fair = s.first_pick();
        let mut sent = s.key().1;
        sent[f] = s.value(first, back);
        let steered = drawn(&s.tunnel.address(), first, &s.randomness(), &sent);
        if steered != fair {
            steering_tried = true;
            let transaction = s.first_step((f, steered), back, None);
            refused(s.world.send(&transaction), TunnelError::NotDrawnKey);
        }
        let transaction = s.first_step((f, fair), back, None);
        s.world.send(&transaction).unwrap();
        let (_, ends, _, stage, _) = s.key();
        assert_eq!(ends[f], s.value(first, back));
        assert_eq!(Stage::from_byte(stage).unwrap().depths[f], back as u8);
    }
    assert!(
        steering_tried,
        "no depth gave another draw, so steering was never tried"
    );
}


// A tunnel names accounts by their addresses alone, so an account's key reaches the ledger only when the account is drawn to sign.
#[test]
fn only_the_drawn_account_shows_its_key_and_it_then_holds_the_hash_of_a_new_one() {
    let mut s = hidden_steps(2, 1);
    let named: Vec<Address> = (s.persons.iter().flatten())
        .chain([&s.key4, &s.recovery])
        .map(|a| a.vector.address())
        .collect();
    for address in &named {
        assert!(s.world.account(address).is_none());
    }
    let who = (usize::from(s.first()) - 1, s.first_pick());
    s.world.create(&s.persons[who.0][who.1].vector, 0).unwrap();
    let transaction = s.first_step(who, 1, None);
    s.world.send(&transaction).unwrap();
    let address = s.persons[who.0][who.1].vector.address();
    for other in named.iter().filter(|other| **other != address) {
        assert!(s.world.account(other).is_none());
    }
    assert_eq!(
        s.world.identity(&address),
        hash_of(account(s.next - 1).vector.key())
    );
    assert_eq!(s.world.nonce(&address), [0; 32]);
}


#[test]
fn a_step_whose_signer_does_not_move_is_refused() {
    // No move at all, a withdraw from the signer where its move would stand, Migrate's bytes sent to another program, another instruction of Vector as long as a Migrate, and a Migrate with a shorter hash...
    for case in 0..5 {
        let mut s = steps(2, 1);
        let who = (usize::from(s.first()) - 1, s.first_pick());
        let mut run = vec![s.moving(who)];
        let address = s.persons[who.0][who.1].vector.address();
        match case {
            0 => run.clear(),
            1 => run[0] = create_withdraw_instruction(&address, &Address::new_unique(), 1),
            2 => run[0].program_id = vector_mldsa44::ID,
            3 => run[0].data[0] = 2,
            _ => run[0].data.truncate(34),
        }
        let transaction = s.first_step(who, 1, Some(run));
        refused(s.world.send(&transaction), TunnelError::NotMoved);
    }
}


#[test]
fn each_step_fits_one_transaction() {
    let mut s = steps(2, 1);
    let mut sizes = vec![];
    let who = (usize::from(s.first()) - 1, s.first_pick());
    let transaction = s.first_step(who, 1, None);
    sizes.push(v2::size(&s.world.payer, &transaction).unwrap());
    let first = s.world.send(&transaction).unwrap();
    s.used[who.0] += 1;
    s.show(who);
    let values = s.fixed_now_with_second();
    let second = 3 - s.first_of_stage();
    let who = (usize::from(second) - 1, s.second_pick(&values));
    s.world.slot = s.slot_at(2, 0);
    let transaction = s.second_step(who);
    sizes.push(v2::size(&s.world.payer, &transaction).unwrap());
    let second = s.world.send(&transaction).unwrap();
    s.world.slot = s.slot_at(3, 0);
    let transaction = s.last_step(&[s.withdraw()], &[]);
    sizes.push(v2::size(&s.world.payer, &transaction).unwrap());
    let last = s.world.send(&transaction).unwrap();
    println!("the three steps with ML-DSA-44 accounts: {sizes:?} bytes, {first}, {second} and {last} compute units");
    assert!(sizes.iter().all(|size| *size <= v2::MAX_SIZE));
}


#[test]
fn the_new_refusals_keep_their_numbers() {
    assert_eq!(TunnelError::NotThisStep as u32, 0x112);
    assert_eq!(TunnelError::NotThisSlot as u32, 0x113);
    assert_eq!(TunnelError::ActionChanged as u32, 0x114);
    assert_eq!(TunnelError::Expired as u32, 0x115);
    assert_eq!(TunnelError::StepActs as u32, 0x116);
}


#[test]
fn a_recovery_cannot_write_the_stage_beside_the_new_key_4() {
    let mut s = steps(2, 1);
    s.take_first();
    let next = [account(220), account(221), account(222)];
    let mut run = vec![];
    for (signer, to) in [&s.recovery, &s.persons[0][1], &s.persons[1][1]]
        .iter()
        .zip(&next)
    {
        let mut moves = signer
            .vector
            .migrate(&s.world.payer, to.vector.key())
            .unwrap();
        run.push(moves.remove(0));
    }
    let updates = vec![
        (KEY4_AT, Address::new_unique().to_bytes().to_vec()),
        (STAGE_AT, vec![0]),
    ];
    let signers = [&s.recovery, &s.persons[0][1], &s.persons[1][1]];
    let transaction = s.writing(&signers, updates, None, &run);
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn the_last_step_cannot_keep_the_action_it_runs() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    s.world.slot = s.slot_at(3, 0);
    // Only the stage goes back to nothing, and the action stays...
    let updates = vec![(STAGE_AT, vec![0])];
    let transaction = s.writing(&[], updates, Some(s.proof()), &[s.withdraw()]);
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}


#[test]
fn key_4_cannot_finish_and_keep_the_stage() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    let next = account(s.next);
    s.next += 1;
    let mut moves = s
        .key4
        .vector
        .migrate(&s.world.payer, next.vector.key())
        .unwrap();
    let run = [s.withdraw(), moves.remove(0)];
    // The action goes back to nothing, and the stage of the last step stays.
    let updates = vec![(ACTION_AT, vec![0; 32])];
    let transaction = s.writing(&[&s.key4], updates, None, &run);
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn the_second_step_cannot_come_again_once_the_tunnel_waits_for_the_last() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    let second = 3 - s.first_of_stage();
    let n = usize::from(second) - 1;
    // the right second step in every way but the stage, which waits for the last step already.
    let mut values = s.fixed_now();
    values[n] = s.value(second, 1);
    let pick = drawn(&s.tunnel.address(), second, &s.randomness(), &values);
    let x = slot_drawn(&s.tunnel.address(), 2, &s.randomness(), &values, SPAN);
    s.world.slot = s.world.slot - s.world.slot % u64::from(SPAN) + u64::from(SPAN) * 2 + x;
    let transaction = s.second_step((n, pick));
    refused(s.world.send(&transaction), TunnelError::NotThisStep);
}



#[test]
fn the_first_step_cannot_write_the_chain_end_of_the_other_person() {
    let mut s = steps(2, 1);
    let first = s.first();
    let who = (usize::from(first) - 1, s.first_pick());
    let run = vec![s.moving(who)];
    let stage = Stage {
        step: 1,
        first,
        depths: [1, 1],
    };
    let mut updates = vec![
        (0, s.round.number.to_le_bytes().to_vec()),
        (chain_of(first), s.value(first, 1).to_vec()),
        (chain_of(3 - first), vec![7; 32]),
        (STAGE_AT, [&[stage.to_byte()][..], &s.action()].concat()),
    ];
    updates.sort_by_key(|(at, _)| *at);
    let signer = &s.persons[who.0][who.1];
    let transaction = s.writing(&[signer], updates, Some(s.proof()), &run);
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}


#[test]
fn the_first_step_must_write_the_stage_of_the_first_step() {
    let mut s = steps(2, 1);
    let first = s.first();
    let who = (usize::from(first) - 1, s.first_pick());
    let run = vec![s.moving(who)];
    // the stage of the last step, as if the second person had stepped too.
    let stage = Stage {
        step: 2,
        first,
        depths: [1, 1],
    };
    let updates = vec![
        (0, s.round.number.to_le_bytes().to_vec()),
        (chain_of(first), s.value(first, 1).to_vec()),
        (STAGE_AT, [&[stage.to_byte()][..], &s.action()].concat()),
    ];
    let signer = &s.persons[who.0][who.1];
    let transaction = s.writing(&[signer], updates, Some(s.proof()), &run);
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn the_second_step_cannot_write_the_chain_end_of_the_first_person() {
    let mut s = steps(2, 1);
    s.take_first();
    let first = s.first_of_stage();
    let transaction = s.second_writing((chain_of(first), vec![7; 32]));
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn the_second_step_cannot_change_the_action_the_first_person_stored() {
    let mut s = steps(2, 1);
    s.take_first();
    let transaction = s.second_writing((ACTION_AT, vec![9; 32]));
    refused(s.world.send(&transaction), TunnelError::StateChanged);
}



#[test]
fn the_second_step_cannot_act_for_the_tunnel() {
    let mut s = steps(2, 1);
    s.take_first();
    let values = s.fixed_now_with_second();
    let first = s.first_of_stage();
    let second = 3 - first;
    let who = (usize::from(second) - 1, s.second_pick(&values));
    s.world.slot = s.slot_at(2, 0);
    let mut depths = [1, 1];
    depths[usize::from(first) - 1] =
        Stage::from_byte(s.key().3).unwrap().depths[usize::from(first) - 1];
    let update = Update::Second {
        person: second,
        value: s.value(second, 1),
        stage: Stage {
            step: 2,
            first,
            depths,
        }
        .to_byte(),
    };
    let run = vec![s.withdraw(), s.moving(who)];
    let signer = &s.persons[who.0][who.1];
    let transaction = s.transaction(&[signer], Path::Moment, update, s.proof(), &run);
    refused(s.world.send(&transaction), TunnelError::StepActs);
}



#[test]
fn the_last_step_hashes_what_every_passthrough_runs() {
    let mut s = steps(2, 1);
    s.take_first();
    s.take_second();
    s.world.slot = s.slot_at(3, 0);
    // A second Passthrough after the one that runs the stored action, taken from a last step built for another withdraw.
    let other = create_withdraw_instruction(&s.tunnel.address(), &s.receiver, 1);
    let built = s.last_step(&[other], &[]);
    let passthrough = built
        .iter()
        .find(|ix| ix.program_id == vector_signer::ID && ix.data.first() == Some(&1))
        .unwrap()
        .clone();
    let tunnel = s.on(Path::Moment);
    let approval =
        prepare::approval(&tunnel, s.world.nonce(&tunnel.address()), Update::Last).unwrap();
    let options = Options {
        before: &[],
        after: std::slice::from_ref(&passthrough),
        valid_until: u64::MAX,
    };
    let prepared =
        prepare::prepare(&[approval], &s.world.payer, &[s.withdraw()], &options).unwrap();
    let transaction = prepared.finish(&[s.proof()]).unwrap();
    refused(s.world.send(&transaction), TunnelError::ActionChanged);
}
