// What vt works out for each step of a moment apart from the ledger: who steps first, which account each draw picks, where a step's slot window starts, what each step writes, and the action.
// Both machines of a tunnel work it all out the same way from the round and the tunnel's state, so a moment needs no link between them.
// The lines vt prints for a moment and the sentences it refuses with are here too, so the tests hold them word for word.


use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::create_withdraw_instruction;
use vector_tunneling_sdk::{
    action_of, depth, drawn, forward, slot_drawn, stands_first, Identity, Stage, Update,
};


// how many windows a step with a slot is sent for: its first window and two more.
pub const TRIES: u32 = 3;


pub const NOT_THIS_ACTION: &str =
    "the action stored at the first step is not this command's, nothing was signed";
pub const NO_ACTION: &str = "no action waits for key 4";
pub const OTHER_ACTION: &str = "the action waiting is not this command's, nothing was signed";
pub const PROGRAMS: &str = "this vt makes no tunnel whose person is a program";
pub const KEY4_FINISHED: &str = "key 4 finished the action";


pub fn opens(round: u64, person: u8) -> String {
    format!("round {round} opens for person {person}")
}


// The line of a step that landed. A step with a slot also names the slot it landed in and how many slots after its window opened...
pub fn landed(step: u8, of: u8, at: Option<(u64, u64)>) -> String {
    match at {
        None => format!("step {step} of {of} landed"),
        Some((slot, after)) => format!(
            "step {step} of {of} landed in slot {slot}, {after} slots after its window opened"
        ),
    }
}


pub fn again(step: u8, ended: u64, next: u64) -> String {
    format!(
        "the window of step {step} ended at slot {ended}, sent again for the window at slot {next}"
    )
}



pub fn missed(step: u8) -> String {
    format!("step {step} did not land in {TRIES} windows")
}



pub fn finish_hint(round: u64, lamports: u64, people: u8) -> String {
    format!("the last step did not land in {TRIES} windows, key 4 can finish it until round {round}: vt tunnel finish {lamports} --people {people}")
}



pub fn ended(round: u64) -> String {
    format!("the action ended at round {round}, key 4 can no longer finish it")
}


pub fn seconds(seconds: f64) -> String {
    format!("from the first round to finalized: {seconds:.1} seconds")
}


//the withdraw the last step of a moment runs, and its hash, which the first step stores.
pub fn action(vector: &Address, lamports: u64, to: &Address) -> (Instruction, [u8; 32]) {
    let withdraw = create_withdraw_instruction(vector, to, lamports);
    let hash = action_of(vector, std::slice::from_ref(&withdraw));
    (withdraw, hash)
}


// The person who stepps first at a round: with two people one bit of the round and both stored chain ends, as the program draws it.
pub fn first(vector: &Address, key: &Identity, randomness: &[u8; 32]) -> u8 {
    match key.people {
        2 => stands_first(vector, randomness, &key.chains),
        _ => 1,
    }
}



/// the values the draws take at `stage`: for each person who stepped its value one step before its old chain end, and the stored end for the others.
pub fn values(key: &Identity, stage: &Stage) -> [[u8; 32]; 2] {
    let mut values = key.chains;
    for (n, value) in values.iter_mut().enumerate().take(usize::from(key.people)) {
        *value = forward(&key.chains[n], stage.depths[n] - 1);
    }
    values
}



// the first step of an action at `round`, with the first person's chain `value`: that person, its drawn account and what the tunnel writes.
//Nothing if `value` is not on that person's chian within the hashes the program takes.
pub fn first_step(
    vector: &Address,
    key: &Identity,
    randomness: &[u8; 32],
    round: u64,
    value: [u8; 32],
    action: [u8; 32],
) -> Option<(u8, usize, Update)> {
    let person = first(vector, key, randomness);
    let n = usize::from(person) - 1;
    let back = depth(&value, &key.chains[n])?;
    let mut values = key.chains;
    values[n] = forward(&value, back - 1);
    let pick = drawn(vector, person, randomness, &values);
    let mut depths = [1, 1];
    depths[n] = back;
    let stage = Stage {
        step: if key.people == 2 { 1 } else { 2 },
        first: person,
        depths,
    };
    let update = Update::First {
        round,
        person,
        value,
        stage: stage.to_byte(),
        action,
    };
    Some((person, pick, update))
}



// the second step, with the second person's chain `value`: that person, its drawn account, the slot its window starts from in every span, and what the tunnel writes.
// Nothing unnless the tunnel waits for the second step, or if `value` is not on that person's chain.
pub fn second_step(
    vector: &Address,
    key: &Identity,
    randomness: &[u8; 32],
    value: [u8; 32],
) -> Option<(u8, usize, u64, Update)> {
    let stage = Stage::from_byte(key.stage).filter(|stage| stage.step == 1 && key.people == 2)?;
    let person = 3 - stage.first;
    let s = usize::from(person) - 1;
    let back = depth(&value, &key.chains[s])?;
    let mut values = values(key, &stage);
    values[s] = forward(&value, back - 1);
    let pick = drawn(vector, person, randomness, &values);
    let x = slot_drawn(vector, 2, randomness, &values, key.span);
    let mut depths = stage.depths;
    depths[s] = back;
    let next = Stage {
        step: 2,
        first: stage.first,
        depths,
    };
    let update = Update::Second {
        person,
        value,
        stage: next.to_byte(),
    };
    Some((person, pick, x, update))
}



// The slot the last step's window starts from in every span. Nothing unless the tunnel waits for the last step.
pub fn last_slot(vector: &Address, key: &Identity, randomness: &[u8; 32]) -> Option<u64> {
    let stage = Stage::from_byte(key.stage).filter(|stage| stage.step == 2)?;
    Some(slot_drawn(
        vector,
        3,
        randomness,
        &values(key, &stage),
        key.span,
    ))
}



// the first slot from `from` on that starts a window of the drawn slot `x`, which comes back every `span` slots.
pub fn window(from: u64, x: u64, span: u32) -> u64 {
    let span = u64::from(span);
    from + (x % span + span - from % span) % span
}


/// the last round of the ledger's clock in which the action under way can still take a step.
pub fn last_round(key: &Identity) -> u64 {
    key.after.saturating_add(key.life.into())
}


pub fn alive(key: &Identity, round: u64) -> bool {
    round <= last_round(key)
}



// What a machine does next, with the tunnel as it stands at `round` of the ledger's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    // it waits for a round that opens the tunnel.
    Round,
    // it takes the second step, as this person.
    Second(u8),
    //it sends the last step.
    Last,
    // It watches the ledger while the other machine takes its step.
    Watch,
}


/// for a machine that holds the keys of the persons `here`. The last step is sent by the machine of the person who stepped second, or of the one person.
pub fn next(key: &Identity, round: u64, here: &[u8]) -> Next {
    let stage = Stage::from_byte(key.stage).unwrap_or(Stage::IDLE);
    if stage.step == 0 || !alive(key, round) {
        return Next::Round;
    }
    let second = match key.people {
        2 => 3 - stage.first,
        _ => stage.first,
    };
    match (stage.step, here.contains(&second)) {
        (1, true) => Next::Second(second),
        (2, true) => Next::Last,
        _ => Next::Watch,
    }
}



// whether the tunnel stores `action`, the one this command names, which the second person checks before it shows a key.
pub fn agrees(key: &Identity, action: &[u8; 32]) -> Result<(), &'static str> {
    match key.action == action {
        true => Ok(()),
        false => Err(NOT_THIS_ACTION),
    }
}


// Whether key 4 may finish now: an action both persons approved, still alive at `round` of the ledger's clock, which is `action`.
pub fn finishes(key: &Identity, round: u64, action: &[u8; 32]) -> Result<(), String> {
    if Stage::from_byte(key.stage).is_none_or(|stage| stage.step != 2) {
        return Err(NO_ACTION.into());
    }
    if !alive(key, round) {
        return Err(ended(last_round(key)));
    }
    agrees(key, action).map_err(|_| OTHER_ACTION.into())
}
