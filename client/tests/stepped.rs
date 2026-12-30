// the steps of a moment as vt plans and builds them, offline against our builds of Vector, the four verifiers and the tunnel.
// Each person's keys sit in a folder of its own, an account the tunnel names is shown only when it must sign, and the slot moves as it does on Edgenet.
// What vt prints and what it refuses is checked word for word, as the command prints it...


mod common;


use common::{
    ledger,
    world::{rounds, Round, World},
};
use mollusk_svm::result::types::TransactionProgramResult;
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_signer::{Account as Vector, Options};
use vector_tunneling_client::{
    moment::{self, Next},
    party::Party,
    prepare,
    store::{per_transaction, Slot},
    v2,
};
use vector_tunneling_sdk::{
    in_window, Identity, Path as Way, Stage, Tunnel, TunnelError, Update, ACTION_AT, STAGE_AT,
};



const SCHEMES: [&str; 4] = ["mldsa44", "falcon512", "mayo2", "xmss"];
const LAMPORTS: u64 = 5_000_000;
const CHAIN: usize = 10;
const SEEDS: [[u8; 32]; 2] = [[1; 32], [2; 32]];
const SPAN: u32 = 32;
const LATE: u32 = 8;
const LIFE: u32 = 20;
const OPTIONS: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};



fn chain(seed: &[u8; 32], k: usize) -> [u8; 32] {
    (0..k).fold(*seed, |value, _| Sha256::digest(value).into())
}


struct Scene {
    world: World,
    homes: [tempfile::TempDir; 4],
    tunnel: Vector<Tunnel>,
    round: Round,
    receiver: Address,
    people: u8,
    // How far aolng each person's chain the tunnel is.
    used: [usize; 2],
}


/// a tunnel of `people` whose accounts each start with one scheme, so the draw gives that pair. None of the accounts it names is created.
/// Person 1's keys are in the first folder and person 2's in the second, key 4's in the third and the recovery account's in the fourth.
fn scene(people: u8, schemes: [usize; 2]) -> Scene {
    let homes = [0; 4].map(|_| common::keyed());
    let mut world = ledger();
    let mut accounts = vec![];
    for (home, scheme) in homes[..usize::from(people)].iter().zip(schemes) {
        for place in 0..4 {
            accounts.push(Slot::new(home.path(), people, place).first(scheme).unwrap());
        }
    }
    let key4 = Slot::new(homes[2].path(), people, 0).first(0).unwrap();
    accounts.push(Slot::new(homes[3].path(), people, 0).first(0).unwrap());
    let ends = [
        chain(&SEEDS[0], CHAIN),
        match people {
            2 => chain(&SEEDS[1], CHAIN),
            _ => [0; 32],
        },
    ];
    let key = Tunnel::new(0, ends, &key4, 1, 3, SPAN, LATE, LIFE, people, &accounts);
    let tunnel = Vector::new(key.unwrap());
    world.create(&tunnel, 1_000_000_000).unwrap();
    let round = rounds().pop().unwrap();
    world.round = round.number;
    Scene {
        world,
        homes,
        tunnel,
        round,
        receiver: Address::new_unique(),
        people,
        used: [0, 0],
    }
}


impl Scene {
    fn held(&self) -> Vec<u8> {
        self.world.identity(&self.tunnel.address())
    }

    // Person `p`'s value one step before the chain end the tunnel holds for it now.
    fn value(&self, p: u8) -> [u8; 32] {
        let n = usize::from(p) - 1;
        chain(&SEEDS[n], CHAIN - self.used[n] - 1)
    }

    /// shows the key the account of `slot` at `at` holds now, and gives that key with the Migrate to its next key.
    fn shown(&mut self, slot: &Slot, at: Address) -> (Party, Instruction) {
        let data = self.world.account(&at).map(|account| account.data.clone());
        let (n, key, _) = slot.current(data.as_deref()).unwrap();
        for together in key
            .show(&self.world.payer, &at)
            .unwrap()
            .chunks(per_transaction(key.scheme))
        {
            self.world.send(together).unwrap();
        }
        let moves = slot.next(n).unwrap().moves(&at, &self.world.payer).unwrap();
        (key, moves)
    }

    /// The drawn account `pick` of person `person`, shown, with the Migrate to its next key.
    fn person(&mut self, person: u8, pick: usize) -> (Party, Address, Instruction) {
        let held = self.held();
        let key = Identity::parse(&self.tunnel.address(), &held).unwrap();
        let at = Address::new_from_array(key.person(person)[pick]);
        let home = self.homes[usize::from(person) - 1].path().to_path_buf();
        let slot = Slot::new(&home, self.people, pick as u32);
        let (party, moves) = self.shown(&slot, at);
        (party, at, moves)
    }

    // One transaction of the tunnel: `signer` if there is one, and the tunnel on `way` with `update` and `proof`, whose Passthrough runs `run`.
    fn transaction(
        &self,
        signer: Option<(Party, Address)>,
        way: Way,
        update: Update,
        proof: Vec<u8>,
        run: &[Instruction],
    ) -> Vec<Instruction> {
        let mut signers: Vec<(prepare::Approval, prepare::Sign)> = vec![];
        if let Some((party, at)) = signer {
            let approval = party.approval(&at, self.world.nonce(&at)).unwrap();
            signers.push((approval, party.sign));
        }
        let address = self.tunnel.address();
        let tunnel = Vector::from_address(address, self.tunnel.key().on(way));
        let approval = prepare::approval(&tunnel, self.world.nonce(&address), update).unwrap();
        signers.push((approval, Box::new(move |_: &[u8]| Ok(proof.clone()))));
        prepare::execute(signers, &self.world.payer, run, &OPTIONS).unwrap()
    }

    // The first step as vt builds it: the person the round puts first shows its drawn account, which signs and moves..
    fn first_step(&mut self, action: [u8; 32]) -> Vec<Instruction> {
        let held = self.held();
        let address = self.tunnel.address();
        let key = Identity::parse(&address, &held).unwrap();
        let randomness = self.round.randomness();
        let first = moment::first(&address, &key, &randomness);
        let value = self.value(first);
        let (person, pick, update) = moment::first_step(
            &address,
            &key,
            &randomness,
            self.round.number,
            value,
            action,
        )
        .unwrap();
        assert_eq!(person, first);
        let (party, at, moves) = self.person(person, pick);
        self.used[usize::from(person) - 1] += 1;
        let proof = self.round.proof();
        self.transaction(Some((party, at)), Way::Moment, update, proof, &[moves])
    }

    // The second step as vt builds it, with the slot its window starts from.
    fn second_step(&mut self) -> (Vec<Instruction>, u64) {
        let held = self.held();
        let address = self.tunnel.address();
        let key = Identity::parse(&address, &held).unwrap();
        let randomness = self.round.randomness();
        let second = 3 - Stage::from_byte(key.stage).unwrap().first;
        let value = self.value(second);
        let (person, pick, x, update) =
            moment::second_step(&address, &key, &randomness, value).unwrap();
        assert_eq!(person, second);
        let (party, at, moves) = self.person(person, pick);
        self.used[usize::from(person) - 1] += 1;
        let proof = self.round.proof();
        let transaction = self.transaction(Some((party, at)), Way::Moment, update, proof, &[moves]);
        (transaction, x)
    }

    // the last step as vt builds it: the round's proof alone runs `withdraw`. It gives the slot its window starts from.
    fn last_step(&self, withdraw: &Instruction) -> (Vec<Instruction>, u64) {
        let held = self.held();
        let address = self.tunnel.address();
        let key = Identity::parse(&address, &held).unwrap();
        let x = moment::last_slot(&address, &key, &self.round.randomness()).unwrap();
        let run = [withdraw.clone()];
        let proof = self.round.proof();
        (
            self.transaction(None, Way::Moment, Update::Last, proof, &run),
            x,
        )
    }

    fn stage(&self) -> Stage {
        let held = self.held();
        let key = Identity::parse(&self.tunnel.address(), &held).unwrap();
        Stage::from_byte(key.stage).unwrap()
    }
}


// Whether a transaction was refused with `error`, by the code its failure names.
fn refused(result: Result<u64, TransactionProgramResult>, error: TunnelError) -> bool {
    let named = format!("Custom({})", error as u32);
    result.is_err_and(|failure| format!("{failure:?}").contains(&named))
}



#[test]
fn two_people_land_a_moment_in_three_steps_for_every_pair_of_schemes() {
    let mut firsts = [0; 2];
    let (mut least, mut most, mut units) = (usize::MAX, 0, 0);
    for one in 0..4 {
        for two in 0..4 {
            let pair = format!("{} + {}", SCHEMES[one], SCHEMES[two]);
            let mut s = scene(2, [one, two]);
            let address = s.tunnel.address();
            let (withdraw, action) = moment::action(&address, LAMPORTS, &s.receiver);
            let first = s.first_step(action);
            let size = v2::size(&s.world.payer, &first).unwrap();
            units = units.max(
                s.world
                    .send(&first)
                    .unwrap_or_else(|e| panic!("{pair}: {e:?}")),
            );
            firsts[usize::from(s.stage().first) - 1] += 1;
            assert_eq!(s.stage().step, 1, "{pair}");

            let (second, x) = s.second_step();
            s.world.slot = moment::window(s.world.slot, x, SPAN);
            let size2 = v2::size(&s.world.payer, &second).unwrap();
            units = units.max(
                s.world
                    .send(&second)
                    .unwrap_or_else(|e| panic!("{pair}: {e:?}")),
            );
            assert_eq!(s.stage().step, 2, "{pair}");

            let (last, x) = s.last_step(&withdraw);
            // the window's last slot still takes it..
            s.world.slot = moment::window(s.world.slot, x, SPAN) + u64::from(LATE);
            let size3 = v2::size(&s.world.payer, &last).unwrap();
            units = units.max(
                s.world
                    .send(&last)
                    .unwrap_or_else(|e| panic!("{pair}: {e:?}")),
            );
            for size in [size, size2, size3] {
                least = least.min(size);
                most = most.max(size);
            }

            // The tunnel paid the reeceiver, the stage and the action are back to nothing, and both drawn accounts hold only the hash of their next keys.
            assert_eq!(s.world.lamports(&s.receiver), LAMPORTS, "{pair}");
            let held = s.held();
            let key = Identity::parse(&address, &held).unwrap();
            assert_eq!((key.stage, *key.action), (0, [0; 32]), "{pair}");
            assert_eq!(
                key.chains,
                [chain(&SEEDS[0], CHAIN - 1), chain(&SEEDS[1], CHAIN - 1)]
            );
            let mut moved = 0;
            for (person, home) in [1, 2].into_iter().zip(&s.homes) {
                for (place, account) in key.person(person).iter().enumerate() {
                    let at = Address::new_from_array(*account);
                    if s.world.account(&at).is_none() {
                        continue;
                    }
                    let next = Slot::new(home.path(), 2, place as u32).key(1).unwrap();
                    assert_eq!(s.world.identity(&at), next.commitment, "{pair}");
                    moved += 1;
                }
            }
            assert_eq!(moved, 2, "{pair}");
        }
    }
    // Across the pairs the round put each of the two people first at least once.
    assert_eq!(firsts[0] + firsts[1], 16);
    assert!(firsts[0] > 0 && firsts[1] > 0, "{firsts:?}");
    assert!(
        most <= v2::MAX_SIZE && units <= 1_400_000,
        "{least} to {most} bytes, {units} units"
    );
    println!("steps of 16 pairs: {least} to {most} bytes, at most {units} units");
}



#[test]
fn one_person_lands_a_moment_in_two_steps() {
    let mut s = scene(1, [2, 0]);
    let address = s.tunnel.address();
    let (withdraw, action) = moment::action(&address, LAMPORTS, &s.receiver);
    let first = s.first_step(action);
    s.world.send(&first).unwrap();
    // With one person the first step leaves the action ready for the last one.
    assert_eq!(s.stage().step, 2);
    let held = s.held();
    let key = Identity::parse(&address, &held).unwrap();
    assert_eq!(moment::next(&key, s.round.number, &[1]), Next::Last);
    let (last, x) = s.last_step(&withdraw);
    s.world.slot = moment::window(s.world.slot, x, SPAN);
    s.world.send(&last).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), LAMPORTS);
    assert_eq!(s.stage(), Stage::IDLE);
}



#[test]
fn a_step_sent_out_of_its_window_is_refused_and_the_same_instructions_land_in_the_next_window() {
    let mut s = scene(2, [0, 1]);
    let address = s.tunnel.address();
    let (withdraw, action) = moment::action(&address, LAMPORTS, &s.receiver);
    let first = s.first_step(action);
    s.world.send(&first).unwrap();

    let (second, x) = s.second_step();
    let start = moment::window(s.world.slot + u64::from(SPAN), x, SPAN);
    for out in [start - 1, start + u64::from(LATE) + 1] {
        s.world.slot = out;
        let sent = s.world.send(&second);
        assert!(refused(sent, TunnelError::NotThisSlot), "slot {out}");
    }
    // The same signed instructions, sent again in the next window.
    s.world.slot = start + u64::from(SPAN);
    s.world.send(&second).unwrap();
    assert_eq!(s.stage().step, 2);

    let (last, x) = s.last_step(&withdraw);
    let start = moment::window(s.world.slot, x, SPAN);
    s.world.slot = start + u64::from(LATE) + 1;
    assert!(refused(s.world.send(&last), TunnelError::NotThisSlot));
    s.world.slot = start + u64::from(SPAN) + 3;
    s.world.send(&last).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), LAMPORTS);
}



#[test]
fn the_second_person_steps_only_for_the_action_its_own_command_names() {
    let mut s = scene(2, [0, 0]);
    let address = s.tunnel.address();
    let (_, action) = moment::action(&address, LAMPORTS, &s.receiver);
    let first = s.first_step(action);
    s.world.send(&first).unwrap();
    let held = s.held();
    let key = Identity::parse(&address, &held).unwrap();
    assert_eq!(moment::agrees(&key, &action), Ok(()));
    for (lamports, to) in [
        (LAMPORTS - 1, s.receiver),
        (LAMPORTS + 1, s.receiver),
        (LAMPORTS, Address::new_unique()),
        (LAMPORTS, address),
    ] {
        let other = moment::action(&address, lamports, &to).1;
        assert_eq!(moment::agrees(&key, &other), Err(moment::NOT_THIS_ACTION));
    }
}


#[test]
fn key_4_finishes_an_action_both_persons_approved_while_it_is_alive() {
    let mut s = scene(2, [1, 2]);
    let address = s.tunnel.address();
    let (withdraw, action) = moment::action(&address, LAMPORTS, &s.receiver);
    let finishes = |s: &Scene, round: u64, action: &[u8; 32]| {
        let held = s.held();
        let key = Identity::parse(&s.tunnel.address(), &held).unwrap();
        moment::finishes(&key, round, action)
    };
    let round = s.round.number;
    assert_eq!(finishes(&s, round, &action), Err(moment::NO_ACTION.into()));
    let first = s.first_step(action);
    s.world.send(&first).unwrap();
    // After the first step only, the second person has not approved it yet.
    assert_eq!(finishes(&s, round, &action), Err(moment::NO_ACTION.into()));
    let (second, x) = s.second_step();
    s.world.slot = moment::window(s.world.slot, x, SPAN);
    s.world.send(&second).unwrap();
    let other = moment::action(&address, LAMPORTS - 1, &s.receiver).1;
    assert_eq!(
        finishes(&s, round, &other),
        Err(moment::OTHER_ACTION.into())
    );
    let end = round + u64::from(LIFE);
    assert_eq!(finishes(&s, end, &action), Ok(()));
    assert_eq!(finishes(&s, end + 1, &action), Err(moment::ended(end)));
    assert_eq!(finishes(&s, round, &action), Ok(()));

    // Key 4 signs, moves to its next key, and the Passthrough runs the stored actoin.
    let held = s.held();
    let key = Identity::parse(&address, &held).unwrap();
    let at = Address::new_from_array(*key.key4);
    let slot = Slot::new(s.homes[2].path(), 2, 0);
    let (party, moves) = s.shown(&slot, at);
    let run = [withdraw, moves];
    let finish = s.transaction(Some((party, at)), Way::Finish, Update::Finish, vec![], &run);
    s.world.send(&finish).unwrap();
    assert_eq!(s.world.lamports(&s.receiver), LAMPORTS);
    assert_eq!(s.stage(), Stage::IDLE);
    assert_eq!(s.world.identity(&at), slot.key(1).unwrap().commitment);
}



#[test]
fn a_window_starts_at_the_first_slot_from_now_that_is_the_drawn_slot_of_a_span() {
    assert_eq!(moment::window(100, 5, 32), 101);
    assert_eq!(moment::window(101, 5, 32), 101);
    assert_eq!(moment::window(102, 5, 32), 133);
    assert_eq!(moment::window(0, 0, 32), 0);
    assert_eq!(moment::window(31, 0, 32), 32);
    assert_eq!(moment::window(64, 31, 32), 95);
    // From every slot and every drawn slot, the program takes the slot the window starts at, and it is less than a span away.
    for from in 1_000..1_100 {
        for x in 0..u64::from(SPAN) {
            let start = moment::window(from, x, SPAN);
            assert!(start >= from && start - from < u64::from(SPAN));
            assert!(in_window(start, x, SPAN, LATE));
            assert!(!in_window(start - 1, x, SPAN, LATE));
        }
    }
}



#[test]
fn what_a_machine_does_next_follows_the_stage_and_the_life_of_the_action() {
    let accounts: Vec<Address> = (0..9).map(|_| Address::new_unique()).collect();
    let key4 = Address::new_unique();
    let address = Address::new_unique();
    let after = 35_108_313;
    let with = |people: u8, step: u8, first: u8| {
        let ends = [[1; 32], if people == 2 { [2; 32] } else { [0; 32] }];
        let named = &accounts[..4 * usize::from(people) + 1];
        let key = Tunnel::new(after, ends, &key4, 1, 3, SPAN, LATE, LIFE, people, named);
        let mut identity = key.unwrap().identity_bytes().to_vec();
        if step > 0 {
            let stage = Stage {
                step,
                first,
                depths: [1, 1],
            };
            identity[usize::from(STAGE_AT)] = stage.to_byte();
            identity[usize::from(ACTION_AT)] = 9;
        }
        identity
    };
    let next = |identity: &[u8], round: u64, here: &[u8]| {
        moment::next(&Identity::parse(&address, identity).unwrap(), round, here)
    };
    let (alive, dead) = (after + u64::from(LIFE), after + u64::from(LIFE) + 1);
    let idle = with(2, 0, 1);
    for here in [&[1][..], &[2], &[1, 2]] {
        assert_eq!(next(&idle, after + 5, here), Next::Round);
    }
    // Person 2 stepped first: person 1 takes the second step, and the machine of person 2 alone watches.
    let stepped = with(2, 1, 2);
    assert_eq!(next(&stepped, alive, &[1]), Next::Second(1));
    assert_eq!(next(&stepped, alive, &[1, 2]), Next::Second(1));
    assert_eq!(next(&stepped, alive, &[2]), Next::Watch);
    assert_eq!(next(&stepped, dead, &[1]), Next::Round);
    // Ready for the last step: the machine of the person who stepped second sends it.
    let ready = with(2, 2, 2);
    assert_eq!(next(&ready, after, &[1]), Next::Last);
    assert_eq!(next(&ready, after, &[1, 2]), Next::Last);
    assert_eq!(next(&ready, after, &[2]), Next::Watch);
    assert_eq!(next(&ready, dead, &[2]), Next::Round);
    let alone = with(1, 2, 1);
    assert_eq!(next(&alone, alive, &[1]), Next::Last);
    assert_eq!(next(&alone, dead, &[1]), Next::Round);
}



#[test]
fn the_lines_vt_prints_are_as_agreed() {
    assert_eq!(
        moment::opens(35_108_313, 2),
        "round 35108313 opens for person 2"
    );
    assert_eq!(moment::landed(1, 3, None), "step 1 of 3 landed");
    assert_eq!(moment::landed(1, 2, None), "step 1 of 2 landed");
    assert_eq!(
        moment::landed(2, 3, Some((1_400_115, 3))),
        "step 2 of 3 landed in slot 1400115, 3 slots after its window opened"
    );
    assert_eq!(
        moment::again(3, 1_400_120, 1_400_144),
        "the window of step 3 ended at slot 1400120, sent again for the window at slot 1400144"
    );
    assert_eq!(moment::missed(2), "step 2 did not land in 3 windows");
    assert_eq!(
        moment::finish_hint(35_108_333, 5_000_000, 2),
        "the last step did not land in 3 windows, key 4 can finish it until round 35108333: vt tunnel finish 5000000 --people 2"
    );
    assert_eq!(
        moment::NOT_THIS_ACTION,
        "the action stored at the first step is not this command's, nothing was signed"
    );
    assert_eq!(moment::NO_ACTION, "no action waits for key 4");
    assert_eq!(
        moment::ended(35_108_333),
        "the action ended at round 35108333, key 4 can no longer finish it"
    );
    assert_eq!(
        moment::OTHER_ACTION,
        "the action waiting is not this command's, nothing was signed"
    );
    assert_eq!(
        moment::PROGRAMS,
        "this vt makes no tunnel whose person is a program"
    );
    assert_eq!(moment::KEY4_FINISHED, "key 4 finished the action");
    assert_eq!(
        moment::seconds(8.31),
        "from the first round to finalized: 8.3 seconds"
    );
}



#[test]
fn the_second_step_is_planned_only_while_the_tunnel_waits_for_it() {
    let accounts: Vec<Address> = (0..9).map(|_| Address::new_unique()).collect();
    let address = Address::new_unique();
    let ends = [chain(&SEEDS[0], CHAIN), chain(&SEEDS[1], CHAIN)];
    let key = Tunnel::new(
        0,
        ends,
        &Address::new_unique(),
        1,
        3,
        SPAN,
        LATE,
        LIFE,
        2,
        &accounts,
    );
    let mut identity = key.unwrap().identity_bytes().to_vec();
    // Person 2's value one hash before its chain end, which person 2 reveals at the second step.
    let value = chain(&SEEDS[1], CHAIN - 1);
    for (step, planned) in [(1, true), (2, false)] {
        let stage = Stage {
            step,
            first: 1,
            depths: [1, 1],
        };
        identity[usize::from(STAGE_AT)] = stage.to_byte();
        let held = Identity::parse(&address, &identity).unwrap();
        let second = moment::second_step(&address, &held, &[3; 32], value);
        assert_eq!(second.is_some(), planned, "step {step}");
    }
}
