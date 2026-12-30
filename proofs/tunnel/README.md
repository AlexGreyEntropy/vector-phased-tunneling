# The tunnel of keys, on one machine

Four tunnels on Edgenet, all with keys only, run with `vt` on one machine on 2026-12-25 between 15:40 and 17:12 UTC, with one more run on the first of them at 20:19 UTC. Two carried the long runs: `YHbQJyPyxuoTrAVYBnus1QDWCiNwZcNKd8tt2xYQNFr` for two people and `Fcbhe12v9bFv3tKXfsHR4XFXeKRGtEbZn6CEE6LMdYtQ` for one. Two were created in these logs: `Gd1cs5c5uSXrVKfUZPyp3M5dyUFRNqjPhzjMxBPooG3g` for two people and `7Gpp9iqVzCh91uzgtyVMKMSSy3UkwPrqxaMkXYrGZBf2` for one.

All 872 transactions were read back from Edgenet and none failed a check (`verify.txt`). For every moment of two people the order of the two checks was worked out again from the landed transaction and compared with what the round asked.

| The long runs | Two people | One person |
|---|---|---|
| Transactions read back | 793 | 63 |
| Moments landed | 67, over all 16 pairs | 5, over all 4 schemes |
| Manual path landed | 48, over all 16 pairs | 7, over all 4 schemes |
| Recovery landed | 1, of 4,927 bytes | 1, of 2,356 bytes |
| Whose check stood first at a moment | person 1 in 32, person 2 in 35 | |
| Seconds from the round to finalized | 1.5 to 3.5, median 2.5 | 1.4 to 2.8, median 1.9 |
| Largest transaction, bytes | 8,006 | 5,499 |
| Costliest transaction of the tunnel, compute units | 1,297,325 | 871,185 |
| Keys shown, and moves to a new key | 283 and 289 | 23 and 23 |

The lragest was a manual transaction with three ML-DSA-44 keys. The costliest was a manual transaction with three MAYO-2 keys, one of each person and key 4's, in 1,431 bytes (`manual-three-mayo2.txt`).

`vt` builds each V2 transaction for at most 8,192 bytes and asks for 1,400,000 compute units (`client/src/v2.rs`). After the runs all 11 accounts of the first tunnel and all 7 of the second hold only a hash, and each tunnel stores the key 4 its recovery named.

| The two created tunnels | Two people | One person |
|---|---:|---:|
| Transactions read back | 9 | 7 |
| The creation, bytes | 691 | 563 |
| First manual transaction, bytes | 5,290 | 4,125 |
| First moment, bytes | 5,968 | 1,675 |
| Accounts that signed, none on the ledger before | 5 | 3 |
| Accounts named and still not on the ledger at the end | 5 | 3 |

The first moment of the created tunnel of two people, from `create-two-person.txt`. The round opens the tunnel, the draw names one account of each person, both keys are shown, and one transaction lands:

```
round 35138387 opens the tunnel
person 1 draws account 0 (mldsa44)
person 2 draws account 0 (mldsa44)
sent 66bd393baa600f3715d2bb7a6edd17aae4528010afe4087b89cae9e70d8e82e7 (1620 bytes)
sent 6c1700ee7c1af825bbab515037db5a0418d03bf66c66aeccac6663200f696bcd (1620 bytes)
finalized in slot 935261 fee 5000 compute 1124841
finalized in slot 935261 fee 5000 compute 1126319
the signers are shown after 0.9 seconds
sent 53cac1677da3308ae3f1ef17456862ba80dc074c53b25e75c55cf7b29e87c1c4 (5968 bytes)
finalized in slot 935266 fee 5000 compute 791199
from the round to finalized: 2.1 seconds
```

```text
create-two-person.txt, create-one-person.txt   each new tunnel created and funded with 5,000,000 lamports, its first manual transaction and its first moment
create-progress.txt                            one line for each step of those two logs
manual-two-person.txt, manual-one-person.txt   the manual path until every pair of schemes had signed with key 4: 44 and 4 runs
manual-three-mayo2.txt                         one run that gave key 4 a MAYO-2 key, then the transaction with three MAYO-2 checks
moment-two-person.txt, moment-one-person.txt   the moment path until the draw had picked every pair: 66 and 4 moments
recover-two-person.txt,
recover-one-person.txt                         a wrong typed answer, the recovery, two manual transactions with the new key 4 and a moment
forced-miss.txt                                a moment paused until its window had passed
key-left-on-ledger.txt                         vt killed right after the keys were shown
scheme-not-held.txt                            the manual path asked for a scheme no account held
progress.txt                                   one line for each run of the long runs
live-moment-refusals.txt,
live-manual-refusals.txt                       the two live tests on the tunnel of two people
verify.txt                                     every transaction read back from Edgenet, tunnel by tunnel, then what the ledger holds for each account
```

## What the program refuses

The live tests showed the keys and had Edgenet simulate transactions that must not land (`live-moment-refusals.txt`, `live-manual-refusals.txt`). The right transaction of each path was simulated too, with no error.

| What the transaction does wrong | Code | Name in the program |
|---|---:|---|
| The two people stand in the other order | 273 | `WrongOrder` |
| A signer does not move, moment path | 270 | `NotMoved` |
| The next `after` is not the round | 269 | `AfterNotRound` |
| The round is past its window | 260 | `Closed` |
| The manual path without key 4 | 267 | `Key4Missing` |
| A signer does not move, manual path | 270 | `NotMoved` |
| A recovery without the recovery account | 271 | `RecoveryMissing` |
| A recovery in which the tunnel also withdraws | 272 | `RecoveryActs` |
| A recovery that names an account the tunnel already names | 256 | `BadKey` |

The order of the two people, from `live-moment-refusals.txt`. The round says person 2 stands first, the test puts person 1 first, and Edgenet's simulation refuses it:

```
test live_the_moment_path_refuses_the_other_order_a_signer_that_stays_and_a_closed_window ... round 35138120 draws accounts [0, 0], person 2 stands first
landed f863bfb0f6aa9b6dd599a0e26ba71b5c05891bc6d7e19d9d340cad26b0ebc83a (1310 bytes)
6yeVgLq5hUVEXpYyh9VkLaNc2HfF2Mtfry5iTgxSrJ5U shows its key 75 (falcon512)
landed e3450e269f23a62575f28c627586ecc8435d0613f4e307e5f32e3189d62670c0 (1620 bytes)
CYoeAm7ofX8V7qogXDaqbNbGtkxzpHsj7eNWXrKPhvSo shows its key 67 (mldsa44)
simulated: {"InstructionError":[2,{"Custom":273}]}
```

Four more cases, each run once:

- A moment whose `vt` was paused after the keys were shown, until the window had passed. The program refused it with `0x104`, nothing landed, and both shown accounts moved to new keys (`forced-miss.txt`).
- A wrong answer to the typed question of a recovery, for each tunnel: `not confirmed, nothing was sent`.
- `vt` killed right after the keys were shown. The next command moved both keys first, then ran (`key-left-on-ledger.txt`).
- The manual path asked for a scheme that none of the person's accounts held. `vt` said which schemes the accounts hold and sent nothing (`scheme-not-held.txt`).

## Keys that stay off the ledger

The tunnel names its accounts by address, and an address is a hash of a key and its verifier. `vt tunnel create` creates the tunnel account alone, so before an account first signs the ledger holds nothing of its key.

When an account must sign, `vt` shows its key with Vector's `Initialize`: one transaction for ML-DSA-44, Falcon-512 and XMSS, six for MAYO-2. On the moment path that happens after the round exists, and only for the drawn accounts.

The transaction the account signs also runs Vector's `Migrate` for it, to a key made on the signer's machine with a scheme the system's random source draws. After it the account holds the verifier of the next key in clear and a hash of that key, at the same address.

If the transaction does not land, each account whose key was shown moves to its next key by a transaction it signs alone. A key that an interrupted run left on the ledger is moved before the next command signs anytthing.

## The rules of a moment

A person may send a chain value up to 4 steps before the stored end, so a value that never landed is not lost. The draw always uses the value one step before the end, so nobody can steer it by choosing how far back to go.

The round must be after the stored `after` and at most 2 rounds ahead of the clock, and the transaction must land within `window` rounds of it, which with `vt`'s `window` of 3 is less than 12 seconds after the round's own time.

The transaction stores the round as the next `after`, so a round opens the tunnel once. With two people, one bit of a hash of the round's randomness and both values says whose check stands first.

With one person the moment path is that person's drawn account and the round, the manual path is key 4 with any account of the person, and the recovery path is the recovery account with any account of the person.

`vt` keeps the keys of an account as `account<people>-<place>-<n>.` before the file name of their scheme, where `n` is 0 for the first key and one more for each next key. On the manual path `--person1` and `--person2` name the scheme to sign with, and `vt` takes the person's first account that holds a key of that scheme.

`vt tunnel recover` prints the address of the new key 4 and sends nothing unless its first 8 characters are typed back.

## Where these runs stop

- The two tunnels of the long runs were created on 2026-12-24 and had been used before, so their accounts were already on the ledger. The two created tunnels show a tunnel from its first transaction.
- Both people's keys, key 4's and the recovery account's were on one machine. The folder `two-machines` holds the runs from two.
- The two created tunnels ran once on each of two paths, with no recovery.
- The transaction with three MAYO-2 keys landed once, with 102,675 compute units to spare. What such a transaction can take at most was measured offline, in `../tests/mayo2-bound.txt`.
