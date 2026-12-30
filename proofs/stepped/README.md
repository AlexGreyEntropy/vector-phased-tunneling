# A moment in three steps

Runs on one tunnel of two people, made with the `vt` as it stood at the time of each run on 2026-12-27 between 06:20:07 and 06:24:14 UTC: a moment as two processes, a moment that key 4 finished, and the two live tests. The tunnel was created on 2026-12-26 at 17:48:30 UTC with an earlier `vt`, and that run is not in this folder.

All 38 transactions were read back from Edgenet and none fialed a check (`read-back.txt`, `live-tests-read-back.txt`).

The third live test, on an account of the demo program and not of this tunnel, ran alone on 2026-12-27 from 15:35:16 to 15:38:05 UTC and sent no transaction (`live-program-account.txt`).

| What was run | Transactions read back | What happened |
|---|---:|---|
| A moment as two processes on one computer | 5 | Round 35183020 opened the tunnel for person 2. Person 2's account 0 (ML-DSA-44) took the first step, person 1's account 2 (XMSS) the second, and the round's proof alone the last, which paid out 1,000,000 lamports |
| A moment that key 4 finished | 6 | Round 35183044 opened the tunnel for person 2. The driver stopped the process after the second step, then `vt tunnel finish` showed key 4, an ML-DSA-44 key, and the same withdraw of 1,000,000 landed with key 4's check |
| The two live tests | 27 | 9 transactions the program must refuse and 3 right ones, all simulated by Edgenet, and 27 that showed or moved accounts |

| The steps | Slot | Bytes | Compute units |
|---|---:|---:|---:|
| First step, person 2 | 1,639,833 | 3,419 | 530,073 |
| Second step, person 1 | 1,639,866 | 2,001 | 307,745 |
| Last step, the proof alone | 1,639,897 | 787 | 269,358 |
| Key 4's finish of the second moment | 1,640,255 | 2,997 | 269,729 |

In both moments each later step landed in the first slot of its window, 3 steps in all. By the ledger's block times the first step and the last step of the first moment were 12 seconds apart.

The largest transaction was 3,419 bytes, the first step of the first moment. The costliest took 1,216,301 compute units, one of the 18 transactions that showed the three MAYO-2 keys of live test 2, six for each key. The 38 transactions hold 11 checks of a post-quantum signature: ML-DSA-44 4, XMSS 3, MAYO-2 3 and Falcon-512 1.

The first moment as person 1's process saw it, from `two-person1.txt`:

```
round 35183020 opens for person 2
person 1 draws account 2 (xmss)
sent 0e11bc14a1e422dcba6a6c5995ba3cde2fc412a8a4102bba4051491ce4d2c8ed (331 bytes)
finalized in slot 1639837 fee 5000 compute 2168
sent bd359dca3e5251b1887b717a858286aeada3e3c1372374db6c1cbdd65aef680a (2001 bytes)
finalized in slot 1639866 fee 5000 compute 307745
step 2 of 3 landed in slot 1639866, 0 slots after its window opened
sent 27b248ca4a9b62aafa224b482eaa397a61c7299feacc1c3ab26504a5f0f9be7c (787 bytes)
finalized in slot 1639897 fee 5000 compute 269358
step 3 of 3 landed in slot 1639897, 0 slots after its window opened
from the first round to finalized: 14.7 seconds
```

```text
two-person2.txt, two-person1.txt   the first moment, person 2's process and person 1's
finish.txt                         the second moment, stopped by the driver after its second step, and key 4's finish
live-tests.txt                     the two live tests, with what Edgenet's simulation answered
progress.txt                       one line for each run
driver.out                         when the driver started and ended
read-back.txt                      the 11 transactions of the two moments, read back from Edgenet
live-tests-read-back.txt           the 27 transactions of the landed lines of live-tests.txt, read back from Edgenet
state-after.txt                    what the tunnel and its 10 accounts held after the runs
live-program-account.txt           the third live test, alone, on an account of the demo program, and what Edgenet's simulation answered
block-times.txt                    the block times Edgenet gives for the first and the last step of the first moment
```

## What the program refuses

The live tests showed the keys and had Edgenet simulate transactions that must not land (`live-tests.txt`). The right ones were simulated too, with no error.

| What the transaction does wrong | Code | Name in the program |
|---|---:|---|
| The other person's account signs the first step | 273 | `WrongOrder` |
| The drawn account does not move, moment path | 270 | `NotMoved` |
| The step writes an `after` that is not the round | 269 | `AfterNotRound` |
| The round is past its window | 260 | `Closed` |
| The manual path without key 4 | 267 | `Key4Missing` |
| Key 4 does not move, manual path | 270 | `NotMoved` |
| A recovery without the recovery account | 271 | `RecoveryMissing` |
| A recovery in which the tunnel also withdraws | 272 | `RecoveryActs` |
| A recovery whose new key 4 is an account the tunnel already names | 256 | `BadKey` |

## After the runs

At slot 1,641,588 the tunnel held 88,802,400 lamports, its stage and action were back to nothing, and each of the 10 accounts it names held no key, only the SHA-256 of its next key and that key's verifier, 144 bytes in all (`state-after.txt`). Key 4's next key is a MAYO-2 key.

## Where these runs stop

- Both people's processes ran on one computer. No run used two computers.
- The seconds `vt` prints come from the computer's own clock, which ran about 9% ahead of the ledger's blcok time in a measurement of 150 seconds on 2026-12-27 (`../tests/clock.txt`).
