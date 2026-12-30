# Encrypted key files

Runs on the tunnel of two people of [`../stepped/`](../stepped/), made with the `vt` as it stood at the time of each run on 2026-12-28 between 00:30:37 and 00:32:19 UTC, with every key file read and written through a passphrase given in a file (`VT_PASSPHRASE_FILE`): a moment as two processes, a moment that key 4 finished, a manual, a recovery and the two live tests. Before the runs no file of the tunnel's four key folders was encrypted, none of them held a `folder.salt`, and a `policy.json` stood in the folders of person 1, person 2 and key 4 (`folders-before.txt`).

All 46 transactions were read back from Edgenet and none failed a check: the 29 that `vt` sent (`read-back.txt`) and the 17 that the live tests landed (`read-back-live-ids.txt`). An earlier read-back by time, `read-back-live.txt`, found 46 transactions of payer 2 in the window of the runs: the 29 that the logs of `vt` name, and 17 others with the slots and compute units of the live tests' 17.

| What was run | Transactions read back | What happened |
|---|---:|---|
| A moment as two processes on one computer | 5 | Round 35204825 opened the tunnel for person 2. Person 2's account 3 (ML-DSA-44) took the first step, person 1's account 0 (XMSS) the second, and the round's proof alone the last, which paid out 1,000,000 lamports |
| A moment that key 4 finished | 11 | Round 35204831 opened the tunnel for person 1. Person 1's account 2 (ML-DSA-44) took the first step and person 2's account 2 (Falcon-512) the second. The driver stopped the process after the second step, then `vt tunnel finish` showed key 4, a MAYO-2 key, and the same withdraw of 1,000,000 landed with key 4's check |
| A manual | 9 | Person 1's MAYO-2 key, person 2's ML-DSA-44 key and key 4, an XMSS key, signed, and 1,000,000 lamports were paid out |
| A recovery | 4 | Person 1's and person 2's ML-DSA-44 keys signed with the recovery account's ML-DSA-44 key, and the tunnel took the address of a new key 4 |
| The two live tests | 17 | 9 transactions the program must refuse and 3 right ones, all simulated by Edgenet, and 17 that showed or moved accounts. One of them showed the first key of the new key 4, an ML-DSA-44 key, and paid the rent of its account |

| The steps | Slot | Bytes | Compute units |
|---|---:|---:|---:|
| First moment, first step, person 2 | 1,983,992 | 3,419 | 526,900 |
| First moment, second step, person 1 | 1,984,026 | 2,001 | 304,425 |
| First moment, last step, the proof alone | 1,984,037 | 787 | 266,038 |
| Second moment, first step, person 1 | 1,984,084 | 3,419 | 528,309 |
| Second moment, second step, person 2 | 1,984,105 | 1,621 | 442,258 |
| Key 4's finish of the second moment | 1,984,127 | 816 | 440,558 |
| The manual | 1,984,170 | 4,483 | 739,033 |
| The recovery | 1,984,203 | 7,991 | 792,486 |

The second step of the first moment landed in the first slot of its window, and its last step and the second step of the second moment one slot after it. By `vt`'s own clock person 1's process saw 10.4 seconds from the first round to finalized.

The largest transaction was 7,991 bytes, the recovery with three ML-DSA-44 keys. The costliest took 1,213,362 compute units, one of the 18 transactions that showed the three MAYO-2 keys, six for each key. The 46 transactions hold 17 checks of a post-quantum signature: ML-DSA-44 10, MAYO-2 3, XMSS 2 and Falcon-512 2.

The first moment as person 1's process saw it, from `two-person1.txt`:

```
round 35204825 opens for person 2
<keys>/stepped-2026-12-26/person1/<file> is not encrypted
person 1 draws account 0 (xmss)
sent 6b5cac16ceb1e3457fea0d581d9b1a0e8313c9839b8115a141c381b025d212dd (331 bytes)
finalized in slot 1983997 fee 5000 compute 2168
sent 6064f94f5cc9b68fc3a0c5cc69398bdd2e8bd70a19abfe69d380d31d01ea1a52 (2001 bytes)
finalized in slot 1984026 fee 5000 compute 304425
step 2 of 3 landed in slot 1984026, 0 slots after its window opened
sent ff510ade0537990da62b60eb51be30d01256900d037fb9d095b2f50f74427220 (787 bytes)
finalized in slot 1984037 fee 5000 compute 266038
step 3 of 3 landed in slot 1984037, 1 slots after its window opened
from the first round to finalized: 10.4 seconds
```

## The key files

`vt` naamed each plain key file it read with the words `is not encrypted`, 69 times in the logs of the runs. `finish.txt`, `manual.txt` and `recover.txt` show the question `type its first 8 characters to go on:` and the driver's typed answer before anything was signed.

`folders-written.txt` sorts the files of the four key folders by kind and by when they last changed, without their names. During the runs `vt` wrote 19 key files and 2 chain fiiles, all encrypted, a `folder.salt` in each folder, and 2 empty lock files beside XMSS keys. The 57 key files made before the runs stayed plain. `folders-after.txt` gives the same counts per folder: 41, 45, 12 and 6 files, of which 8, 7, 4 and 2 are encrypted.

```text
two-person2.txt, two-person1.txt    the first moment, person 2's process and person 1's
finish.txt                          the second moment, stopped by the driver after its second step, and key 4's finish
manual.txt, recover.txt             the manual and the recovery
live1.txt, live2.txt                the two live tests, with what Edgenet's simulation answered
progress.txt                        one line for each run, with payer 2's balance before it
driver.out, start-balance.txt       when the driver ended, and payer 2's balance at the start
read-back.txt                       the 29 transactions of vt, read back from Edgenet
read-back-live-ids.txt              the 17 transactions of the landed lines of live1.txt and live2.txt, read back from Edgenet
read-back-live.txt                  payer 2's transactions in the window of the runs, read back by time
state-before.txt, state-after.txt   what the tunnel and its 10 accounts held before and after the runs
folders-before.txt, folders-after.txt,
folders-written.txt                 the files of the four key folders, counted without their names
```

## After the runs

At slot 1,985,585 the tunnel held 85,802,400 lamports, its stage and action were back to nothing, and each of the 10 accounts it names held no key, only the SHA-256 of its next key and that key's verifier, 144 bytes in all (`state-after.txt`). Key 4 is the new account, and its next key is a MAYO-2 key.

The changes of payer 2 in the two read-backs add up to -151,018,160 lamports: three payouts of 1,000,000, 46 fees of 5,000 and 153,788,160 of rent for the account of the new key 4.

## Where these runs stop

- Both people's processes ran on one computer. No run used two computers.
- The seconds `vt` prints come from the computer's own clock, which ran abuot 9% ahead of the ledger's block time in a measurement of 150 seconds on 2026-12-27 (`../tests/clock.txt`). In `progress.txt` a line stamped 00:31:22 follows one stamped 00:31:23: that clock went back about a second there, and why is not known.
- A key file is shown as `<keys>/<folder>/<file>`, so the logs do not tell which file of a folder was read.
