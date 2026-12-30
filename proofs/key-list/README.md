# The first list of each key folder

A moment of the tunnel of two people of [`../stepped/`](../stepped/), run on 2026-12-28 between 06:15:26 and 06:15:48 UTC as two processes on one computer. It was the first run on these four key folders of a `vt` that keeps in each of them a list of its plaiin key files (`folder.keys`). Before it no folder held a `folder.keys`, and each `folder.salt` began with `VTF1` (`folders-before.txt`).

Person 1's process listed the 24 plain key files of person 1's folder, the 5 of key 4's folder and the 3 of the recovery account's folder, and person 2's process the 25 of person 2's folder. After the run each of the four folders held a `folder.keys` and a `folder.salt` that begins with `VTF2`, as many plain key files as before, and no `.next` file (`folders-after.txt`).

Round 35211725 opened the tunnel for person 2. Person 2's account 2 (MAYO-2) took the first step, person 1's account 3 (Falcon-512) the second, and the round's proof alone the last, which paid out 1,000,000 lamports. The secoond step landed one slot after its window opened and the last step in the first slot of its window. All 10 transactions of the run were read back from Edgenet and none failed a check (`read-back.txt`). Payer 2 held 950,000 lamports more after the run: the payout less 10 fees of 5,000.

| The steps | Slot | Bytes | Compute units |
|---|---:|---:|---:|
| First step, person 2 | 2,092,881 | 1,206 | 695,730 |
| Second step, person 1 | 2,092,898 | 1,621 | 443,044 |
| Last step, the proof alone | 2,092,907 | 787 | 268,363 |

```text
two-person1.txt, two-person2.txt       the moment, person 1's process and person 2's
progress.txt                           the driver's lines, with payer 2's balance before the run
driver.out, start-balance.txt          when the driver ended, and payer 2's balance at the start
balance-after.txt                      payer 2's balance after the run
read-back.txt                          the 10 transactions of vt, read back from Edgenet
folders-before.txt, folders-after.txt  the four key folders, counted without the names of their files
```

## Where this run stops

- Both processes ran on one computer.
- The `vt` of the run was built at 05:07 UTC that day. Of the client's soruce in `client/src/`, only the code of `store.rs` and of `ask.rs` has changed since, where `vt` now refuses a link in the place of the record it keeps beside a key and turns the echo off before it shows the passphrase prompt. Comments in all of its files were written again in places, and empty lines were added between their parts.
- A key file is shown as `<keys>/<folder>/<file>`, so the logs do not tell which file of a folder was read.
