# A moment of two persons

A moment of the tunnel of two people of [`../stepped/`](../stepped/), run on 2026-12-29 between 19:00:35 and 19:01:06 UTC as two processes on one computer. Each of the four key folders held a `folder.keys` and a `folder.salt` that begins with `VTF2` before the run, and after it as many plain key files as before and no `.next` file (`folders-before.txt`, `folders-after.txt`).

Round 35255830 opened the tunnel for person 2. Both persons drew an account of MAYO-2, person 2 its account 2 and person 1 its account 3, and each process showed that key on the ledger in six transactions, the first of 3,225 bytes and then five of 297 bytes side by side. Person 2's account took the first step, person 1's account the second, and the round's proof alone the last, which paid out 1,000,000 lamports. The second and the last step each landed in the first slot of its window, and from the round to finailzed the moment took 10.5 seconds by the computer's clock.

All 15 transactions of the run were read back from Edgenet and none failed a check: version 2, no error, paid by payer 2 and signed by it alone (`read-back.txt`). The read-back also lists the instructions of each transaction and payer 2's change. Payer 2 held 845,522,360 lamports less after the run, the sum of those changes: 846,477,360 for the 6 transactions that showed person 1's key, 30,000 for the 6 that showed person 2's, 5,000 at each of the first two steps, and 995,000 back at the last, the payout less its fee.

| The steps | Slot | Bytes | Compute units |
|---|---:|---:|---:|
| First step, person 2 | 2,789,326 | 1,238 | 694,289 |
| Second step, person 1 | 2,789,342 | 1,194 | 700,575 |
| Last step, the proof alone | 2,789,370 | 787 | 267,296 |

```text
two-person1.txt, two-person2.txt       the moment, person 1's process and person 2's
progress.txt                           the driver's lines, with payer 2's balance before the run
driver.out, start-balance.txt          when the driver ended, and payer 2's balance at the start
balance-after.txt                      payer 2's balance after the run
read-back.txt                          the 15 transactions of vt, read back from Edgenet
folders-before.txt, folders-after.txt  the four key folders, counted without the names of their files
```

## Where this run stops

- Both processes ran on one computer.
- The `vt` of the run is the one of `../one-person/`, built at 14:53 UTC that day, and only comments and empty lines of the client's source have changed since.
- A key file is shown as `<keys>/<folder>/<file>`, so the logs do not tell which file of a folder was read.
