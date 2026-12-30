# A moment of one person

A tunnel of one person, created, funded with 1,000,000 lamports and paid out on 2026-12-29 between 14:54:12 and 14:54:55 UTC, with three commands of `vt` run one after another on one computer. Person 1, key 4 and the recovery account each had a new key folder, and person 1's `policy.json` let a withdrawal send at most 1,000,000 lamports, and only to payer 2 (`progress.txt`).

Round 35250908 opened the tunnel for person 1, after 11 rounds that did not, and person 1's account 2 (MAYO-2) was drawn. Six transactions showed its key on the ledger, the first of 3,225 bytes and then five of 297 bytes side by side. That account took the first step, and the round's proof alone the last, which paid out the 1,000,000 lamports. The last step landed one slot after its window opened, and from the round to finalized the moment took 5.7 seconds by the computer's clock.

The tunnel verifier is the one of this repository, which `../builds/` names the tunnel verifier of the moments in three steps: with one person a moment has two.

All 10 transactions of the run were read back from Edgenet and none failed a check: version 2, no error, paid by payer 2 and signed by it alone (`read-back.txt`). The read-back also lists the instructions of each transaction and payer 2's change. Payer 2 held 859,206,320 lamports less after the run, the sum of those changes: 3,916,520 at the creation, 1,005,000 at the funding, 855,274,800 for the 6 transactions that showed the key, 5,000 at the first step, and 995,000 back at the last, the payout less its fee.

| The steps | Slot | Bytes | Compute units |
|---|---:|---:|---:|
| First step, person 1 | 2,711,596 | 1,206 | 698,588 |
| Last step, the proof alone | 2,711,613 | 787 | 269,704 |

```text
create.txt, fund.txt, moment.txt   vt tunnel create, fund and moment, as they printed
progress.txt                       the driver's lines, with payer 2's balance before and after the run
read-back.txt                      the 10 transactions of vt, read back from Edgenet
```

## Where this run stops

- It ran on one computer.
- The `vt` of the run was built at 14:53 UTC that day, and only comments and empty lines of the client's source have changed since.
