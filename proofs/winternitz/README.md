# Key 4 and the recovery account with Winternitz keys

Runs on three tunnels of two people whose key 4 and recovery account hold Winternitz keys, made with the `vt` as it stood at the time of each run on 2026-12-27 between 03:59:02 and 04:07:25 UTC, in two runs of the driver (`first-run/`, `second-run/`). When such a tunnel is created, `vt` prints: "a Winternitz key signs once: a transaction of the tunnel that lands before its signed one kills that signature, and a spent recovery account cannot be replaced".

All 51 transactions were read back from Edgenet and none failed a check (`read-back.txt`).

| What was run | Logs | What happened |
|---|---|---|
| Tunnel 1, created with `--key4 winternitz --recovery winternitz` and funded with 1,000,000 lamports | `first-run/N-create.txt`, `N-fund.txt` | Both landed |
| A manual withdraw of 2,000,000, more than the tunnel held above its rent | `A1-miss.txt` | It did not land, and `vt` printed "a Winternitz key signs only once, so run the same command again to send the same signed transaction" |
| A manual withdraw of another amount | `A2-wait.txt` | Refused: "this Winternitz key has signed a transaction that has not landed yet" |
| A fund of 3,000,000, then the command of A1 again | `A3-fund.txt`, `A4-again.txt` | The withdraw of 2,000,000 landed |
| A manual and a recovery with an XMSS account | `R1-manual.txt`, `R2-recover.txt` | Refused before anything was sent: "an XMSS account cannot sign beside a Winternitz key" |
| A manual withdraw of 9,000,000, more than the tunnel held above its rent | `C1-miss.txt` | It did not land |
| A moment of 1,000,000 | `C2-moment.txt` | It landed in three steps |
| The command of C1 again | `C3-spent.txt` | `vt` moved two accounts to new keys, printed that the signed transaction can no longer land, since the tunnel or the account has moved on, and "This Winternitz key is spent and signs nothing more" |
| A second moment of 1,000,000 | `second-run/C4-moment.txt` | It printed the line of the spent key again, then landed in three steps |
| Tunnel 2, created like tunnel 1 and funded with 1,000,000 | `second-run/N-create.txt`, `N-fund.txt` | Both landed |
| A recovery whose transaction a local tool held back | `B1-miss.txt`, `proxy.log` | It did not land: the tool held back a transaction of 6,530 bytes |
| The same command again | `B2-again.txt` | It named the same new key 4, and a transaction of 6,530 bytes landed |
| A second recovery of tunnel 2, with a new key 4 folder | `D1-unknown.txt` | `vt` printed that the kind of the old key 4 is not known on this machine, so the new key 4 is an ML-DSA-44 key, and the recovery landed |
| Tunnel 3 on two machines: the join, the creation and a fund of 3,000,000 | `E1-join.txt`, `E2-create.txt`, `E3-fund.txt` | The join wrote its file for person 1, and the creation and the fund landed |
| A manual on two machines with person 2's XMSS account | `R3-person1.txt`, `R3-person2.txt` | Person 2's side showed its XMSS account. Person 1's side refused it, since an XMSS account cannot sign beside a Winternitz key, and person 2's side then moved that account to a new key |
| A manual withdraw of 4,000,000 on two machines, more than the tunnel held above its rent | `E4-person1.txt`, `E4-person2.txt` | It did not land, and both sides printed the line of A1 |
| A fund of 3,000,000, then both commands again | `E5-fund.txt`, `E6-person1.txt`, `E6-person2.txt` | The withdraw of 4,000,000 landed |

In the two moments each later step landed in the first slot of its window, 4 steps in all. By the ledger's block times the first step and the last were 11 and 12 seconds apart.

The largest transaction was 6,530 bytes, the recovery of B2, with two ML-DSA-44 accounts and the Winternitz recovery account. The costliest took 1,216,301 compute units: two transactions of 297 bytes, each showing a drawn MAYO-2 account, one in C2 and one in C4. The 51 transactions hold 19 checks of a post-quantum signature: ML-DSA-44 5, Falcon-512 5, XMSS 3, MAYO-2 2 and Winternitz 4.

The held recovery sent again, from `second-run/B2-again.txt`:

```
the new key 4 is 2phEfj3NzhEjsBwZZPcztgnh3hbw6mG2Vv8satnB3GTF
-- the driver typed the first 8 characters of the new key 4 2026-12-27T04:05:07Z
type its first 8 characters to go on:
the signers are shown after 0.0 seconds
sent fe12976f0971042391b115c38478dc4a6fdd94dac9d26d827d073646ee22fc69 (6530 bytes)
finalized in slot 1597110 fee 5000 compute 568312
key 4 is now 2phEfj3NzhEjsBwZZPcztgnh3hbw6mG2Vv8satnB3GTF
```

```text
first-run/             03:59:02 to 03:59:46 UTC: tunnel 1, A1 to A4, R1, R2, C1 to C3
second-run/            04:03:51 to 04:07:25 UTC: C4 on tunnel 1, tunnel 2 with B1, B2 and D1, tunnel 3 on two machines with E1 to E6 and R3
progress.txt           in each run folder, one line for each command and what the driver checked
second-run/proxy.log   the local tool that held back B1's transaction
read-back.txt          the 51 transactions of both runs, read back from Edgenet
block-times.txt        the block times Edgenet gives for the first and the last step of both moments
```

## Where these runs stop

- The two machines were two processes on one computer.
- A miss was made by a withdraw larger than what the tunnel held above its rent, or by the local tool that held one transaction back.
- `first-run/progress.txt` ends with the driver's note `STOPPED`. The drriver expected C3 to end with an error line saying that the transaction can no longer land. `vt` printed that sentence after "an account could not be moved:", and its last line was "error: person 1 has no mldsa44 account now, its accounts are: mayo2 xmss xmss xmss". The second run started after it.
- The seconds `vt` prints come from the computer's own colck, which ran about 9% ahead of the ledger's block time in a measurement of 150 seconds on 2026-12-27 (`../tests/clock.txt`).
