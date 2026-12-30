# Two people on two machines

Tunnel `9kaP7PxiMtkkpLf46yPs9Hu1rfxQkhoK8R3qAfavDUoe`, with two people, run with `vt` from two machines on 2026-12-25 between 05:47 and 11:52 UTC. The two machines were two docker containers on one computer, each with its own key folder, its own fee payer and its own network address. Machine 1 held person 1's keys, key 4's and the recovery account's, and machine 2 held person 2's.

All 2,129 transactions were read back from Edgenet and none failed a check (`verify.txt`). 1,339 were paid by machine 1's payer and 790 by machine 2's, each by the payer of the machine whose `vt` sent it.

| Delay each way | A connect between the machines, ms | Manual runs | Moments | Machine 1, seconds from the round to finalized | On the ledger, seconds from the round's own time to the block |
|---|---|---:|---:|---|---|
| none | 2.0 to 2.6 | 36 | 49 | 2.3 to 4.4, median 3.2 | 3 to 7 |
| 100 ms | 205.3 to 207.6 | 25 | 98 | 2.7 to 5.4, median 3.5 | 3 to 6 |
| 300 ms | 601.4 to 622.2 | 60 | 43 | 4.1 to 7.5, median 4.6 | 4 to 7 |

Every run of the table landed, 190 moments and 121 manual runs, and at each delay both paths covered all 16 pairs of schemes. Person 1's check stood first in 90 moments and person 2's in 100, each time as the round asked. At each delay a recovery named a new key 4, three in all, in transactions of 2,287 to 5,874 bytes.

The largest transaction was 8,006 bytes, on the manual path. The tunnel's own transactions took at most 1,137,394 compute units at a moment and 1,131,056 on the manual path. The costliest transaction of all is one of the six that show a MAYO-2 key, 1,216,301 units.

This tunnel was created on 2026-12-24 and had been used before these runs. Other runs of the same day used it too, and their logs are not in this folder: person 1's account `2iRCemsiQFEtjKy3YeMViwncJ1LtnqBBN9ZCfDPjpX9a` holds the hash of a move made in one of them, and `verify.txt` names that transaction and its slot.

The `vt` of these runs, whose SHA-256 is in `progress.txt`, was built before two later changes: the way the chain file is written, and `fips204` 0.5.2 in place of 0.4.6, with which the lock file took `sha3` 0.10.9 in place of 0.10.8. `../builds/vt-run.txt` holds a run with a `vt` built after both.

In a log each run is one block. Its first line holdds both commands, person 1's before `||` and person 2's after it. Every other line is `P1` or `P2` for the machine, the seconds since the run began, and what `vt` printed there. Lines with `P-` are notes of the driver, which calls the three delays `d0`, `d100` and `d300`.

```text
link-key.txt        a join file without a key refused, then join and create --with
manual-no-delay.txt, manual-100ms.txt,
manual-300ms.txt    the manual path until every pair had signed with key 4: 36, 25 and 60 runs
moment-no-delay.txt, moment-100ms.txt,
moment-300ms.txt    the moment path until the draw had picked every pair: 49, 98 and 43 moments
recover-no-delay.txt, recover-100ms.txt,
recover-300ms.txt   one recovery at each delay, the first after a try with another address
refusals.txt        the 21 cases
fund.txt            30,000,000 lamports more into the tunnel before the refusals
progress.txt        one line for each run, and the measured connects for each delay
timing.txt          the seconds of the landed moments, from each machine's lines and from the ledger
live-refusals.txt   the two live refusal tests run on this tunnel after the runs
verify.txt          every transaction read back from Edgenet, with the payer of each, then what the ledger holds for each of the 13 accounts
```

## How the two machines talk

`vt tunnel join` on person 2's machine makes its four accounts, its chain and a link key of 32 random bytes, and writes `tunnel2.join`: 192 bytes, readable by its owner only, handed to person 1 in private. Person 1 runs `vt tunnel create --with` that file and gives `tunnel2.identity` back. Each machine keeps the link key as `tunnel2.link`, its own person's keys in its own `VT_HOME`, and pays with its own `VT_PAYER`.

Person 2's command is started first and listens, and person 1's command connects. Each side first says 32 fresh random bytes. Every message after that ends with an HMAC-SHA256 under the link key over the fresh bytes of both sides, who sends the message, its number on this connection and the message itself. A message without the right check is refused as `invalid data` before anything of it is read.

Each side builds the whole transaction itself and signs only the digest it worked out, so a wrong word from the other side can only make the transaction fail. What each side is told, it checks:

- The tunnel's state, the shown keys and the nonces: each side reads them from the ledger itself.
- The round: each side checks quicknet's signature, and person 2's side also that the ledger's clock has not left the round's window.
- A chain value: the other side checks it against the stored chain end.
- The move to the next key: the other side checks it.
- The lamports and the receiver, or the new key 4: person 2's side signs only for what its own command names with `--to`.
- The last valid slot: person 2's side takes at most 450 slots past its own, or, when an XMSS key is among the signers, only a transaction that never expires.

Away from a moment person 1's side shows its keys only after it has person 2's move and has read person 2's key whole on the ledger. Each answer has 9 seconds once a round has opened the tunnel, and 120 seconds elsewhere.

## The link key and the refusals

The link key was set up for this tunnel in these logs (`link-key.txt`, with the sizes and modes of the files in `progress.txt`). A join file of 160 bytes, which holds no link key, was refused with `invalid data`.

`vt tunnel join` then wrote the same four addreesses and chain end again, now 192 bytes with the key, and the file's mode went from 644 to 600. `vt tunnel create --with` found the tunnel already created and kept the key.

`refusals.txt` holds 21 cases in which a relay or a stranger on the line changes, holds back or makes up one message.

All 21 came out as expected: another amount or receiver, a changed chain value, account, next key or signature, silence at a moment and on the manual path, one bit changed on the line, a stranger without the link key, recorded bytes sent again, a wrong last valid slot, and a round passed on 15 seconds late.

One of the 21 is a relay that changes nothing, and that run landed, which makes 122 manual runs landed in all.

A last valid slot that person 2's side does not take, from `refusals.txt`. Both people sign with XMSS keys and the relay passes on a transaction that expires. Machine 2 refuses it, and both sides move the accounts whose keys they had shown:

```
P- +6.669 | -- relay changed the last valid slot in person 1's message to 812156 and made its check again with the link key
P2 +6.970 | the transaction did not land: invalid data
P2 +7.309 | sent f1c54dc03d2739f1165c8070fc7bdd33e56ad649a70647cae76ef2a8aa0e9f1f (1494 bytes)
P2 +7.960 | finalized in slot 811895 fee 5000 compute 40975
P2 +7.962 | 5XX3bJzwvSfmpzU6mWraw7a48a1oyGnrFwkUC2wxm8De moved to a new key, the key that was shown signs for nothing more
P2 +7.962 | error: invalid data
P1 +7.963 | the transaction did not land: connection aborted
P2 +7.974 | exit 1
P1 +8.323 | sent 1f04ea19ceda98c739b84a63dd2e490310312aa86f3166bd6f8c6dc29aad6af7 (1494 bytes)
P1 +8.975 | finalized in slot 811900 fee 5000 compute 40982
P1 +8.976 | 9xXqFwzjboNUBVE52N1hkXRTGgLK4NS9E48Lu557zHPZ moved to a new key, the key that was shown signs for nothing more
```

## What the link does not protect

- The connection is not encrypted. Someone on the line reads the lamports, the receiver, the chain values and the moves, and so learns the draw a few seconds before the ledger shows it.
- Whoever holds the link key, which is either person's mcahine, can start a run that makes the other side show one key, which that side then moves again.
- Whoever reaches person 2's port first can make its command end, since it lets one connection in.

None of them can make a side sign for anything it did not agree to.
