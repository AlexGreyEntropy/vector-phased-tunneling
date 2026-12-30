# A program as a person

A person of a tunnel can be an on-chain program and not a key. Two programs on Edgenet serve it: the program key verifier `7xm5Qb6CxSv2svYDA9hxmDvg7y8rW1JszMGkXvUvumQK`, and a demo program `HVMUEVvZLqu1qrSvFLdjsaBuSUoJH4B7CwgnL99iSw3A` that agrees only to a transaction which pays at most 2,000,000 lamports. Three tunnels have the demo as a person:

- Tunnel A, `B5w2Hoir7TZEM4VjV7gAvtCgLtfJgz13EPhggFaxwadU`: person 1 holds keys, person 2 is the demo program.
- Tunnel B, `8CAs5HVEvvXnSqhsgfmaKQPXTwtjaTY2tjF9TzpaYUqn`: the demo program is the only person.
- Tunnel C, `HiCL7h1AryDUYzeTU5U45nPh14vMNTxJhhusyVwjje7d`: both persons are programs. Person 1 is the demo program, and person 2 is the same demo file at a second address, `88f2fyRfDP477KKPjvSvog3YAvkqyLAonpkg7gUATLuB`, since one program cnanot be both persons of a tunnel.

The runs are of 2026-12-25, all with `vt` on one machine: tunnels A and B from 16:40 to 17:04 UTC, tunnel C from 20:20 to 20:30 UTC, and the live test on tunnel C at 22:27 UTC. All 171 transactions were read back from Edgenet and none failed a check.

| | Tunnel A | Tunnel B | Tunnel C |
|---|---|---|---|
| Transactions read back | 86 | 42 | 25 |
| Moments landed | 6 | 4 | 6 |
| Manual path landed | 2 | 7 | 1 |
| Refused on Edgenet at the demo's word | 3 | 1 | 3 |
| Words of a program read back in landed transactions | 8 | 11 | 14 |
| Lamports the tunnel paid out | 10,000,000 | 15,500,000 | 8,500,000 |
| The tunnel's transactions, bytes | 1,445 to 3,942 | 976 to 3,157 | 1,220 to 3,322 |
| The tunnel's transactions, compute units | 313,117 to 706,194 | 51,488 to 443,857 | 276,519 to 282,215 |

The other 18 transactions landed around the live tests, 11 in the first three and 7 in the one on tunnel C. The demo's rule held on Edgenet each time: 2,000,000 lamports landed, 2,000,001 did not, and a recovery, which pays nothing, did not. Each refusal is the demo's `custom program error: 0x1`.

In tunnel C no key signs at a moment. The round opens the tunnel, the draw names one account of each program, and each program says its word for its own account. Person 1 stood first in 4 moments and person 2 in 2, as the round asked. The first moment of tunnel C, from `tunnel-c-moments.txt`:

```
+30.535 | round 35142298 opens the tunnel
+30.730 | person 1 draws account 1 (program)
+30.787 | person 2 draws account 1 (program)
+30.895 | sent 57e3311aa3ae4ae5a6de863286ab73a65e0178b8c32505ba6b3f17e48e7c4d81 (319 bytes)
+31.559 | finalized in slot 996983 fee 5000 compute 10984
+31.559 | the signers are shown after 0.8 seconds
+31.889 | sent 04e5e0972e5748fdfed6c2dc594f594f7fbc77bbc6dab1b038ccef9fd38e7de2 (1220 bytes)
+31.997 | finalized in slot 996988 fee 5000 compute 282215
+31.998 | from the round to finalized: 1.5 seconds
```

Tunnels A and B were created at 05:35 and 05:42 UTC of the same day and had been used before these runs. The demo's chain stands 18 steps from its start for tunnel A and 12 for tunnel B, and these logs hold 6 and 4 of those moments. Tunnel C is in these logs from its creation, and both of its chains stand 6 steps from their start.

```text
tunnel-a-create.txt, tunnel-b-create.txt       each tunnel created and funded, after an address that is no program was refused
tunnel-a-fund.txt, tunnel-b-fund.txt           30,000,000 lamports more into each tunnel
tunnel-a-moments.txt, tunnel-b-moments.txt     6 and 4 moments, one of each at the limit of 2,000,000 lamports
tunnel-a-manual.txt, tunnel-b-manual.txt       the manual path with key 4
tunnel-a-refusals.txt, tunnel-b-refusals.txt   2,000,001 lamports, and for tunnel A a recovery
tunnel-a-together.txt, tunnel-b-together.txt   both tunnels started at the same moment, five times, then each alone
tunnel-c-second-address.txt                    the demo file deployed at a second address and read back byte for byte
tunnel-c-create.txt                            tunnel C created with the two programs as its persons, funded with 30,000,000 lamports
tunnel-c-moments.txt, tunnel-c-manual.txt      its 6 moments and its manual transaction
tunnel-c-refusals.txt                          2,000,001 lamports at a moment and on the manual path, and a recovery
progress.txt                                   one line for each step
tunnel-a-verify.txt, tunnel-b-verify.txt,
tunnel-c-verify.txt                            every transaction of each tunnel read back, then what the ledger holds
live-program-account.txt, live-tunnel-b.txt,
live-tunnel-a.txt                              the first three live tests
live-read-back.txt                             the 11 transactions that landed in those three logs, read back
live-tunnel-c.txt,
live-tunnel-c-read-back.txt                    the live test on tunnel C and its 7 landed transactions, read back
```

## How a program signs

The four accounts of a program are Vector accounts under the program key verifier. The key of such an account is the program's address and one byte, 0 to 3, that tells the four apart. No signature is ever made for it.

Its check passes only if that program itself runs an instruction earlier in the same transaction, at the top level, whose data is the word `approve:` and then the account's address, 40 bytes and nothing more, and only if every move of the account in the transaction is to this same key again.

A check without that word, or with a move to another key, gives `MissingRequiredSignature`. Neither the tunnel program nor Vector is changed for this.

The program's instruction gets the instructions sysvar. `reader/` is a crate with no dependency that a program links: it tells what the Vector accounts of the transaction pay, which is nothing, or one withdraw with the account it leaves, the lamports and the receiver.

It gives no answer when a Passthrough runs anything but Vector's own Withdraw and Migrate, or when the account that pays is moved in the same transaction. It counts only what leaves the Vector accounts themselves, not the rent top-up that Vector takes from a move's payer.

A program holds no secret, so its chain is public: the seed is the SHA-256 of the text `vector-tunnel/program-chain` and the program's address. With one program person the draw still rests on the round and the other person's secret value. With only program persons anyone can work out the drawn accounts once the round is public, not before.

Either person can be a program, or both, each a program of its own. Key 4 and the recovery account stay keys. In these runs a program person was named when the tunnel was created, with `--program1 <address>` or `--program2 <address>`, and `vt` refused an address that is not a program on the ledger. The `vt` of this repository refuses both flags.

## The live tests

Edgenet simulates these transactions and nothing of them lands.

- The account of a program (`live-program-account.txt`): the demo's account moves to its own key with no error, then to a stranger's key, to another program's key and to the demo's key with another byte, each refused with `MissingRequiredSignature`. When the account that pays is moved too, the demo answers with its error 1.
- Tunnels B and A (`live-tunnel-b.txt`, `live-tunnel-a.txt`): a payment of 1,000 lamports that also moves the tunnel to a stranger's key gets the demo's error 1, and the same payment without that move passes, at a moment and on the manual path.
- Tunnel C (`live-tunnel-c.txt`): a moment with each program's own word passes, one without a word and one with each word said by the other program are refused.

```
round 35144800 draws accounts [0, 2]
at a moment: each program's own word, then no word, then each word said by the other program
simulated: null
simulated: {"InstructionError":[0,"MissingRequiredSignature"]}
simulated: {"InstructionError":[2,"MissingRequiredSignature"]}
```

## Two tunnels of one program at the same moment

The four accounts of a program are the same in every tunnel that names it, so tunnels A and B share the demo's four accounts. Both were strated on the manual path at the same moment, five times. Tunnel B landed 5 times. Tunnel A did not land 5 times, with `An account's data contents was invalid`, moved the two keys it had shown, and landed when it was sent again alone.

## The demo is a demo

The demo has no say on the receiver: with the demo as the only person of a tunnel, anyone can send a moment and take up to 2,000,000 lamports at each round that oepns it. It refuses every transaction that pays nothing, so a tunnel with the demo as a person can never name a new key 4. A program for real use must check more.
