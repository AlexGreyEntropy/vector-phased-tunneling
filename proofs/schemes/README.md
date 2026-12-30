# Each scheme alone, and every pair

A Vector account was created on Edgenet under each of the four post-quantum schemes, funded, and used for one withdraw. Then every pair of two schemes signed one withdraw together, in a single transaction. The commands are `vt account create`, `vt account fund` and `vt withdraw`, run on 2026-12-25 between 15:38:51 and 15:39:22 UTC.

All 35 transactions were read back from Edgenet and none failed a check (`verify.txt`).

| Scheme | Transactions to create the account | Bytes of the account | Lamports the account keeps | The withdraw, bytes | The withdraw, compute units |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 3 | 21,968 | 153,788,160 | 2,775 | 262,564 |
| Falcon-512 | 1 | 1,136 | 8,797,440 | 1,021 | 176,599 |
| MAYO-2 | 12 | 122,752 | 855,244,800 | 594 | 435,517 |
| XMSS | 1 | 157 | 1,983,600 | 1,401 | 40,501 |

| Pair, one transaction each | Bytes | Compute units |
|---|---:|---:|
| ML-DSA-44 + ML-DSA-44 | 5,234 | 522,814 |
| ML-DSA-44 + Falcon-512 | 3,512 | 426,739 |
| ML-DSA-44 + MAYO-2 | 3,085 | 687,547 |
| ML-DSA-44 + XMSS | 3,892 | 300,284 |
| Falcon-512 + Falcon-512 | 1,726 | 340,384 |
| Falcon-512 + MAYO-2 | 1,331 | 586,990 |
| Falcon-512 + XMSS | 2,138 | 214,220 |
| MAYO-2 + MAYO-2 | 872 | 857,448 |
| MAYO-2 + XMSS | 1,711 | 466,874 |
| XMSS + XMSS | 2,486 | 78,130 |

All 10 pairs landed. `vt` builds each V2 transaction for at most 8,192 bytes and asks for 1,400,000 compute units (`client/src/v2.rs`).

Two ML-DSA-44 keys in one transaction, from `pairs.txt`. Both accounts are cehcked, and the nonce of both moves:

```
== vt withdraw 1000000 --scheme mldsa44 --cosign mldsa44 2026-12-25T15:39:13Z
sent 38f6e9f934598448d69e1dc7a5bac811b717586f4a7bbd8c861d599357eb0d11 (5234 bytes)
finalized in slot 906971 fee 5000 compute 522814
CFx5TetzxWGnQJxoyT7V2kPVjp9EUPUcLm7rMBCrdasz nonce moved from 7c3c9132482e57462938b84f6dfb26fcfa11a862db4f6fec2e74eb42115a5569 to 3d18f417094716752a9ec4618a41b13b28acdcb960f4c1e9ecab53fa68773972
GiTeKvsVQZ3ZHuh9Yjzx8G34AsSiDuFqkaU8v8K4EYoA nonce moved from 043801ab7f8846158484a7a6cdec8a58a1bc055fbdd09ae924c8f0518ece45ec to 3d18f417094716752a9ec4618a41b13b28acdcb960f4c1e9ecab53fa68773972
exit 0
```

Read back, that transaction has four instructions: one check by each key's verifier, Vector's `Advance`, which lists both accounts, and Vector's `Passthrough`, which runs the withdraw.

The second key of a pair only co-signs. Its check and its nonce are in the transaction, and the lamports leave the first account. The co-signer's four accounts already existed, and these logs do not hold their creation. Each combination landed once here, and the long runs are in the tunnel folders.

```text
alone.txt     for each scheme: the account created, funded with 20,000,000 lamports, and one withdraw of 1,000,000
pairs.txt     one withdraw of 1,000,000 lamports for each of the 10 pairs
progress.txt  one line for each step
verify.txt    every transaction of the two logs read back from Edgenet, then what the ledger holds for the four accounts
```

The clock of the machine stepped back about two seconds once, so two lines of `progress.txt` and one block line of `pairs.txt` are out of order by their time. The slots are exact.
