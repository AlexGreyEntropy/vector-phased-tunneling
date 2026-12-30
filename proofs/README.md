# Proofs

These are the logs behind what the main README says was proven: the builds of the programs, the tests, and the runs on Edgenet (`https://edgenet.solana.com`), a Solana test network that takes version 2 transactions. The runs used test SOL and throwaway keys.

| Folder | Transactions read back | Result |
|---|---|---|
| [`builds`](builds/) | 6, and 10 programs dumped, 8 hashed and 2 compared byte for byte | 10 of 10 equal to their build |
| [`tests`](tests/) | none, nothing here lands on Edgenet | 276 tests passed, 123 of 131, 56 of 62, 9 of 10, 5 of 5 and 1 of 1 faults caught, 111, 29, 19, 19, 19, 17 and 14 tests passed |
| [`schemes`](schemes/) | 35 | none failed a check |
| [`tunnel`](tunnel/) | 872 | none failed a check |
| [`two-machines`](two-machines/) | 2,129 | none failed a check |
| [`program-person`](program-person/) | 171 | none failed a check |
| [`stepped`](stepped/) | 38 | none failed a check |
| [`winternitz`](winternitz/) | 51 | none failed a check |
| [`encrypted`](encrypted/) | 46 | none failed a check |
| [`key-list`](key-list/) | 10 | none failed a check |
| [`one-person`](one-person/) | 10 | none failed a check |
| [`two-person`](two-person/) | 15 | none failed a check |
| [`compute`](compute/) | 2, and the same 2 simulated | both landed, and both simulated with a limit of 1,400,000 compute units |

The four folders of runs of 2026-12-25 hold 3,207 transactions. `post-quantum-checks.txt` counts what they carry: 1,164 checks of a post-quantum signature, ML-DSA-44 295, Falcon-512 279, MAYO-2 296 and XMSS 294, and no instruction of Solana's own signature checks. The 89 transactions of `stepped` and `winternitz` carry 30 more, ML-DSA-44 9, Falcon-512 6, XMSS 6, MAYO-2 5 and Winternitz 4, and none of Solana's own signature checks, as their read-backs list them. Each transaction has one signature of its own, the fee payer's. The 46 transactions of `encrypted` carry 17 more, ML-DSA-44 10, MAYO-2 3, XMSS 2 and Falcon-512 2, and none of Solana's own signature checks. The 10 transactions of `key-list` carry 2 more, MAYO-2 1 and Falcon-512 1, and none of Solana's own signature checks. The 10 transactions of `one-person` carry 1 more, MAYO-2 1, and none of Solana's own signature checks. The 15 transactions of `two-person` carry 2 more, MAYO-2 2, and none of Solana's own signature checks.

The files hold what the commands printed. A few things differ from that, and only these:

- The address of a fee payer is shown as `<payer 1>` or `<payer 2>`.
- A local folder or file is shown as `<repo>`, `<target>`, `<keys>`, `<run>` or a few words in the same brackets.
- The address a recovery of the two machines names is shown as `<the new key 4>` or `<another address>`.
- The commit a run was started from is shown as `<commit>`.
- In the folder `tests` the lines of the compiler are left out.
- The 12 seed words `solana program deploy` prints for its buffer key are shown as `<12 seed words of the throwaway buffer key, masked>`.

Every run in these logs, apart from the probes of `tests/edgenet-size.txt` and `compute/compute.txt`, is a command anyone can type: `vt` of this repository, `cargo`, `cargo-build-sbf`, `solana-verify`, the `solana` command line, `sha256sum`, `stat`, `unshare` and `mount --bind` for the builds of `builds/build-this-branch.txt` seen at another folder, and `docker` for `builds/image-tools.txt`.

Each run was made with the `vt` as it stood at the time of the run, and the client has changed since.

The commands were started, timed and logged by a driver that is not in this repository. It also set the delay between the two machines, and for the refusal runs it ran the relay and the stranger that change, hold back or make up one message. In `stepped` and `encrypted` it stopped the process of one moment after its second step, in `encrypted` it also typed the answers to the questions of `vt`, and in `winternitz` it ran the local tool that held back one transaction.

A run begins with a line that starts with `==` or `$` and holds the command. Lines that begin with `--` or `P-` are the driver's notes.

The read-backs are `verify.txt`, the `*-verify.txt` files, the files whose names hold `read-back` and the two blocks of `builds/vt-run.txt` that start with `== the`. They are made by checkers that are not in this repository either. A checker asks Edgenet for each transaction by its id and checks it: a version 2 transaction, no error, the expected instructions, who signed, and the exact balance changes. It is like going through a bank statement line by line with the receipts in hand.

`post-quantum-checks.txt`, `given-back.txt`, `builds/winternitz-folder.txt`, `tests/break-run.txt`, `tests/break-run-encryption.txt`, `tests/break-run-key-list.txt`, `tests/clock.txt`, `tests/edgenet-size.txt`, `compute/compute.txt`, the two `block-times.txt` files, the `folders-*.txt` files of `encrypted`, `key-list` and `two-person`, `key-list/balance-after.txt`, `two-person/balance-after.txt` and `one-person/progress.txt` are made by tools that are not in this repository either, and the line `EQUAL byte for byte` of each deploy log in `builds` by the driver.

The other `live-*.txt` files are the live tests: transactions that a program must refuse and, beside them, the right ones, simulated by Edgenet with the keys shown. Nothing of a simulated transaction lands.

Every `sent <id>` and `landed <id>` line is a transaction on Edgenet, and Edgenet gives it back while it still keeps the block it is in:

```sh
curl -s https://edgenet.solana.com -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":["27b248ca4a9b62aafa224b482eaa397a61c7299feacc1c3ab26504a5f0f9be7c",{"encoding":"json","maxSupportedTransactionVersion":2,"commitment":"finalized"}]}'
```

That id is the last step of the moment quoted in the main README, and the answer holds slot 1639897 and 269358 compute units. Edgenet keeps only its newest blocks: on 2026-12-29 at 17:05 UTC the first block it gave back was slot 763290, of 2026-12-25 at 08:04 UTC, and the transactions of `two-machines` and `program-person` older than that were no longer given back. At 22:26 UTC it was slot 863191, of 2026-12-25 at 13:20 UTC: Edgenet keeps about 105 hours of blocks. At 22:01 UTC it gave back 1,252 of the 3,385 transactions of these logs and no longer 2,133 of them: the 2,129 of `two-machines` and 4 of `program-person` (`given-back.txt`). A transaction can be looked up as long as Edgenet keeps it. Edgenet was reset on 2026-12-23 and may be reset again. For a transaction Edgenet no longer gives back, these logs and their read-backs are what is left.
