# vector-phased-tunneling

### The purpose of this is to add a time-based randomness problem to a multi-stage multisig: a quantum computer has to guess which keys will sign and when, and must then break exactly those keys in the very short time they are shown.

vector-phased-tunneling is a multi-stage type of multisig for Solana built on [Vector 2.0](https://github.com/blueshift-gg/vector), where the third key is a random moment. With two persons three of four keys must agree before funds move, and with one person two of three. On the moment path nobody can know in advance which post-quantum key will sign or when. It is like a safe with a time lock whose opening time is drawn by lot: the holders have their keys, but the safe opens only in a moment nobody could name beforehand. The manual path, with the owner's key 4, has no moment and can sign at any time.

Its crates are `vector-tunneling-*` and `solana-quicknet`, its on-chain program is the tunnel verifier, and its command is `vt`. It grows out of one idea: a Vector 2.0 account whose key is a random moment in the future, proven by a round of drand quicknet.

> Unaudited. Edgenet only. Blueshift states that Vector 2.0 is not deployed and that no audit of it is complete. Do not use any of this with real funds.

## A moment, as it happened

Two people as two processes on one computer, the moment of `proofs/stepped/two-person2.txt` and `two-person1.txt` (2026-12-27), with the `vt` as it stood at the time of the run. Person 2's process:

```
round 35183020 opens for person 2
person 2 draws account 0 (mldsa44)
sent 55daf71c8c7e870d06342563b24a5d06e173b6810e601f682429d93f02d20173 (1620 bytes)
finalized in slot 1639828 fee 5000 compute 1115323
the signers are shown after 0.7 seconds
sent 9602903b665794fe84bf11d6c8d0f2505d951c62b2fe35bcfef5db00f217fc21 (3419 bytes)
finalized in slot 1639833 fee 5000 compute 530073
step 1 of 3 landed
step 2 of 3 landed
step 3 of 3 landed
```

Person 1's process:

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

A round opens this tunnel with a chance of 1 in 16. Its randomness and the two stored chain ends drew who steps first. With the secret value each person then revealed, it drew which of that person's four accounts signs and a slot for each of the two later steps. Each step landed in a transaction of its own, and the last one paid out.

## How it works

A tunnel is a Vector account that holds funds. Its key names one or two persons with four Vector accounts each, key 4, a recovery account, and the end of a secret hash chain of each person. The accounts hold keys of the four post-quantum schemes: ML-DSA-44, Falcon-512, MAYO-2 and XMSS. Key 4 and the recovery account can hold Winternitz keys instead, named when the tunnel is created. A Winternitz key signs once and its signature names the next key, so vt refuses an XMSS account beside it: an XMSS key's leaf would change the signed message on every try.

There are four paths.

- Moment: three steps, each a transaction of its own. At a round that opens the tunnel the first person's drawn account signs, then the second person's drawn account in a slot drawn from that round and both persons' values, then the round's proof alone runs the stored withdraw in another drawn slot. With one person a moment has two steps: that person's drawn account, then the round's proof alone. That ran on Edgenet on 2026-12-29 (`proofs/one-person/`).
- Manual: any one account of each person signs with key 4. It needs no round.
- Recovery: any one account of each person signs with the recovery account. It can only write the address of a new key 4, which can be neither the tunnel, nor an account of a person, nor the recovery account.
- Finish: when the persons' steps of a moment have landed and its last step has not, key 4 can run the same withdraw while the action is alive.

A drand round comes every 3 seconds and opens the tunnel with a chance of 1 in `odds`. A round is like the draw of a public lottery: nobody knows the numbers before it, and everybody can check them after. It must be after the round the tunnel stored last and at most 2 rounds ahead of the ledger's clock, and the first step must land within `window` rounds of it. Each later step lands from its drawn slot to `late` slots after it, in any `span` of slots, while the action is alive, `life` rounds from its round. `vt` uses `odds` 16, `window` 3, `span` 32, `late` 8 and `life` 20, and sends a step that missed its slots again for the next window, three windows at most.

Each person reveals the next value of its chain in its own step. A chain is like a tear-off calendar that only its owner holds: each sheet fits the one torn off before it, and nobody else has the next one. From the round's randomness and the values the program draws which of each person's four accounts signs. Who steps first is drawn from the round and both stored chain ends, so both persons know it before either reveals a value.

A key stays off the ledger until it signs. It is used like a paper ticket: shown once at the gate, and worth nothing after. `vt` shows it only when its account must sign, and the transaction it signs also moves the account to a new key of a scheme drawn at random, or to its next Winternitz key. The program refuses a transaction in which a signer does not move.

Two people can keep their keys on two machines. No key file and no chain file crosses, and every message is checked with a shared link key. The connection is not encrypted.

In the runs of 2026-12-25, a person can also be an on-chain program. No signature is made for its accounts: the check passes only if that program runs an instruction earlier in the same transaction with the word `approve:` and the account's address. A check without that word, or with a move to another key, gives `MissingRequiredSignature`. The vt of this repository makes no tunnel whose person is a program.

## What it solves

A plain Solana account is held by an Ed25519 key, and its address is that key's public key, open on the ledger for as long as the account lives. Shor's algorithm, run on a large enough quantum computer, works out an Ed25519 private key from its public key.

The funds of a tunnel move only on what post-quantum keys have signed, and a quantum computer that wants them gets a harder problem. On every path it must:

- forge post-quantum signatures. Every key that can move the funds is ML-DSA-44, Falcon-512, MAYO-2 or XMSS, and key 4 and the recovery account can hold Winternitz keys. ML-DSA-44 is the signature NIST standardized as FIPS 204, MAYO-2 is a candidate in round 3 of NIST's additional signatures and not a standard yet, and XMSS and Winternitz take their security from a hash function alone.
- forge them for keys it has never seen. Vector names an account by a SHA-256 of its key and its verifier, so until `vt` shows a key the ledger holds only that hash, and to find what a SHA-256 hash hides, Grover's algorithm, the quantum search, still needs about 2^128 steps (NIST IR 8105). `vt` shows a key only when its account must sign. In the two tunnels created in `proofs/tunnel/`, 5 and 3 accounts signed, and the ledger held none of them before.
- do it before the key moves on. The transaction a key signs also moves its account to a new key, so a key that was shown signs for nothing more. In the 14 steps of the moments in three steps on Edgenet, from the slot of the first transaction that showed a drawn key to the slot of its step, the key stood on the ledger 4 to 9 slots at a first step and 12 to 31 slots at a second step, which waits for its drawn slot.

At a moment it must also:

- know in advance which key signs, and when. Which of each person's four accounts signs, and in which slots the later steps land, is drawn from a drand round that does not exist beforehand and from the secret chain values the persons reveal in their steps.
- know each person's next chain value. A step must reveal the value that hashes to the stored end of that person's chain, so a forged signature alone makes no step.

What a quantum computer can still attack is listed under what is not proven: the drand rounds, the fee payer's key and, the largest, the key that can upgrade all eleven programs.

## What was proven on Edgenet

Every run was made with the commands of this repository on Edgenet, the first four rows on 2026-12-25, the next two on 2026-12-27, the next two on 2026-12-28 and the last two on 2026-12-29. Every transaction was read back from Edgenet and checked: version 2, no error, the expected instructions, who signed, and the exact balance changes. The logs are in [`proofs/`](proofs/), one folder for each row. Edgenet keeps about 105 hours of blocks, so it gives a transaction back only for that long after it landed: `proofs/README.md` says how to ask for one and what it still gave back on 2026-12-29.

| What was run | Transactions read back | The numbers that matter |
|---|---:|---|
| Each scheme alone and in pairs | 35 | All 10 pairs, the largest 5,234 bytes |
| Tunnels of keys on one machine | 872 | All 16 pairs on both paths, 67 moments in 1.5 to 3.5 seconds from the round to finalized |
| Two people on two machines | 2,129 | 190 moments and 121 manual runs, the slowest moment 7.5 seconds |
| A program as a person | 171 | 2,000,000 lamports landed, 2,000,001 did not |
| A moment in three steps | 38 | 2 moments, 9 refusals simulated, 12 seconds from the first step to the third, 3 later steps in the first slot of their window |
| Winternitz key 4 and recovery account | 51 | 3 tunnels, 2 moments of 11 and 12 seconds from the first step to the third, 4 later steps in the first slot of their window |
| Encrypted key files | 46 | 2 moments, 1 manual, 1 recovery, 9 refusals simulated, 19 key files and 2 chain files written encrypted |
| The first list of each key folder | 10 | 1 moment, 4 key folders listed: 24, 25, 5 and 3 plain key files |
| A moment of one person | 10 | a moment in two steps, 5.7 seconds from the round to finalized, and its payout of 1,000,000 lamports |
| A moment of two persons | 15 | a moment in three steps as two processes, 10.5 seconds from the round to finalized, and its payout of 1,000,000 lamports |

- A moment in three steps: with the vt as it stood at the time of each run: a moment as two processes, 12 seconds from its first step to its third by the ledger's block times, a moment whose process was stopped after its second step and that key 4 finished, and live tests 1 and 2, whose refusals were checked by simulation on Edgenet: the other order, a signer that stays, a step that writes an `after` other than its round, a closed window, a missing key 4, key 4 that stays, a missing recovery account, a recovery in which the tunnel withdraws, and a new key 4 that is already an account of the tunnel; the 3 later steps all landed in the first slot of their window
- Winternitz key 4 and recovery account: a manual that missed, waited and landed with the same command, the refusal of an XMSS account on both paths and on two machines, a recovery held back and sent again, a recovery with an unknown key 4, and 2 moments of 11 and 12 seconds from the first step to the third by the ledger's block times, whose 4 later steps all landed in the first slot of their window
- Encrypted key files: with the vt as it stood at the time of each run and a passphrase: a moment as two processes, a moment that key 4 finished, a manual, a recovery, and live tests 1 and 2 with their 9 refusals; every key file `vt` wrote is encrypted, 19 key files and 2 chain files, and it named each plain key file it read
- The first list of each key folder: with the vt as it stood at the time of the run: a moment as two processes that made the first list of the plain key files of each of the four key folders, 24, 25, 5 and 3

The largest transaction that landed was 8,006 bytes, on the manual path with three ML-DSA-44 keys. The costliest took 1,297,325 compute units, on the manual path with three MAYO-2 keys. `vt` builds each V2 transaction for at most 8,192 bytes and asks for 1,400,000 compute units (`client/src/v2.rs`). Edgenet itself refuses one byte more: for a V2 transaction of 8,193 bytes it answers `decoded data too large: 8193 bytes (max: 8192 bytes)`. A V2 transaction may ask for more compute units and still land, but its program gets 1,400,000: one asking for 2,000,000 landed with that number stored, and the same transaction simulated logs `consumed 45 of 1400000 compute units` (`proofs/compute/`).

The 3,207 transactions of the first four rows hold 1,164 checks of a post-quantum signature: ML-DSA-44 295, Falcon-512 279, MAYO-2 296 and XMSS 294 (`proofs/post-quantum-checks.txt`). The 89 of the next two rows hold 30 more: ML-DSA-44 9, Falcon-512 6, XMSS 6, MAYO-2 5 and Winternitz 4, the 46 of the next row 17 more: ML-DSA-44 10, MAYO-2 3, XMSS 2 and Falcon-512 2, the 10 of the next row 2 more: MAYO-2 1 and Falcon-512 1, the 10 of the next row 1 more: MAYO-2 1, and the 15 of the last row 2 more: MAYO-2 2 (their read-backs).

Offline, the test suite of this repository runs 276 tests. A break run put 131 faults into the verifier, the shared rules and the client, one at a time, before the key files were encrypted: the tests caught 123. A second put 62 faults into the encryption and the checks that came with it: the tests caught 56, the compiler refused 5, and 1 sits in a branch that no call reaches. A third put 10 faults into the list of plain key files: the tests caught 9. A fourth put the one they missed again, after a test was added for it, and 4 faults into how `vt` writes the files of a key folder: the tests caught all 5. A fifth put 1 fault into how vt writes the record beside a key: the tests caught it. The faults they did not catch are listed in `proofs/tests/`.

### What is not proven, and what it does not do

- No audit, neither of this code nor, by Blueshift's own word, of Vector 2.0.
- The moment rests on drand quicknet, whose rounds are BLS12-381 signatures and not post-quantum. A quantum computer that forges rounds gets the draw and the third key of a moment, but neither a person's key nor its chain values.
- Every transaction is paid and sent by a fee payer with an Ed25519 key. A quantum computer that works out that key can spend the payer's own lamports.
- All eleven programs are upgradeable, and on Edgenet one throwaway Ed25519 key, the fee payer shown as `<payer 1>` in `proofs/builds/`, is the authority of each. Whoever holds or works out that key can put another program at any of their addresses, and with it change every rule above.
- The first step is sent at the round that opens the tunnel. vt sends each of the two later steps for the first window of its drawn slot after the slot it starts from, so when a step lands follows the round, both persons' values and when the step before it landed.
- After an account has signed once, the ledger shows the scheme of its next key, not the key.
- The two machines were two containers on one computer on 2026-12-25, and two processes on one computer on 2026-12-27, 28 and 29. No run used two computers. vt's own seconds come from the computer's clock, which ran about 9% ahead of the ledger's block time in a measurement of 150 seconds on 2026-12-27 (`proofs/tests/clock.txt`).
- A recovery needs no waiting time and no say of the old key 4.
- The program cannot tell a new key from an old one: the client makes a new key each time.
- Key files are encrypted with a passphrase: scrypt (N 2^17, r 8, p 1) makes one key for each key folder, and AES-256-GCM seals each file with its own salt and nonce. A copied key file can still be attacked by guessing the passphrase, so the passphrase must be long.
- The encryption protects a copied folder. In a folder someone else can write to, vt reads a plain key file only if it was there, unchanged, when vt first listed the folder, and an encrypted one only if it opens with the folder's key under its own name, so a key file put there later is refused. A file put there before that first run is on the list, and an older copy of a key file, or of `folder.salt` from before the list, put back in its place is not caught.
- Someone who deletes `folder.salt`, `folder.keys` and every encrypted key file of a folder makes the next run of vt a first run: it makes a new `folder.salt` and lists the plain key files it then finds, and it asks the passphrase a second time only at a terminal.
- After the first run of this vt, a key folder's `folder.salt` begins with `VTF2`, and a vt built before that change refuses it.
- vt refuses a symbolic link in the place of a key file it writes again, of a file it keeps or of the record it writes beside a key.
- The copied `solana-winternitz` writes a key file record through `<name>.tmp` and opens `<name>.lock`, and a link someone else puts at either name is followed.
- The join file that person 2 gives person 1 holds the link key unencrypted.
- Key files made before the encryption stay as they are until they are written again: an old seed stays plain, a chain, Winternitz or XMSS file is encrypted at its next write, and vt says that each plain file it reads is not encrypted.
- The passphrase, the folder keys, the file keys, the AES round keys and the opened Winternitz and XMSS records are wiped after use, but the seeds and chain values a key file opens to, the GHASH key of AES-GCM, the working memory of scrypt and the state of HKDF are not, and a passphrase longer than 1,024 bytes typed at a terminal can leave parts of itself in memory that was freed while it was typed.
- A chain has 1,000 values, one for each moment, and renewing it is not built.
- An account keeps the rent of the largest key it ever showed, 855,244,800 lamports after a MAYO-2 key, so the 10 accounts of a tunnel of two people can hold up to 8,552,448,000 lamports of rent, or 6,845,744,640 when key 4 and the recovery account hold Winternitz keys.
- The demo program is a demo: as the only person of a tunnel it lets anyone take up to 2,000,000 lamports at each round that opens it.
- A Winternitz key signs once: a transaction of the tunnel that lands before its signed one kills that signature, and a spent recovery account cannot be replaced. Vector's table of verifiers at the vendored commit does not list `vector-winternitz`.
- `cargo audit` lists 3 vulnerabilities in `Cargo.lock`: `pqcrypto-falcon` 0.4.1, `curve25519-dalek` 4.1.3 and `crypto-bigint` 0.5.5. In the ten lock files of `vendor/blueshift/` it lists 2 to 8 each: those three, `fips204` 0.4.6, `serde_json` 1.0.154 and, in `solana-winternitz`, `serde_json` 1.0.151. None of them is inside an on-chain program (`proofs/tests/`).
- Edgenet can be reset, as it was on 2026-12-23.

## Repository

```text
verifier/          the tunnel verifier program
sdk/               the rules the program and the client share
client/            the vt command
program-key/       the verifier for accounts whose key is an on-chain program
reader/            what a program that is a person reads of a transaction
demo-limit/        a demo program that is a person, a spending limit
quicknet/          the drand quicknet checker: it checks a round's BLS12-381 signature on chain
vendor/blueshift/  Blueshift's Vector and verifier repos at fixed commits
proofs/            the logs of the builds, the tests and the runs on Edgenet
```

The repos in `vendor/blueshift/` are `vector` (07d7ca37), `vector-mldsa44` (e9b8862c), `vector-falcon512` (57eda6bd), `vector-xmss` (287921dc), `vector-mayo2` (f1196bcf), `vector-winternitz` (a657c9aa), `solana-winternitz` (9f55ff19), which the client signs its Winternitz keys with, and, used only to run Vector's own tests, `vector-ed25519` (b1e9bebb), `vector-eip191` (51fb834d) and `vector-secp256k1` (456c43ad). The client signs its XMSS keys with Blueshift's `solana-xmss` 0.1.0 from crates.io, which is built on `solana-winternitz`.

Compared with those commits, only what follows from our own program addresses differs: the addresses, the verifiers' dependency on the vendored Vector crates, the bundled program files, the test fixtures, three values in one test and the formatting of one test file, and, in vector-winternitz, three dependency lines and its lock file, four places of one test, its address and its fixture. In `solana-winternitz`, which the client signs with, only the sealing of its key file record differs, in `src/signer.rs` and `src/lib.rs`. Blueshift's own test suites of Vector, of the four verifiers, of vector-winternitz and of `solana-winternitz` pass on our builds: 111, 29, 19, 19, 19, 17 and 14 tests, and the 2 doc tests of `solana-winternitz`. Their code and their tests were a pleasure to build on: thanks to Dean and the Blueshift team.

## Programs on Edgenet

Vector and its verifiers are our own builds of Blueshift's public MIT source, deployed under our own addresses. The tunnel verifier of the runs of 2026-12-25 is `AQQAXqyooJ3UCJtPsgKSjqvownXcFFdPKeBj8Uqfj45N`. The addresses, sizes, deploy slots and SHA-256 of the eight programs are in `proofs/builds/`, and the demo program also stands at a second address (`proofs/program-person/tunnel-c-second-address.txt`). What Edgenet held on 2026-12-25 is byte for byte what the build lines below gave on 2026-12-24 and 2026-12-26. In this repository the first line builds the tunnel verifier of the moments in three steps, and that docker build has not been run.

This repository's tunnel verifier is `BEqgJeKzDWFYsSXPAr1sfbvdLbxDGrx2o5SUyC3R5C5o` and its Winternitz verifier `Gn4tCVvjL8iCXU7dF8xVeTnxqis6LbSZdFEF7rHKXY6V`, both built with cargo-build-sbf 4.5.0 and not in docker: 78,088 bytes with SHA-256 63d6bc800cdcbb3f2a3486032e1ec2af3dd492f808d08629e2e65ec30a97dfdc, and 13,352 bytes with SHA-256 c0e49f3ba65698254f622e3bfb5dcf23af2a1f44ff5f8d2d5c887685af9113f7. Edgenet holds both byte for byte.

## Build and test

The eight programs are built with [`solana-verify`](https://github.com/solana-foundation/solana-verifiable-build) 0.6.1, in docker, so the bytes do not depend on the folder the repository sits in. Run from the root of this repository:

```sh
solana-verify build "$PWD" --library-name vector_tunneling_verifier --arch v3
solana-verify build "$PWD" --library-name vector_tunneling_program_key --arch v3
solana-verify build "$PWD" --library-name vector_tunneling_demo_limit --arch v3
solana-verify build "$PWD" --workspace-path "$PWD/vendor/blueshift/vector" --library-name vector_program --arch v3
solana-verify build "$PWD" --workspace-path "$PWD/vendor/blueshift/vector-mldsa44" --library-name vector_mldsa44_program --arch v3
solana-verify build "$PWD" --workspace-path "$PWD/vendor/blueshift/vector-falcon512" --library-name vector_falcon512_program --arch v3
solana-verify build "$PWD" --workspace-path "$PWD/vendor/blueshift/vector-xmss" --library-name vector_xmss_program --arch v3
solana-verify build "$PWD" --workspace-path "$PWD/vendor/blueshift/vector-mayo2" --library-name vector_mayo2_program --arch v3
```

Each file lands in `target/deploy/` of its workspace. Docker leaves each `target` folder owned by root, so give `cargo test` a folder of its own with `CARGO_TARGET_DIR`.

This repository's tunnel verifier and the Winternitz verifier were built with cargo-build-sbf 4.5.0, not in docker:

```sh
cargo-build-sbf --manifest-path verifier/Cargo.toml --arch v3
(cd vendor/blueshift/vector-winternitz && cargo-build-sbf --manifest-path program/Cargo.toml --arch v3 --sbf-out-dir target/deploy)
```

The bytes of the Winternitz verifier depend on the folder the repository sits in: one clean copy gave the deployed bytes in its own folder and seen at the folder where the deployed file was built, and a file of the same size with other bytes seen at a third folder (`proofs/builds/build-this-branch.txt`). The folder changes cargo's hash of `vector-interface`, which vector-winternitz takes from outside its own workspace, and the hash in the program's own symbol names. In all three folders the program's first three functions stand in the order of those names, and the rest is the same code, with 7 call offsets that follow that order (`proofs/builds/winternitz-folder.txt`).

```sh
# the tests
cargo test --release --locked --workspace
(cd vendor/blueshift/vector && cargo test --release --locked --workspace)   # the same in vector-mldsa44, vector-falcon512, vector-xmss, vector-mayo2 and vector-winternitz

# the three live refusal tests, against Edgenet, only when asked, each alone with its name at the end
cargo test --release -p vector-tunneling-client --test live_tunnel -- --ignored --test-threads 1
```

## The `vt` command

`vt` needs `VT_PAYER`, a Solana keypair file that pays the fees, and `VT_HOME`, a folder of keys. Every key file is encrypted and readable by its owner only: a seed file is created once and never replaced, and a chain, Winternitz or XMSS file is written again as it is used. At a terminal vt asks for the passphrase wtihout showing it, once for all the folders of the command; with no terminal it reads the first line of the file `VT_PASSPHRASE_FILE` names, which only its owner can read and which lies outside every key folder. A folder whose key signs a withdrawal needs a `policy.json` such as `{"version": 1, "maxLamports": 5000000, "recipients": ["<address>"]}`. Before key 4 signs a manual or a finish, vt shows the amount and the receiver and goes on only when the receiver's first 8 characters are typed back.

```sh
vt account create --scheme <mldsa44 | falcon512 | mayo2 | xmss>
vt account fund <lamports> --scheme <scheme>
vt address --scheme <scheme>
vt withdraw <lamports> --scheme <scheme> [--cosign <scheme>]                    # the co-signer's keys in VT_COSIGNER_HOME

vt tunnel create --people <1 | 2> [--key4 winternitz] [--recovery winternitz]   # person 2 in VT_COSIGNER_HOME, key 4 in VT_KEY4_HOME, the recovery account in VT_RECOVERY_HOME
vt tunnel fund <lamports> --people <1 | 2>
vt tunnel moment <lamports> --people <1 | 2>                                    # waits for a round that opens the tunnel
vt tunnel finish <lamports> --people <1 | 2>                                    # key 4 runs the withdraw of a moment whose last step did not land
vt tunnel manual <lamports> --people <1 | 2> --person1 <scheme> [--person2 <scheme>]
vt tunnel recover --people <1 | 2> --person1 <scheme> [--person2 <scheme>]      # asks for the first 8 characters of the new key 4

# two people on two machines
vt tunnel join --people 2                                                       # person 2's machine: writes tunnel2.join for person 1
vt tunnel create --people 2 --with <tunnel2.join>                               # person 1's machine, which also holds key 4 and the recovery account
vt tunnel moment <lamports> --people 2 --as 2 --to <receiver>                   # person 2's machine
vt tunnel moment <lamports> --people 2 --as 1                                   # person 1's machine
vt tunnel manual <lamports> --people 2 --person2 <scheme> --as 2 --listen <port> --to <receiver>
vt tunnel manual <lamports> --people 2 --person1 <scheme> --as 1 --connect <host:port>
vt tunnel recover --people 2 --person1 <scheme> --as 1 --connect <host:port>    # prints the new key 4, then waits for its first 8 characters
vt tunnel recover --people 2 --person2 <scheme> --as 2 --listen <port> --to <new key 4>
```

## Licence

MIT, in `LICENSE`. `vendor/blueshift/` keeps Blueshift's MIT licences, and `client/src/prepare.rs` is a copy of part of Blueshift's Vector SDK under its licence.
