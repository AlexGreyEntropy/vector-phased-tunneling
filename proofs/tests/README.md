# Tests

Nothing in this folder lands a transaction on Edgenet: the test suite of this repository, five break runs that show how much that suite notices, the test suites that come with Vector, with its four verifiers, with Blueshift's Winternitz verifier and with Blueshift's `solana-winternitz`, a lint run, the advisory scans, two measurements and Edgenet's answers to two transactions it only simulated. `cargo audit` read its list of 1,691 advisories from a local folder without fetching, for `Cargo.lock` and for the ten lock files of `vendor/blueshift/`. Local folders are shown as `<target>`, `<advisory list>` and `<a folder in RAM>`.

| What | Result | Log |
|---|---|---|
| The test suite of this repository | 276 tests passed, 0 failed, 4 ignored | `suite.txt` |
| 131 faults put into the code on purpose, one at a time, before the key files were encrypted | 123 of 131 caught by a test | `break-run.txt` |
| 62 faults put into the encryption of the key files, the policy, the typed questions and the checks of `vt`, one at a time | 56 of 62 caught by a test, 5 the compiler refuses, 1 in a branch no call reaches | `break-run-encryption.txt` |
| 10 faults put into the list of plain key files, one at a time | 9 of 10 caught by a test | `break-run-key-list.txt` |
| The one fault the tests missed, again after a test was added for it, and 4 faults put into how `vt` writes the files of a key folder | 5 of 5 caught by a test | `break-run-key-list.txt` |
| 1 fault put into how `vt` writes the record beside a key | 1 of 1 caught by a test | `break-run-key-list.txt` |
| Blueshift's own test suite of Vector, on our build | 111 passed, 0 failed, 2 ignored | `vector.txt` |
| The test suites of the four verifiers, on our builds | 29, 19, 19 and 19 passed, 0 failed | `vector-mldsa44.txt`, `vector-falcon512.txt`, `vector-xmss.txt`, `vector-mayo2.txt` |
| The test suite of Blueshift's Winternitz verifier, on our build | 17 passed, 0 failed | `vector-winternitz.txt` |
| Blueshift's own tests of `solana-winternitz`, on the copy in `vendor/blueshift/` | 14 passed, 0 failed, 2 ignored, and 2 doc tests passed | `solana-winternitz.txt` |
| `cargo clippy` over the workspace | 0 errors, 25 warnings | `clippy.txt` |
| `cargo audit` over `Cargo.lock` and the ten lock files in `vendor/blueshift/` | 3 vulnerabilities in `Cargo.lock`, 2 to 8 in each of the ten | `cargo-audit.txt` |

```text
suite.txt                           the whole suite: the program files the tests load with their SHA-256, then every test by name and each result line
break-run.txt                       the 131 faults, group by group, each with the tests that caught it
break-run-encryption.txt            the 62 faults of the encryption, group by group, with every start of the run and every group run again
break-run-key-list.txt              the 10 faults of the list of plain key files, then the one missed again with 4 faults of how vt writes the files of a key folder, then 1 fault of how vt writes the record beside a key, each with the tests that caught it
checks-2026-12-25.txt               the 191 changes made on purpose to the code of 2026-12-25, each with the tests that caught it
vector.txt                          the test suite of vendor/blueshift/vector, in the same form
vector-mldsa44.txt, vector-falcon512.txt,
vector-xmss.txt, vector-mayo2.txt   the test suite of each verifier
vector-winternitz.txt               the test suite of vendor/blueshift/vector-winternitz
solana-winternitz.txt               Blueshift's own tests of vendor/blueshift/solana-winternitz
clippy.txt                          cargo clippy over the workspace
cargo-audit.txt                     cargo audit over Cargo.lock and over the ten lock files in vendor/blueshift/, and what the on-chain programs depend on
mayo2-bound.txt                     the two measuring tests, with what they print
clock.txt                           the computer's clocks beside Edgenet's block time, over 150 seconds
edgenet-size.txt                    what Edgenet answers when asked to simulate a V2 transaction of 8,192 bytes and one of 8,193
```

## The suite

`suite.txt` is one run of `cargo test --release --locked --workspace --no-fail-fast -j 2` on the whole repository. The tests load the built program files, so the log begins with the SHA-256 of each one.

| Test file | Tests |
|---|---:|
| `client/tests/sealed.rs`, the encrypted key files, the key folder's file and its list | 40 |
| `verifier/tests/steps.rs`, the steps of a moment and the other paths of the tunnel program | 39 |
| `client/tests/peer.rs`, two people on two machines | 25 |
| `client/tests/winternitz.rs`, Winternitz keys for key 4 and the recovery account | 19 |
| `verifier/tests/tunnel.rs`, the rules of the tunnel | 17 |
| `client/src/main.rs`, the files `vt` keeps, its usage line and how it reads a Winternitz key that signed | 14 |
| `client/tests/hidden.rs`, the key store of the client | 13 |
| `client/tests/terminal.rs`, `vt` at a terminal: the passphrase, the questions and the policy | 13 |
| `reader/tests/pays.rs`, what the reader tells a program | 13 |
| `sdk/tests/steps.rs`, the rules the program and the client share | 11 |
| `quicknet/src/tests.rs`, the drand quicknet checker | 10 |
| `client/tests/chain.rs`, the secret chains and the drand rounds | 10 |
| `client/tests/stepped.rs`, a moment in three steps in the client | 9 |
| `program-key/tests/approved.rs`, the program key verifier | 8 |
| `client/tests/passphrase.rs`, the passphrase file | 6 |
| `client/tests/policy.rs`, the policy of a key folder | 6 |
| `client/tests/schemes.rs`, an account of each scheme | 5 |
| `client/tests/at_once.rs`, two processes at once on one key folder | 4 |
| `client/tests/pairs.rs`, every pair of two schemes | 4 |
| `client/tests/v2_golden.rs`, the V2 encoder | 4 |
| `client/tests/mayo_bound.rs`, the compute of a MAYO-2 check | 2 |
| `client/tests/moves.rs`, keys that stay off the ledger | 2 |
| `client/src/ask.rs`, the room of a typed passphrase | 1 |
| `sdk/src/lib.rs`, the address of the tunnel verifier | 1 |

Four tests are ignored: the three live tests of `client/tests/live_tunnel.rs` and `the_child` of `client/tests/at_once.rs`, which runs only as a process that the other tests of that file start. The live tests run only when asked, against Edgenet, and their log is `../stepped/live-tests.txt`. The third, on an account of the demo program, ran alone on 2026-12-27 from 15:35:16 to 15:38:05 UTC: it sent no transaction, and Edgenet's simulation gave the five answers it expects (`../stepped/live-program-account.txt`). All three need `VT_PAYER`. The two on a tunnel of two people also need the four key folders of that tunnel: `VT_HOME`, `VT_COSIGNER_HOME`, `VT_KEY4_HOME` and `VT_RECOVERY_HOME`.

## The break run before the encryption

A suite that passes says little if it would also pass with a rule taken out. It is like a smoke alarm: to know that it works, you hold smoke under it. So 131 faults were put into the code on purpose, one at a time: a check left out, a limit moved by one, a value taken from the wrong place. After each fault the tests of that part ran, and the fault counts as caught only if a test then failed. For a faault in the on-chain program the program was built again with the fault before the tests ran. Every file was put back after every fault, and the log says so for each group.

| Part | Faults | Caught |
|---|---:|---:|
| The tunnel program: `verifier/src/lib.rs` | 46 | 46 |
| Who signs, read by the program: `verifier/src/signers.rs` | 7 | 6 |
| The rules the program and the client share: `sdk/src/lib.rs` | 14 | 13 |
| What the client writes at each step: `sdk/src/client.rs` | 7 | 7 |
| The moment in the client: `client/src/moment.rs` | 17 | 17 |
| The key store: `client/src/store.rs` | 14 | 14 |
| Who signs, in the client: `client/src/party.rs` | 15 | 15 |
| Two machines: `client/src/peer.rs` | 3 | 3 |
| The `vt` command: `client/src/main.rs` | 8 | 2 |
| All | 131 | 123 |

The faults the tests did not catch:

- `S01` takes the address out of the check that the tunnel signs alone (`verifier/src/signers.rs:41-43`). No transaction can tell the two apart: the only list of signers comes from `listed` (`verifier/src/lib.rs:94`), which refuses a transaction in which the tunnel does not sign (`signers.rs:115` and `:127-130`), and the only call of the check asks about the tunnel (`lib.rs:416`).
- `K11` lets a tunnel have a span of 0 slots (`sdk/src/lib.rs:142`). The next condition, `late < span` with `late` a number that cannot be below 0 (`:143`), refuses a span of 0 all the same.
- `N01`, `N03`, `N04`, `N06`, `N07` and `N08` sit in funcitons of `client/src/main.rs` that need a connection to the ledger: `expiry` (`:248`), `waiting` (`:1432`), `transact` (`:1236`), `manual` (`:2267`), `recover` (`:2430`) and `lead` (`:1574`). No offline test reaches them.

The faults were run on 2026-12-27 on the tree as it stood then, and the log's first line names the five files that had changed since the last commit.

The code of the reader, the program key verifier, the demo program and `sdk/src/program.rs` is that of 2026-12-25: only comments and empty lines have changed since. `checks-2026-12-25.txt`, the log of that day, holds 64 changes made to those four files, each caught, and they were not broken again. The test files of the reader and the program key verifier have changed since only in comments and empty lines.

## The break run of the encryption

The code that encrypts the key files and the checks that came with it were broken the same way, with 62 faults, one at a time, on 2026-12-27 between 20:01 and 23:29 UTC. The tests of a group ran in stages, and a later stage ran only when the earlier one caught nothing. A fault counts as caught only if tests ran and one of them failed. A fault the compiler refused is not counted.

| Part | Faults | Caught |
|---|---:|---:|
| The encrypted files and the folder file: `client/src/sealed.rs` | 14 | 14 |
| The policy of a key folder: `client/src/policy.rs` | 5 | 5 |
| The typed passphrase and the questions: `client/src/ask.rs` | 9 | 9 |
| The key files of the five kinds: `client/src/party.rs` | 4 | 3 |
| The chain file: `client/src/chain.rs` | 3 | 3 |
| The record of a Winternitz or XMSS key file: `vendor/blueshift/solana-winternitz/src/signer.rs` | 3 | 3 |
| The `vt` command: `client/src/main.rs` | 24 | 19 |
| All | 62 | 56 |

The faults the tests did not catch:

- `K02` makes a new Winternitz key file plain in `party::winternitz` (`client/src/party.rs:169`). That function makes a file only when it is called with `creating`, and its three calls pass `false` (`client/src/store.rs:126-130`, `:269` and `:319`).
- `M19`, `M20`, `M21`, `M22` and `M23` take a check out of `client/src/main.rs`. The compiler refused each one, so no test ran on it, and the log holds the error.

The log holds every start of the run: a first start that stopped for want of room in the folder in RAM, a second that ran every test of a group at once, and the run in stages. After the groups it holds `L01` again, whose first text could not be built, the group of `party.rs` and two faults of `main.rs` again after two lint fixes, and the groups of `ask.rs` and `main.rs` again from 23:06 to 23:29 UTC, after the typed passphrase got its room and the proof of the check could be made only by the check. The table gives the last run of each fault. Each file was put back after every fault, and was not changed after the last run of its group.

## The break runs of the list

The list of plain key files was broken the same way, with 10 faults, one at a time, on 2026-12-28 between 03:18 and 04:13 UTC, with two test threads at a time. The tests caught 9. The one they missed, `B08`, wrote `folder.keys` in place instead of beside it: no test looked at how that file is written.

A test was then addeed that leaves a broken link at the place of `folder.keys`, and `B08` was run again with 4 faults of how `vt` writes the files of a key folder, on 2026-12-28 between 05:16 and 06:00 UTC: the tests caught all 5. `B11` and `B12` open the new list file and the new chain file even when a file or a link stands at their name, and `B13` and `B14` write through a link that stands in the place of a key file written again and of a file `vt` keeps.

A test was then added that plants a link in the place of the record that `vt` writes beside a key, and `B15`, which writes that record through such a link, was run on 2026-12-28 between 11:34 and 11:46 UTC: the tests caught it.

| Part | Faults | Caught |
|---|---:|---:|
| The list of plain key files: `client/src/sealed.rs` | 10 | 9 |
| `B08` again, the new list file and a key file written again: `client/src/sealed.rs` | 3 | 3 |
| The new chain file: `client/src/chain.rs` | 1 | 1 |
| A file `vt` keeps: `client/src/main.rs` | 1 | 1 |
| The record beside a key: `client/src/store.rs` | 1 | 1 |

## The lints, the advisories and the measurement

`clippy.txt` is the run of 2026-12-29 on this tree: no error and 25 warnings, 22 in test files, 2 in `vt` and 1 in the tunnel verifier, an `&` that is not needed (`verifier/src/lib.rs:122`).

`cargo audit` lists 3 vulnerabilities in `Cargo.lock`: `crypto-bigint` 0.5.5, `curve25519-dalek` 4.1.3 and `pqcrypto-falcon` 0.4.1, which has no fixed version. In the ten lock files of `vendor/blueshift/` it lists those of `crypto-bigint` 0.5.5 and `curve25519-dalek` 4.1.3 in each, of `fips204` 0.4.6 in `vector` and `vector-mldsa44`, of `pqcrypto-falcon` 0.4.1 in `vector` and `vector-falcon512`, of `serde_json` 1.0.154 in `vector`, and three of `serde_json` 1.0.151 in `solana-winternitz`: 8 in `vector`, 5 in `solana-winternitz`, 4 in `vector-mldsa44`, 3 in `vector-falcon512` and 2 in each of the other six. None of these is inside an on-chain program: `cargo tree -e normal` of the three programs of this repository and of the six vendored programs names none of them (`cargo-audit.txt`). `solana-winternitz` is no program here: the client signs with it (`Cargo.toml`, `[patch.crates-io]`), and its `serde_json` is a dependency of its own tests only. The same scans also warn of unmaintained crates and yanked versions: 7 and 3 in `Cargo.lock`.

`mayo2-bound.txt` is the output of the two tests of `client/tests/mayo_bound.rs` on the tree of 2026-12-27. They measured the compute of one MAYO-2 check on 30 random keys with 5 signatures each: one constant, 211,033 units, and a part the signature asks for, at most 233,275. By that formula one MAYO-2 check that passes takes at most 444,308 units, and one that is refused up to 444,327.

The first and the second step of a moment, each with one MAYO-2 key and the round's proof, measured 691,367 to 704,388 units, and with the most their signatures can ask for they stay at 716,169 and 715,986 of 1,400,000. A manual transaction with three MAYO-2 keys measured 1,299,118 to 1,306,514 units, and with the most its signatures can ask for it stays at 1,351,105 of 1,400,000. This is measured, not proven for every key and signature.

## What a passing test does not say

- The 131 faults, the 62, the 10, the 5 and the 1 are lists made by hand. They show that the tests notice these faults, not every fault that could be made.
- Vector's suite has 113 tests: 111 pass and 2 are ignored, one that writes its test vectors again and one code example. Its test crate, `vendor/blueshift/vector/tests`, holds 97 of them.
- A test that passes offline is not a transaction that landed. What landed on Edgenet is in the other folders.
- If `vt` is killed after it makes the new chain file and before it puts it in place, a file named `chain<people>.next<number>` stays in the key folder. It is readable by its owner only, like the chain file, and it is empty or holds the chain's seed. `client/tests/at_once.rs` kills a process 300 times while it takes chain values and checks what each kill left. The same can leave `folder.keys.next<number>` or `folder.salt.next<number>` while `vt` writes a folder's list or marks its folder file, and a later run of `vt` whose process has the same number refuses to write until that file is removed.
