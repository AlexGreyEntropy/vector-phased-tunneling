# The builds

The programs of the runs of 2026-12-25: Vector and four verifiers, built from Blueshift's source in `vendor/blueshift/`, and the three programs of this repository. Each one was built with `solana-verify` 0.6.1, in docker, and what Edgenet holds at each address was dumped and compared with the build, byte for byte. The fee payer, a throwaway key, is shown as `<payer 1>` and the folder of the repository as `<repo>`.

| Program | Address on Edgenet | Bytes | SHA-256 of the file | Last deployed in slot |
|---|---|---:|---|---:|
| Vector | `4EZFbBSsPyybW7TBCrDQMXzCcqVLSeJNga9Tw2TTJsfi` | 39,608 | `ce010de91ede3485e05ce00bbbff18b37431837f2e1cc1859aa6c053bc87d36d` | 2,940 |
| ML-DSA-44 verifier | `2BEWmav38mpWhuP3sHR2ADsv1FXL34vs7iqbn34Caky4` | 281,240 | `4c16fa05105e28950309a2196e0a742950c9810687dea3c5d63fd31c4444d7c2` | 2,957 |
| Falcon-512 verifier | `45eGzTEFPMYP7FW44Td9CzUL5GRpsWnJD7gXt9JgcpYg` | 103,848 | `02e882074e3f38f4ea117fdd30c1f01e4a9a0a86a335ad0016199a1b0b679c18` | 202,667 |
| XMSS verifier | `CpCwrDnyi2kuLa1vdcPboiLUTbFEgb5hVci3WgbDYBau` | 13,768 | `e49c3362045e821ac80603cb446da9cf5a3e459be1d1080ab1ea971e39adb7cf` | 202,691 |
| MAYO-2 verifier | `H5H3UEvZwYGYvgTqiat9UvSQNn3Q69bB3bEdqVUGKh4b` | 267,608 | `939ef3fd6d739b86559e33a4a7404d4138882b5aa252075733a800100c523384` | 2,997 |
| Tunnel verifier | `AQQAXqyooJ3UCJtPsgKSjqvownXcFFdPKeBj8Uqfj45N` | 70,008 | `288b6b57c20bb461555571193b2cb60c389340e31b359dd22e17ed18709536f1` | 441,611 |
| Program key verifier | `7xm5Qb6CxSv2svYDA9hxmDvg7y8rW1JszMGkXvUvumQK` | 10,080 | `81e8b0677aa09cbe7377fada4f445822b1f5cccbed0ad4266163395334b725ee` | 714,738 |
| Demo program | `HVMUEVvZLqu1qrSvFLdjsaBuSUoJH4B7CwgnL99iSw3A` | 8,120 | `1dc5ca23e44cce44f41405072c3f52a0123e0505b538915085a64398f3f2dc8d` | 831,050 |
| Demo program, at a second address | `88f2fyRfDP477KKPjvSvog3YAvkqyLAonpkg7gUATLuB` | 8,120 | the same file | 995,861 |
| Tunnel verifier of the moments in three steps | `BEqgJeKzDWFYsSXPAr1sfbvdLbxDGrx2o5SUyC3R5C5o` | 78,088 | `63d6bc800cdcbb3f2a3486032e1ec2af3dd492f808d08629e2e65ec30a97dfdc` | 1,402,183 |
| Winternitz verifier | `Gn4tCVvjL8iCXU7dF8xVeTnxqis6LbSZdFEF7rHKXY6V` | 13,352 | `c0e49f3ba65698254f622e3bfb5dcf23af2a1f44ff5f8d2d5c887685af9113f7` | 1,506,887 |

These two were built with cargo-build-sbf 4.5.0, not in docker, on 2026-12-26, and each deploy log ends with the dump of the program and `EQUAL byte for byte`.

`programs-on-edgenet.txt` holds the dump of the first eight, of 2026-12-25, and ends with `-- 8 of 8 programs equal, 2026-12-25T15:42:27Z`. The demo's second address was added the same day so that both persons of one tunnel can be programs, and its dump is in `../program-person/tunnel-c-second-address.txt`.

The builds of Vector and the four verifiers are of 2026-12-24. The three programs of this repository and the three other verifiers that Vector's own tests load (`ed25519`, `eip191`, `secp256k1`) were built on 2026-12-26. The last line of `build-vector_tunneling_verifier.txt`:

```
== vector_tunneling_verifier sha256 288b6b57c20bb461555571193b2cb60c389340e31b359dd22e17ed18709536f1 bytes 70008 verify_hash c43bd6cc5f657886de3b15578f34f38eb9b9867dc50b72f71220fa4197ed5f3d
```

To check a program yourself, build it with its line from the main README and compare the file with what Edgenet holds:

```sh
solana program dump AQQAXqyooJ3UCJtPsgKSjqvownXcFFdPKeBj8Uqfj45N tunnel.so -u https://edgenet.solana.com
sha256sum tunnel.so target/deploy/vector_tunneling_verifier.so
```

The build logs do not print the version of `solana-verify`, so `solana-verify-version.txt` holds what the tool printed on 2026-12-25. The docker image the build picks for `solana = "4.3.0"` holds cargo-build-sbf 4.3.0, platform-tools v1.57 and rustc 1.95.0 (`image-tools.txt`).

```text
build-vector_program.txt
and the four build-vector_<scheme>_program.txt   Vector and the four verifiers, each with the hashes of its file
build-vector_tunneling_verifier.txt,
build-vector_tunneling_program_key.txt,
build-vector_tunneling_demo_limit.txt            the three programs of this repository
build-vector_ed25519_program.txt,
build-vector_eip191_program.txt,
build-vector_secp256k1_program.txt               the three other verifiers that Vector's own tests load
programs-on-edgenet.txt                          what Edgenet answers for each of the eight addresses, each program dumped and hashed
image-tools.txt                                  the docker image the build picks, its fixed folder and its build tools
solana-verify-version.txt                        what solana-verify --version prints
vt-run.txt                                       four commands run with a later vt, and their six transactions read back
deploy-stepped-verifier.txt,
deploy-winternitz-verifier.txt                   the deploys of this repository's two programs, each ending with the dump of the program
build-this-branch.txt                            this repository's two programs built again with cargo-build-sbf 4.5.0 from this tree, with the tool's version and the SHA-256 of each
winternitz-folder.txt                            why the Winternitz verifier's bytes follow the folder: the crate hash of each build target, the order of the first three functions and the 7 calls that differ
```

## What differs from Blueshift's commits

The repos in `vendor/blueshift/` and their commits are named in the main README. Compared with those commits:

1. Every program address is ours.
2. Each verifier depends on the Vector crates in `vendor/blueshift/vector` instead of crates.io (the same source, 0.2.0-rc.2), so it carries our Vector address. Only the three dependency lines and the lock file's source and checksum lines change. vector-winternitz's commit uses 0.2.0-rc.1, so its lock file also changes three versions and `solana-instructions-sysvar` 3.0.0 to 4.0.0, and four places of its test change with them.
3. The program files bundled for tests (`vector/crates/testing/vector.so`, `vector/tests/verifiers/*.so`) are our builds. All seven have the SHA-256 of a build log of this folder.
4. The test fixtures were written again by the repos' own writers, since they hold values computed from the addresses. The ML-DSA-44 and Falcon-512 writers make a new random test key each run.
5. In `vector-mldsa44/program/tests/verify.rs`, three values computed from the address (an address, its bump, a digest) are the ones the test's own functions give.
6. One test file, `vector/tests/keys.rs`, is formatted by `rustfmt` after the longer addresses.
7. In `solana-winternitz`, which the client signs with, the sealing of its key file record is added in `src/signer.rs` and `src/lib.rs`.

## A run with a later `vt`

The `vt` of the runs in the four foldders of 2026-12-25 was built before two later changes: the way the chain file is written, and `fips204` 0.5.2 in place of 0.4.6, with which the lock file took `sha3` 0.10.9 in place of 0.10.8.

On 2026-12-26 four commands were run on Edgenet with a `vt` built after both (`vt-run.txt`): three withdraws, signed with an ML-DSA-44, a Falcon-512 and a MAYO-2 key, of 2,775, 1,021 and 594 bytes, and one moment of the tunnel of two people, 3,188 bytes, 2.2 seconds from the round to finalized. All 6 transactions were read back from Edgenet with no error.

That `vt` was buillt before one more change, to how the client finds the key an account holds when two files keep a key of the same number.

On 2026-12-26 three `cargo` commands gave three different `vt` files from one tree, since `cargo` builds the dependencies differently for each: `cargo build --release --locked -p vector-tunneling-client --bin vt`, `cargo test --release --locked -p vector-tunneling-client -j 2 --test mayo_bound --no-run` and `cargo test --release --locked --workspace --no-fail-fast -j 2 --no-run`. The first line of `vt-run.txt` names the command of its `vt`.

The runs in `stepped/` and `winternitz/` were made on 2026-12-27 with the `vt` as it stood at the time of each run.

## Who can replace a program

All eleven programs are upgradeable, and Edgenet names one key as the authority of each, the fee payer shown as `<payer 1>`. Whoever holds that throwaway key can put another program at an address. Nothing here is audited, neither these programs nor, by Blueshift's own word, Vector 2.0.
