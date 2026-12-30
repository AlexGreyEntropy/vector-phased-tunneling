# The compute units a V2 transaction gets

Two V2 transactions in the layout of `client/src/v2.rs`, one that asks for 1,400,000 compute units and one that asks for 2,000,000, each with one instruction to Vector with no account and no data, paid and signed by payer 2. On 2026-12-29 at 14:19:56 UTC both were sent to Edgenet and landed, in slots 2,700,563 and 2,700,579, as version 2 transactions that failed at once with `InvalidInstructionData` after 45 compute units, for a fee of 5,000 lamports each. Read back by their ids, they hold the compute units they asked for, 1,400,000 and 2,000,000 (`compute.txt`).

Edgenet gives back no log linnes of these two transactions, so the same two were then simulated by Edgenet, with a signature of 64 zero bytes, signature checks off and a recent blockhash put in by Edgenet. Both log `consumed 45 of 1400000 compute units`: the one that asks for 2,000,000 lands, but its program gets 1,400,000, what `vt` asks for.

```text
compute.txt   the two transactions sent and read back, the same two simulated, and both read back again
```

## Where this probe stops

- The transactions were built, sent, read back and simulated by a tool that is not in this repository.
- Both sttopped after 45 compute units, so neither ran into a limit, and the landed ones give back no log lines: the 1,400,000 a program gets is read from the simulation.
