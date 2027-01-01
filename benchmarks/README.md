# Benchmark

33 small contracts, each in two versions: one with a planted bug and one with it
fixed. Every bug is real: an attack test breaks the vulnerable version and fails on
the fixed one.

**Results: [RESULTS.md](RESULTS.md)**, including what the scanner misses and its false
alarms.

```bash
cd benchmarks && cargo test     # prove the bugs: run every attack on both versions
scripts/benchmark.py            # score the scanner, from the repository root
```

CI runs both, and fails if `RESULTS.md` no longer matches what the scanner does.

## How it works

Each case is a directory in `cases/`:

| file | what it is |
|------|------------|
| `vulnerable.rs` | the contract with the bug |
| `fixed.rs` | the same contract with only the fix added |
| `attack.rs` | the attack, run unchanged against both |

`attack.rs` first makes a normal call that must work, so a "fixed" contract that
rejects everything does not pass. Where a bug is about authorization, only the
attacker signs; nothing is mocked for the victim.

`cases.toml` says which rule should report each bug, and in which function.

## How it is scored

- **Caught**: the expected rule fires in the expected function of `vulnerable.rs`.
- **Missed**: it does not.
- **No rule**: no rule covers this kind of bug. These count as not caught.
- **False alarm**: any other finding, in either version. The same alarm in both
  versions of a contract counts once.

Each file is scanned on its own, without a `Cargo.toml`. The scanner then cannot know
whether overflow checks are on, so SSDK003 reports more than it would in a project that
sets `overflow-checks = true`.

## Read the numbers with care

- The cases and the rules were written by the same author. This shows what the scanner
  does on these bugs, not how often it finds bugs in real code. For that, see
  [the real-world evaluation](../docs/real-world-evaluation.md).
- Five cases (`transfer_recipient_signs`, `pause_any_caller`, `init_twice`,
  `sweep_no_auth`, `deposit_negative`) describe bugs that rules were written for, so
  catching them is expected.
- The expected rules were chosen before the scanner was first run on the cases. That
  first run caught 20 of 33. One expected function was wrong (`deposit` instead of
  `write` in `balance_in_temporary_storage`) and was corrected. Three more are caught
  since the scanner learned the method names of `soroban-sdk` 30, a gap this benchmark
  found.
- These rules have no case yet: SSDK007, SSDK009, SSDK013, SSDK014, SSDK020, SSDK021 and
  SSDK022.

## Adding a case

1. Create `cases/<name>/` with the three files. Make the fix the only difference.
2. Add `<name>` to `src/cases.rs` and describe it in `cases.toml`. Choose the expected
   rule before you run the scanner.
3. Run `cargo test` in `benchmarks/`, then `scripts/benchmark.py --write`.

Cases the scanner misses are as welcome as those it catches.
