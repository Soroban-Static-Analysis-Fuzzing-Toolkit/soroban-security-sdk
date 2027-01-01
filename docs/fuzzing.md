# Fuzzing

Scanning answers *"does this code look wrong?"*. Fuzzing answers *"can I actually
break it?"*. For that, use
[Soroban-Fuzzer](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer):
it deploys the real contract in the Soroban test environment and runs generated calls
against it.

`soroban-sec-fuzz`, the crate in this repository, is **deprecated since 0.3.0 and will
be removed in the next release**. It never touched a real contract: you had to write
that connection yourself.

## Moving from `soroban-sec-fuzz`

Add Soroban-Fuzzer from its repository:

```toml
[dev-dependencies]
soroban-fuzzer = { git = "https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer", rev = "81aef2a9a0d4864e6e32452505e7b9c4993a95c9" }
```

Use the `git` form. The `soroban-fuzzer` crate on crates.io is a different project by
another author.

It needs Rust 1.91 or later; this repository needs 1.88.

| `soroban-sec-fuzz` | Soroban-Fuzzer |
|--------------------|----------------|
| `SystemUnderTest` | `Target` |
| `SystemUnderTest::Call` | `Target::Action` |
| `execute` returning `Err` for a rejected call | `execute` returning `rt.call(..).into_step()` |
| `reset` | not needed; `setup` deploys a fresh contract for each case |
| `describe` | `Target::describe` |
| `invariant(name, closure)` | `FnInvariant::new(name, closure)`, returned from `Target::invariants` |
| `sequence(call, max)` | `Target::actions`, with `FuzzConfig::max_actions` |
| `FuzzConfig::new(cases, max_calls)` | `FuzzConfig { cases, max_actions, .. }` |
| `fuzz(..).assert_ok()` | `check(target, config)` |
| `Violation` | `FailureReport` |

Two things are new. You describe the expected state in `init_state` and `next_state`,
so invariants can compare the contract with it. And no address is authorized unless
you ask for it, which is how a missing `require_auth` is caught.

The Soroban-Fuzzer README has a complete token example.

## Invariants worth declaring

- **Value conservation**: `sum(balances) == total_supply` after every call.
- **No unauthorized balance change**: a transfer that `from` did not authorize leaves
  both balances unchanged.
- **Monotonic nonce**: a counter only ever increases.
- **Bounds**: no account can hold more than `MAX_SUPPLY`.
