# soroban-security-sdk

[![CI](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk/actions/workflows/ci.yml)
[![Real-world evaluation](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk/actions/workflows/real-world.yml/badge.svg)](docs/real-world-evaluation.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**soroban-sec reads the Rust source of a [Soroban](https://developers.stellar.org/docs/build/smart-contracts/overview)
smart contract and points to security bugs, above all missing or wrong authorization.**

This `pause` function asks for a signature, but never checks that the signer is the admin:

```rust
pub fn pause(env: Env, caller: Address) {
    caller.require_auth();
    env.storage().instance().set(&DataKey::Paused, &true);
}
```

```console
$ soroban-sec benchmarks/cases/pause_any_caller/vulnerable.rs
soroban-sec: 1 finding(s): 1 critical

CRIT  SSDK033  vulnerable.rs:19:12 in `pause`
    `pause` writes `Paused`, but `caller` is never compared with a stored admin, owner or role (unverified-privileged-caller: access-control, confidence medium)
    note: The caller chooses `caller`, so a stranger can pass their own address and sign for it.
    help: Load the admin from storage and call `require_auth` on it, or compare the signer with it first.
```

Install it with Rust 1.88 or newer:

```bash
cargo install --locked --git https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk soroban-sec
```

## Find → Prove → Check the build

A warning is only a claim. Three tools take it from there:

| step | tool | what it does |
|------|------|--------------|
| **Find** | soroban-sec (this repository) | Scans the Rust source and names the function and the bug. |
| **Prove** | [Soroban-Fuzzer](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer) | Runs the contract with generated calls and shrinks a failure to the shortest call sequence that causes it. |
| **Check the build** | [Soroban-Static-Core](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Static-Core) | Inspects the compiled Wasm you are about to deploy. |

They are separate tools today: you write the fuzz target for a finding yourself. The
[findings file](docs/finding-format.md) is the first step towards connecting them.

## Other tools

Other scanners for Soroban exist, and running more than one is a good idea:

- [Scout](https://github.com/CoinFabrik/scout-audit) by CoinFabrik, which is listed in the
  [Stellar docs](https://developers.stellar.org/docs/tools/developer-tools/security-tools).
  It works inside the Rust compiler, so the project must compile first. It also has a VS Code
  extension.
- [Sanctifier](https://github.com/HyperSafeD/Sanctifier), which adds on-chain runtime guards
  and a web dashboard.
- [Soroban Security Scanner](https://github.com/StellarFoundry/soroban-security-scanner),
  a source scanner with a larger rule list than this one.

What this project focuses on:

- **Who signs, and for whom.** It follows addresses and amounts from each entrypoint into
  helper functions, to report a signature from the wrong person and not only a missing one.
- **Published misses.** [The benchmark](benchmarks/RESULTS.md) lists the bugs it does not
  catch and its false alarms, next to attack tests that prove each bug.
- **No build needed.** It reads source files, so the contract does not have to compile.

We have not run the other tools on our benchmark, so we make no claim about which one
finds more. A clean report from any of them does not replace an audit.

## Tested on real contracts

Every change is checked against three outside Soroban codebases at pinned
commits: Stellar's official examples, OpenZeppelin's Stellar contracts and the
Blend v2 lending protocol. OpenZeppelin and Blend publish audit reports
([OpenZeppelin](https://github.com/OpenZeppelin/stellar-contracts/tree/ddc327e/audits),
[Blend](https://github.com/blend-capital/blend-contracts-v2/tree/0bf9b74/audits));
the examples are sample code that Stellar describes as
[not tested or audited](https://github.com/stellar/soroban-examples/blob/03d42aa/README.md).
Together they hold over 500 entrypoints across about
120 contract crates.

| repository | findings |
|------------|---------:|
| [stellar/soroban-examples](https://github.com/stellar/soroban-examples) | 52 |
| [OpenZeppelin/stellar-contracts](https://github.com/OpenZeppelin/stellar-contracts) | 49 |
| [blend-capital/blend-contracts-v2](https://github.com/blend-capital/blend-contracts-v2) | 10 |

Each remaining finding has been triaged by hand.
[`docs/real-world-evaluation.md`](docs/real-world-evaluation.md) explains what
each one is, what earlier versions got wrong and how it was fixed. Run
`scripts/real-world-eval.sh` to reproduce the numbers.

## Layout

| crate | purpose |
|-------|---------|
| `crates/soroban-security-sdk` | The developer-facing library: detector trait, macros, contract model, budget estimator and the built-in rule catalogue. |
| `crates/soroban-sec` | The command-line front end (text / JSON / SARIF, rule catalogue, thresholds). |
| `crates/soroban-sec-fuzz` | Deprecated; use [Soroban-Fuzzer](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer). |

## Quick start

```rust
use soroban_security_sdk::prelude::*;

let project = Project::from_dir(".")?;
let report = analyze(&project, &AnalysisConfig::default());

println!("{}", report.summary());
for finding in &report.findings {
    println!("{} {} {}", finding.severity, finding.headline_location(), finding.message);
}
# Ok::<(), soroban_security_sdk::Error>(())
```

An [`AnalysisReport`] carries the findings, the findings that inline
suppressions silenced, non-fatal diagnostics (unparseable files, unknown rule
ids, unused suppressions) and the per-entrypoint budget estimates.

## Command line

Prebuilt binaries are on the
[releases page](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk/releases).

```bash
soroban-sec path/to/contract                       # human-readable report
soroban-sec path/to/repo                           # every contract crate, one by one
soroban-sec path/to/contract --wasm contract.wasm  # include the compiled code
soroban-sec path/to/contract --format sarif -o out.sarif
soroban-sec path/to/contract --format findings -o findings.json  # for other tools
soroban-sec path/to/contract --fail-on high        # non-zero exit for CI
soroban-sec --list-rules                       # human-readable catalogue
soroban-sec --list-rules --format json         # machine-readable catalogue
soroban-sec --list-rules --format markdown      # the docs/rules.md source
soroban-sec --explain SSDK001
```

Pointed at a directory, the scanner analyses each Cargo package on its own, so
independent contracts in one repository never share a model. Crates that do not
depend on `soroban-sdk`, and `fuzz`/`tests`/`benches` packages, are skipped and
listed as diagnostics. Test code is excluded, whether inline `#[cfg(test)]`
items, `#[cfg(test)] mod test;` files or `tests/` directories; pass
`--include-tests` to analyse it too.

Adopting the scanner on an existing contract? Record the findings you already
accept as a baseline, then fail CI only on new ones:

```bash
soroban-sec path/to/contract --write-baseline .soroban-sec.baseline
soroban-sec path/to/contract --baseline .soroban-sec.baseline --fail-on high
```

The baseline is a plain-text list of finding fingerprints (one per line, `#`
comments allowed), so it merges cleanly in review.

`--format findings` writes a small, versioned JSON file that names the function,
its parameters and the part each one plays in the bug. It is meant for tools that
turn a finding into a test; see [`docs/finding-format.md`](docs/finding-format.md).

`--format sarif` emits SARIF 2.1.0, so a run can be uploaded straight to GitHub
code scanning and appear as annotations on the pull request:

```yaml
- run: soroban-sec . --format sarif -o soroban-sec.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: soroban-sec.sarif
```

## Rule catalogue

Each rule carries a severity, confidence and description; severity, confidence,
tags and references can be listed with `--explain RULE`, and the full generated
reference lives in [`docs/rules.md`](docs/rules.md).

| id | rule | category | default severity |
|----|------|----------|------------------|
| `SSDK001` | `missing-require-auth` | auth | high |
| `SSDK002` | `storage-tier-confusion` | storage | high |
| `SSDK003` | `unchecked-token-arithmetic` | arithmetic | high |
| `SSDK004` | `lossy-cast` | arithmetic | medium |
| `SSDK005` | `wrapping-arithmetic` | arithmetic | high |
| `SSDK006` | `unbounded-loop-over-storage` | resource-budget | high |
| `SSDK007` | `resource-budget-exceeded` | resource-budget | high |
| `SSDK008` | `temporary-storage-for-durable-data` | storage | high |
| `SSDK009` | `missing-ttl-extension` | storage | medium |
| `SSDK010` | `check-auth-without-verification` | access-control | critical |
| `SSDK011` | `predictable-randomness` | randomness | high |
| `SSDK012` | `unauthorized-upgrade` | upgradeability | critical |
| `SSDK013` | `panic-on-caller-input` | panic-safety | medium |
| `SSDK014` | `overflow-checks-disabled` | arithmetic | high |
| `SSDK020` | `wasm-storage-without-auth` | auth | high |
| `SSDK021` | `contract-oversized` | resource-budget | high |
| `SSDK022` | `wasm-start-function` | best-practice | medium |
| `SSDK023` | `unbounded-entry-growth` | storage | high |
| `SSDK024` | `unauthorized-deploy` | upgradeability | high |
| `SSDK027` | `wrong-address-authorized` | auth | critical |
| `SSDK030` | `reinitializable-contract` | access-control | critical |
| `SSDK033` | `unverified-privileged-caller` | access-control | critical |
| `SSDK034` | `unchecked-amount-sign` | arithmetic | high |
| `SSDK035` | `per-account-data-in-instance-storage` | storage | high |

Severity can be overridden per rule in `.soroban-sec.toml` without changing the
catalogue:

```toml
[rules.severity]
SSDK013 = "high"
```

## Suppressing a finding

Findings are sometimes deliberate. Rather than disabling a rule for the whole
project, acknowledge one in place:

```rust
// soroban-sec: ignore SSDK003 -- amount is bounded by MAX_SUPPLY above
let total = balance + amount;
```

A comment inside an item scopes to that item; `ignore-file` silences the whole
file. Suppressions that match nothing are reported as diagnostics so stale
ignores do not accumulate.

## Adding a detector

A rule is one file plus one line. The engine discovers detectors through the
[`inventory`](https://docs.rs/inventory) registry, so no central list needs to be
edited and a downstream crate can ship private rules without forking this one.

```rust
use soroban_security_sdk::prelude::*;

pub struct MyRule;

impl Detector for MyRule {
    const META: DetectorMeta = DetectorMeta::new(
        RuleId::new("SSDK100"),
        "my-rule",
        "One sentence describing what is wrong.",
    )
    .severity(Severity::Medium)
    .confidence(Confidence::High)
    .category(Category::BestPractice);

    fn detect<'a>(&self, ctx: &AnalysisContext<'a>, sink: &mut FindingSink<'a>) {
        for entrypoint in ctx.entrypoints() {
            sink.report("what was observed and why it matters")
                .primary(entrypoint.file, entrypoint.span)
                .in_function(entrypoint.name.clone())
                .help("how to fix it")
                .emit();
        }
    }
}

declare_detector!(MyRule);
```

See [`docs/writing-a-detector.md`](docs/writing-a-detector.md) for the full
walkthrough, including how to test a rule against a fixture.

## Fuzzing

To prove a finding by running the contract, use
[Soroban-Fuzzer](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer).
The `soroban-sec-fuzz` crate in this repository is deprecated and will be removed in
the release after 0.3.0; [`docs/fuzzing.md`](docs/fuzzing.md) explains how to move.

## GitHub Action

A composite action runs the analyser and uploads the SARIF report to code
scanning, so findings appear inline on the pull request:

```yaml
- uses: Soroban-Static-Analysis-Fuzzing-Toolkit/soroban-security-sdk@main
  with:
    path: contracts/token
    wasm: target/wasm32v1-none/release/token.wasm
    fail-on: high
```

The job needs `permissions: security-events: write` for the upload. The step fails
when a finding reaches `fail-on`, and sets two outputs either way: `exit-code` and
`sarif-file` (empty if the scan itself failed).

## Testing and precision

The catalogue is measured against a fixture corpus in
[`crates/soroban-security-sdk/tests/fixtures/`](crates/soroban-security-sdk/tests/fixtures/).
Every fixture declares the **exact** set of rules it must produce and the clean
fixtures must produce none, so an extra finding is a test failure rather than a
silent regression. The corpus includes *near-miss* fixtures — code that
superficially resembles a vulnerability but is correct — and
`tests/corpus.rs` reports both precision and recall on the corpus, currently
100% on each: precision against the declared rule sets and recall against the
catalogue, since every rule must be exercised by at least one fixture. Those
numbers describe the fixtures only; for behaviour on code that was not written
for the tool, see [the real-world evaluation](docs/real-world-evaluation.md).

[`benchmarks/`](benchmarks/README.md) holds 33 contracts with a planted bug, each
proven by an attack test. The scanner catches 24;
[the results](benchmarks/RESULTS.md) list every miss and false alarm.

The analyser also fuzzes itself: `tests/robustness.rs` feeds the parser and model
builder generated token soup and mutated real contracts, because a panic on code
that does not compile would deny service to the tool's own users.

CI runs `cargo fmt --check`, `clippy -D warnings`, the full test matrix,
`rustdoc -D warnings` and a build against the declared minimum Rust (1.88) on
every pull request — see [`CONTRIBUTING.md`](CONTRIBUTING.md). Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).

## License

MIT. See [`LICENSE`](LICENSE).
