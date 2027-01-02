# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/). Rule ids are permanent across
versions; a rule's behaviour may change, and such changes are listed here.

## [Unreleased]

### Added

- **SSDK035** `per-account-data-in-instance-storage`: any user can add a key to the
  `instance` tier, so the one entry that every call loads grows until it hits the size
  limit.

### Changed

- A baseline entry keeps matching its finding when lines move. Old baselines still work;
  write the baseline again to get the new fingerprints.
- Baseline entries that match no finding are counted on stderr.
- `AnalysisReport` has a new field, `baseline_matched`.

### Fixed

- **SSDK003** follows an amount through a `let` with no type annotation
  (`let total = a + b; set(&key, &total)`) and reports `+=`, `-=` and `*=`. Both were
  missed.
- `--fail-on` exits 1 when a file could not be parsed. The file was only mentioned in the
  diagnostics, so CI passed without having checked it.

## [0.3.0] - 2027-01-01

Finds authorization bugs that 0.2.0 missed: the wrong person signing, anyone acting as
admin, and initializers that run twice. Scans of existing code can report new findings.

### Added

- **SSDK027** `wrong-address-authorized`: one address signs, another one pays.
  Also when the addresses are fields of a struct, or the balances are entries of one
  stored `Map`.
- **SSDK030** `reinitializable-contract`: an initializer that stores the admin or
  owner and can be called again.
- **SSDK033** `unverified-privileged-caller`: a privileged action by a signer that
  is never compared with a stored admin, owner or role, or is compared the wrong way
  round (`if caller == admin { panic!() }`). Settings such as a rate, price, oracle,
  limit or treasury count as privileged.
- **SSDK034** `unchecked-amount-sign`: a caller-supplied `i128` changes a balance
  with no check that it is positive, also when the amount is a field of a struct.
- `benchmarks/`: 33 pairs of vulnerable and fixed contracts, each proven by an attack
  test, and `scripts/benchmark.py` to score the scanner on them.
- `--format findings`: a versioned JSON file with each finding's contract, function,
  parameters and their roles, and a fingerprint that does not change when lines
  move. See `docs/finding-format.md`.
- `FindingBuilder::involves` lets a detector name the parameters that matter.
- `ContractModel::flows`: per-entrypoint value flow that follows arguments into
  helper functions (`model/flow.rs`).

### Changed

- **SSDK001** also reports an entrypoint that sends or approves the contract's own
  tokens to a caller-chosen address, or spends an allowance given to the contract,
  with no authorization, even when it writes no storage.
- **SSDK001** no longer reports an initializer that is guarded against running
  twice.
- `NetworkLimits` holds the mainnet settings of 3 December 2026: 400,000,000 CPU
  instructions (was 100,000,000), 16,384 event bytes (was 8,192), 132,096 written
  bytes (was 132,000) and a new `max_footprint_entries` of 400.
- **SSDK007** holds storage reads to `max_footprint_entries` instead of
  `max_read_entries`, which only covers entries read from disk. If you lowered
  `max_read_entries` in `.soroban-sec.toml`, set `max_footprint_entries` instead.
- `ContractModel::auth_targets` matches helpers by the argument they receive, not
  by the name of their parameter.

### Deprecated

- `soroban-sec-fuzz`, in favour of
  [Soroban-Fuzzer](https://github.com/Soroban-Static-Analysis-Fuzzing-Toolkit/Soroban-Fuzzer),
  which runs the real contract. It will be removed in the next release. See
  `docs/fuzzing.md`.

### Fixed

- **SSDK012**, **SSDK024** and **SSDK033** recognise `update_current_contract` and
  `deploy_contract`, the names `soroban-sdk` 30 introduced. Upgrades and deployments
  written with them were not checked at all.
- **SSDK012** and **SSDK024** no longer report a helper whose callers all authorize, or
  library code that no entrypoint calls.
- A repository cloned inside another project no longer takes its release profile
  from the outer workspace, which caused false SSDK003 and SSDK014 findings.
- The weekly evaluation failed its findings budget without failing the job.
- The GitHub Action stopped before writing its outputs when it found something, so
  `sarif-file` was empty. It now always sets `sarif-file` and a new `exit-code`.
- The GitHub Action pasted its inputs into a shell script, which let an input run
  shell code. Inputs are now passed through the environment.
- The GitHub Action uploads with `github/codeql-action@v4`.

## [0.2.0] - 2026-10-29

Validated against code written outside this project for the first time. On
`stellar/soroban-examples`, `OpenZeppelin/stellar-contracts` and
`blend-capital/blend-contracts-v2`, findings dropped from 924 to 109 while the
number of analysed entrypoints rose from 247 to 512. Each remaining finding was
reviewed by hand. See
[`docs/real-world-evaluation.md`](docs/real-world-evaluation.md).

### Added

- Workspace-aware analysis: `Project::from_workspace` and `analyze_workspace`
  load each Cargo package separately and merge the reports. The CLI uses this
  for directories, unless `--wasm` is given. Packages that do not depend on
  `soroban-sdk`, and `fuzz`/`tests`/`benches` packages, are skipped with a
  diagnostic.
- Workspace members inherit `[profile.release]` from the workspace root, as
  Cargo does (`PackageInfo::load_in_workspace`).
- OpenZeppelin access-control macros (`#[only_owner]`, `#[only_admin]`,
  `#[only_role]`, `#[only_any_role]`) are modelled as `require_auth`.
- Storage keys bound with `let key = ...` resolve to the expression they hold.
- `PanicSite::inputs`: the function parameters a panicking expression depends on.
- `ContractModel::external_calls`: `module::function(..)` calls that resolve
  outside the analysed package.
- `scripts/real-world-eval.sh` and a weekly `real-world` workflow that fails if
  the corpus total exceeds its budget.
- Release workflow publishing prebuilt `soroban-sec` binaries for Linux, macOS
  and Windows; issue templates for false positives and missed vulnerabilities;
  `SECURITY.md`.

### Changed

- **SSDK013** now reports an `unwrap`/`expect`/index in an entrypoint that
  depends on a caller-supplied parameter, and `todo!`/`unimplemented!`. Before,
  it reported every panic, including invariants and explicit `panic!`
  rejections, which are how Soroban contracts reject calls.
- **SSDK011** reports ledger time/sequence only when reduced or mixed (`%`, `^`,
  `&`), not in deadline comparisons or elapsed-time arithmetic.
- **SSDK002** compares a key held in a local variable or parameter only within
  one function.
- **SSDK008** no longer treats `Allowance` keys as durable; SEP-41 allowances
  live in temporary storage by design.
- **SSDK023** requires a `get` of the key in the same function; a `has` guard is
  no longer taken as evidence of an append.
- **SSDK014** reports the manifest path relative to the scanned root.

### Fixed

- Methods of `#[contractimpl] impl Trait for Contract` are now entrypoints.
  Before, every rule ignored trait-based contracts, because trait items cannot
  be `pub`.
- **SSDK010** no longer reports `__check_auth` hooks that delegate the decision
  through `require_auth*`, `custom_account().delegate_auth` or a function in
  another crate.
- Test-only files (`src/test.rs` declared with `#[cfg(test)] mod test;`, and
  files under `tests/`, `benches/` and `fuzz/`) are no longer analysed as
  contract code.
- `#[cfg(not(test))]` items were treated as test code and skipped.
- `Cargo.toml` pointed `repository` and `homepage` at the wrong GitHub
  organisation.

## [0.1.0] - 2026-09-13

Initial release: detector framework, 19-rule catalogue, contract model,
resource-budget estimator, SARIF output, `soroban-sec` CLI with baselines,
GitHub Action, and the `soroban-sec-fuzz` invariant fuzzing harness.
