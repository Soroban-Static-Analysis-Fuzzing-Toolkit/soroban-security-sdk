//! Baseline workflow: record the current findings once, then fail only on new ones.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../soroban-security-sdk/tests/fixtures")
}

fn scratch(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_file(&path);
    path
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-sec"))
        .args(args)
        .output()
        .expect("run soroban-sec")
}

#[test]
fn baseline_silences_recorded_findings() {
    let fixtures = fixtures_dir();
    let fixtures = fixtures.to_str().expect("fixtures path is UTF-8");
    let baseline = scratch("soroban-sec-baseline.txt");
    let baseline_arg = baseline.to_str().expect("path is UTF-8");

    // Without a baseline the vulnerable corpus trips a high-severity threshold.
    let unfiltered = run(&[fixtures, "--fail-on", "high", "--output", "/dev/null"]);
    assert_eq!(
        unfiltered.status.code(),
        Some(1),
        "the vulnerable corpus should fail `--fail-on high`"
    );

    // Recording the baseline always succeeds and writes a readable file.
    let written = run(&[
        fixtures,
        "--write-baseline",
        baseline_arg,
        "--output",
        "/dev/null",
    ]);
    assert!(
        written.status.success(),
        "writing a baseline should succeed"
    );
    let contents = std::fs::read_to_string(&baseline).expect("baseline file exists");
    let entries: Vec<&str> = contents
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert!(!entries.is_empty(), "baseline should record fingerprints");

    // Re-running with the baseline reports nothing and passes the threshold.
    let filtered = run(&[
        fixtures,
        "--baseline",
        baseline_arg,
        "--fail-on",
        "high",
        "--output",
        "/dev/null",
    ]);
    assert!(
        filtered.status.success(),
        "a fully baselined run should pass: {}",
        String::from_utf8_lossy(&filtered.stderr)
    );

    let report = run(&[fixtures, "--baseline", baseline_arg]);
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("no findings"),
        "stdout: {}",
        String::from_utf8_lossy(&report.stdout)
    );
}

const TWO_CASTS: &str = r#"
#[contractimpl]
impl Token {
    pub fn narrow(env: Env, a: i128, b: i128) -> (u32, u32) {
        (a as u32, b as u32)
    }
}
"#;

/// Scan `source` with `baseline`, failing on any finding.
fn scan(source: &Path, baseline: &Path, text: &str) -> std::process::Output {
    std::fs::write(source, text).expect("write the contract");
    run(&[
        source.to_str().expect("path is UTF-8"),
        "--baseline",
        baseline.to_str().expect("path is UTF-8"),
        "--fail-on",
        "info",
    ])
}

fn record(source: &Path, baseline: &Path, text: &str) {
    std::fs::write(source, text).expect("write the contract");
    let written = run(&[
        source.to_str().expect("path is UTF-8"),
        "--write-baseline",
        baseline.to_str().expect("path is UTF-8"),
    ]);
    assert!(written.status.success());
}

#[test]
fn a_baseline_survives_moved_lines_but_not_new_findings() {
    let source = scratch("baseline-moved.rs");
    let baseline = scratch("baseline-moved.txt");
    record(&source, &baseline, TWO_CASTS);

    let moved = scan(&source, &baseline, &format!("// one\n// two\n{TWO_CASTS}"));
    assert!(
        moved.status.success(),
        "{}",
        String::from_utf8_lossy(&moved.stdout)
    );

    let added = TWO_CASTS.replace("b as u32)", "b as u32 + a as u32)");
    let added = scan(&source, &baseline, &added);
    assert_eq!(added.status.code(), Some(1), "a third cast is new");
}

#[test]
fn a_baseline_with_line_based_fingerprints_still_works() {
    use soroban_security_sdk::prelude::*;

    let source = scratch("baseline-old.rs");
    let baseline = scratch("baseline-old.txt");
    std::fs::write(&source, TWO_CASTS).expect("write the contract");
    let project = Project::from_dir(&source).expect("load the contract");
    let old: Vec<String> = analyze(&project, &AnalysisConfig::default())
        .findings
        .iter()
        .map(Finding::fingerprint)
        .collect();
    std::fs::write(&baseline, old.join("\n")).expect("write the baseline");

    let report = scan(&source, &baseline, TWO_CASTS);
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stdout)
    );
    assert!(!String::from_utf8_lossy(&report.stderr).contains("match no finding"));
}

#[test]
fn entries_for_fixed_findings_are_reported_as_stale() {
    let source = scratch("baseline-stale.rs");
    let baseline = scratch("baseline-stale.txt");
    record(&source, &baseline, TWO_CASTS);

    let fixed = scan(&source, &baseline, &TWO_CASTS.replace("b as u32", "0"));
    assert!(fixed.status.success());
    let stderr = String::from_utf8_lossy(&fixed.stderr);
    assert!(
        stderr.contains("1 baseline entry(s) match no finding"),
        "{stderr}"
    );
}
