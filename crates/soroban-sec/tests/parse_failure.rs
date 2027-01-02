//! A file that cannot be parsed has not been checked, so a CI gate must not pass.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A clean contract crate, with one extra source file. Its own `[workspace]` keeps it from
/// inheriting the release profile of this repository.
fn package(name: &str, extra: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let source = root.join("src");
    std::fs::create_dir_all(&source).expect("create the crate");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"gate\"\nversion = \"0.1.0\"\n\n[dependencies]\nsoroban-sdk = \"27\"\n\n\
         [profile.release]\noverflow-checks = true\n",
    )
    .expect("write the manifest");
    std::fs::write(
        source.join("lib.rs"),
        "#[contractimpl]\nimpl C {\n    pub fn one(env: Env) -> u32 { 1 }\n}\n",
    )
    .expect("write the contract");
    std::fs::write(source.join("extra.rs"), extra).expect("write the extra file");
    root
}

fn scan(root: &Path, gate: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-sec"))
        .arg(root)
        .args(gate)
        .output()
        .expect("run soroban-sec")
}

#[test]
fn an_unparsed_file_fails_the_gate() {
    let root = package("gate-broken", "pub fn broken( {");

    let gated = scan(&root, &["--fail-on", "critical"]);
    assert_eq!(gated.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&gated.stderr);
    assert!(stderr.contains("1 file(s) could not be parsed"), "{stderr}");

    // Without a gate the scan only reports.
    assert_eq!(scan(&root, &[]).status.code(), Some(0));
}

#[test]
fn a_parsed_clean_crate_passes_the_gate() {
    let root = package("gate-clean", "pub fn fine() {}");
    assert_eq!(scan(&root, &["--fail-on", "info"]).status.code(), Some(0));
}
