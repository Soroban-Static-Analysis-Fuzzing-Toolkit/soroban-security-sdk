//! The README opens with a contract and what the scanner prints for it. Both must be real.

use std::path::Path;
use std::process::Command;

const CASE: &str = "benchmarks/cases/pause_any_caller/vulnerable.rs";

#[test]
fn readme_shows_the_real_output() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-sec"))
        .arg(CASE)
        .current_dir(&root)
        .output()
        .unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    let finding = printed.split("diagnostics:").next().unwrap().trim();
    assert!(finding.contains("SSDK033"), "{printed}");

    let example = format!("$ soroban-sec {CASE}\n{finding}\n```");
    assert!(
        readme.contains(&example),
        "README.md should show:\n{example}"
    );

    let contract = std::fs::read_to_string(root.join(CASE)).unwrap();
    let function = readme
        .split("```rust\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    for line in function.lines() {
        assert!(contract.contains(line.trim()), "not in {CASE}: {line}");
    }
}
