//! The findings file is an interface for other tools, so its shape is pinned here:
//! against the published schema, and against the example in `docs/`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &str) -> Value {
    let text = std::fs::read_to_string(repository().join(path)).expect("file is readable");
    serde_json::from_str(&text).expect("file is JSON")
}

fn scan(path: &str) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-sec"))
        .current_dir(repository())
        .args([path, "--format", "findings"])
        .output()
        .expect("run soroban-sec");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("output is JSON")
}

fn is_valid(instance: &Value) -> Result<(), String> {
    let path = repository().join("docs/finding-format.schema.json");
    let mut schemas = boon::Schemas::new();
    let schema = boon::Compiler::new()
        .compile(path.to_str().expect("path is UTF-8"), &mut schemas)
        .expect("the schema is valid");
    schemas
        .validate(instance, schema)
        .map_err(|error| error.to_string())
}

const FIXTURES: &str = "crates/soroban-security-sdk/tests/fixtures";

/// To accept a deliberate change, run with `UPDATE_EXAMPLE=1`. A change that would
/// break a reader also needs a new `FORMAT_VERSION`.
#[test]
fn output_matches_the_published_example() {
    let mut actual = scan(&format!("{FIXTURES}/vulnerable/audit_misses.rs"));
    // The tool version changes with every release; the format does not.
    actual["tool"]["version"] = json!("x.y.z");
    let path = repository().join("docs/finding-format.example.json");
    if std::env::var_os("UPDATE_EXAMPLE").is_some() {
        let text = serde_json::to_string_pretty(&actual).unwrap() + "\n";
        std::fs::write(&path, text).unwrap();
    }
    assert_eq!(actual, read_json("docs/finding-format.example.json"));
}

#[test]
fn every_fixture_produces_a_valid_file_with_unique_fingerprints() {
    let mut total = 0;
    for entry in std::fs::read_dir(repository().join(FIXTURES).join("vulnerable")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let file = scan(&format!("{FIXTURES}/vulnerable/{name}"));
        assert_eq!(is_valid(&file), Ok(()), "{name}");

        let findings = file["findings"].as_array().unwrap();
        let mut fingerprints: Vec<&str> = findings
            .iter()
            .map(|finding| finding["fingerprint"].as_str().unwrap())
            .collect();
        fingerprints.sort_unstable();
        fingerprints.dedup();
        assert_eq!(fingerprints.len(), findings.len(), "{name}");
        total += findings.len();
    }
    assert!(total > 0);
}

#[test]
fn the_schema_rejects_other_versions_and_incomplete_findings() {
    let example = read_json("docs/finding-format.example.json");
    assert_eq!(is_valid(&example), Ok(()));

    let mut newer = example.clone();
    newer["version"] = json!(2);
    assert!(is_valid(&newer).is_err());

    let mut incomplete = example;
    incomplete["findings"][0]
        .as_object_mut()
        .unwrap()
        .remove("parameters");
    assert!(is_valid(&incomplete).is_err());
}
