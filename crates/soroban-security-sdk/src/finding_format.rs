//! The findings file: what the scanner hands to other tools.
//!
//! `soroban-sec --format findings` writes it and a fuzzer reads it to build a test
//! that proves the bug, so it holds what is needed to call the function: the
//! contract, the parameters with their types, and the part each one plays. The
//! format is versioned and documented in `docs/finding-format.md`; unlike the
//! `json` format, it does not change when the SDK's types do.

use std::collections::HashMap;

use serde::Serialize;

use crate::analysis::AnalysisReport;
use crate::finding::{Finding, InvolvedParameter, ParameterRef};
use crate::severity::{Confidence, Severity};

/// Value of the `format` field.
pub const FORMAT_NAME: &str = "soroban-findings";

/// Value of the `version` field. It goes up only when a reader of the previous
/// version would misread the file; a new optional field or role does not count.
pub const FORMAT_VERSION: u32 = 1;

/// A whole findings file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingsFile {
    /// Always [`FORMAT_NAME`].
    pub format: &'static str,
    /// Always [`FORMAT_VERSION`].
    pub version: u32,
    /// What wrote the file.
    pub tool: ToolInfo,
    /// Findings, in report order.
    pub findings: Vec<FindingRecord>,
}

/// The program that wrote a findings file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolInfo {
    /// Program name.
    pub name: &'static str,
    /// Program version.
    pub version: &'static str,
}

/// One finding in a findings file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingRecord {
    /// Identity that survives edits elsewhere in the file.
    pub fingerprint: String,
    /// Permanent rule id.
    pub rule: String,
    /// Kebab-case rule name.
    pub rule_name: String,
    /// Impact if the finding is real.
    pub severity: Severity,
    /// Likelihood that the finding is real.
    pub confidence: Confidence,
    /// What was observed.
    pub message: String,
    /// Source file, relative to the scanned directory.
    pub file: Option<String>,
    /// 1-based line, for display only.
    pub line: Option<u32>,
    /// Contract type, when the finding is inside an entrypoint.
    pub contract: Option<String>,
    /// Enclosing function.
    pub function: Option<String>,
    /// The entrypoint's parameters in call order, without `Env`.
    pub parameters: Vec<ParameterRef>,
    /// The parameters that matter to the bug.
    pub involved: Vec<InvolvedParameter>,
}

impl FindingsFile {
    /// Build the file for a report.
    pub fn new(report: &AnalysisReport) -> Self {
        let findings = records(&report.findings);
        FindingsFile {
            format: FORMAT_NAME,
            version: FORMAT_VERSION,
            tool: ToolInfo {
                name: "soroban-sec",
                version: env!("CARGO_PKG_VERSION"),
            },
            findings,
        }
    }
}

/// The fingerprint of each finding, in order, that does not change when lines move.
///
/// Identical findings in one function are numbered, so pass all findings of a
/// report in report order.
pub fn stable_fingerprints(findings: &[Finding]) -> Vec<String> {
    records(findings)
        .into_iter()
        .map(|record| record.fingerprint)
        .collect()
}

fn records(findings: &[Finding]) -> Vec<FindingRecord> {
    let mut seen: HashMap<String, u32> = HashMap::new();
    findings
        .iter()
        .map(|finding| {
            let mut record = FindingRecord::new(finding);
            let identity = record.identity();
            let occurrence = seen.entry(identity.clone()).or_default();
            record.fingerprint = fnv1a(&format!("{identity}|{occurrence}"));
            *occurrence += 1;
            record
        })
        .collect()
}

impl FindingRecord {
    fn new(finding: &Finding) -> Self {
        let location = finding.primary_location();
        let entrypoint = finding.entrypoint.as_ref();
        FindingRecord {
            fingerprint: String::new(),
            rule: finding.rule.to_string(),
            rule_name: finding.rule_name.clone(),
            severity: finding.severity,
            confidence: finding.confidence,
            message: finding.message.clone(),
            file: location
                .filter(|location| location.file_id.is_some())
                .map(|location| location.file.clone()),
            line: location.and_then(|location| location.line()),
            contract: entrypoint.map(|entrypoint| entrypoint.contract.clone()),
            function: entrypoint
                .map(|entrypoint| entrypoint.name.clone())
                .or_else(|| location.and_then(|location| location.function.clone())),
            parameters: entrypoint
                .map(|entrypoint| entrypoint.parameters.clone())
                .unwrap_or_default(),
            involved: finding.involved.clone(),
        }
    }

    /// What the fingerprint is computed from: never the line, which moves, or the
    /// message, which gets reworded.
    fn identity(&self) -> String {
        let mut involved: Vec<String> = self
            .involved
            .iter()
            .map(|item| format!("{}={}", item.role.as_str(), item.parameter))
            .collect();
        involved.sort();
        [
            self.rule.as_str(),
            self.file.as_deref().unwrap_or(""),
            self.contract.as_deref().unwrap_or(""),
            self.function.as_deref().unwrap_or(""),
            &involved.join(","),
        ]
        .join("|")
    }
}

/// Render a report as a findings file.
pub fn to_findings_string(report: &AnalysisReport) -> String {
    serde_json::to_string_pretty(&FindingsFile::new(report))
        .expect("a findings file always serialises to JSON")
}

fn fnv1a(text: &str) -> String {
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{hash:016x}")
}

#[cfg(all(test, feature = "detectors"))]
mod tests {
    use super::*;
    use crate::{analyze, AnalysisConfig, ProjectBuilder};

    const WRONG_SIGNER: &str = r#"
#[contractimpl]
impl Token {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        to.require_auth();
        assert!(amount > 0);
        let key = DataKey::Balance(from.clone());
        let balance: i128 = env.storage().persistent().get(&key).unwrap();
        env.storage().persistent().set(&key, &balance.checked_sub(amount).unwrap());
    }
}
"#;

    fn records(source: &str) -> Vec<FindingRecord> {
        let project = ProjectBuilder::new()
            .source("src/lib.rs", source)
            .unwrap()
            .build();
        FindingsFile::new(&analyze(&project, &AnalysisConfig::default())).findings
    }

    fn of_rule(source: &str, rule: &str) -> FindingRecord {
        records(source)
            .into_iter()
            .find(|record| record.rule == rule)
            .unwrap_or_else(|| panic!("{rule} not reported"))
    }

    fn roles(record: &FindingRecord) -> Vec<String> {
        record
            .involved
            .iter()
            .map(|item| format!("{}={}", item.role.as_str(), item.parameter))
            .collect()
    }

    #[test]
    fn a_record_says_how_to_call_the_function() {
        let record = of_rule(WRONG_SIGNER, "SSDK027");
        assert_eq!(record.contract.as_deref(), Some("Token"));
        assert_eq!(record.function.as_deref(), Some("transfer"));
        let parameters: Vec<(&str, &str)> = record
            .parameters
            .iter()
            .map(|p| (p.name.as_str(), p.ty.as_str()))
            .collect();
        assert_eq!(
            parameters,
            [("from", "Address"), ("to", "Address"), ("amount", "i128")]
        );
        assert_eq!(roles(&record), ["signer=to", "affected=from"]);
    }

    #[test]
    fn fingerprints_ignore_line_numbers_and_follow_the_bug() {
        let original = of_rule(WRONG_SIGNER, "SSDK027");
        let moved = of_rule(&format!("// one\n// two\n{WRONG_SIGNER}"), "SSDK027");
        assert_ne!(original.line, moved.line);
        assert_eq!(original.fingerprint, moved.fingerprint);

        let renamed = of_rule(&WRONG_SIGNER.replace("fn transfer", "fn send"), "SSDK027");
        assert_ne!(original.fingerprint, renamed.fingerprint);
    }

    #[test]
    fn repeated_findings_in_one_function_stay_distinct() {
        let source = r#"
#[contractimpl]
impl Token {
    pub fn narrow(env: Env, a: i128, b: i128) -> (u32, u32) {
        (a as u32, b as u32)
    }
}
"#;
        let casts: Vec<String> = records(source)
            .into_iter()
            .filter(|record| record.rule == "SSDK004")
            .map(|record| record.fingerprint)
            .collect();
        assert_eq!(casts.len(), 2);
        assert_ne!(casts[0], casts[1]);
    }

    #[test]
    fn a_finding_in_a_helper_has_no_contract_to_call() {
        let source = r#"
#[contractimpl]
impl Token {
    pub fn narrow(env: Env, a: i128) -> u32 { shrink(a) }
}
fn shrink(a: i128) -> u32 { a as u32 }
"#;
        let record = of_rule(source, "SSDK004");
        assert_eq!(record.function.as_deref(), Some("shrink"));
        assert_eq!(record.contract, None);
        assert!(record.parameters.is_empty());
    }
}
