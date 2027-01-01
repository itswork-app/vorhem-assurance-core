use serde_json::Value;
use std::collections::BTreeSet;
use std::process::Command;
use vorhem_assurance_core::{
    canonical::compute_manifest_digest,
    engine::{scan_repository, ScanOptions},
    model::{
        AssuranceReport, ResourceLimits, PROFILE_ID, PROFILE_VERSION, REPORT_SCHEMA_ID,
        REPORT_SCHEMA_VERSION, RULE_PACK_VERSION, SCANNER_VERSION,
    },
    render::render_markdown,
    validate_report_str,
};

struct Fixture(std::path::PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (Fixture, AssuranceReport) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "vorhem_namespace_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&p).unwrap();
    let fixture = Fixture(p);
    let git = |args: &[&str]| {
        let result = Command::new("git")
            .current_dir(&fixture.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "user.email", "fixture@example.invalid"]);
    std::fs::write(fixture.0.join("SECURITY.md"), "# Security policy\n").unwrap();
    git(&["add", "SECURITY.md"]);
    git(&["commit", "-qm", "synthetic fixture"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let report = scan_repository(&ScanOptions {
        repo_path: fixture.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/namespace-fixture".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    });
    (fixture, report)
}

fn rehash_and_reject(mut value: Value) {
    let report: AssuranceReport = serde_json::from_value(value.clone()).unwrap();
    value["assessment"]["manifest_digest"] = compute_manifest_digest(&report).unwrap().into();
    assert!(validate_report_str(&serde_json::to_string(&value).unwrap()).is_err());
}

#[test]
fn registered_public_namespace_matches_generated_report_and_schema() {
    let (_fixture, report) = fixture();
    assert_eq!(SCANNER_VERSION, "0.1.0-alpha.26");
    assert_eq!(REPORT_SCHEMA_VERSION, "0.16.0");
    assert_eq!(PROFILE_VERSION, "0.1.0");
    assert_eq!(RULE_PACK_VERSION, "0.1.14");
    assert_eq!(PROFILE_ID, "VORHEM-PROFILE-GITHUB-REPOSITORY-v0.1");
    assert_eq!(
        REPORT_SCHEMA_ID,
        "urn:vorhem:assurance:schema:assurance-report:0.16"
    );
    let schema: Value = serde_json::from_str(include_str!(
        "../../../schemas/2020-12/assurance-report-0.16.schema.json"
    ))
    .unwrap();
    assert_eq!(schema["$id"], REPORT_SCHEMA_ID);
    let expected: BTreeSet<_> = (1..=12)
        .chain([15, 16])
        .map(|n| format!("VORHEM-REPO-{n:03}"))
        .collect();
    let actual: BTreeSet<_> = report.rules.iter().map(|r| r.rule_id.clone()).collect();
    assert_eq!(actual, expected);
    assert_eq!(report.rules.len(), expected.len());
    assert_eq!(report.scope.profile_id, PROFILE_ID);
    assert!(report.assessment.assessment_id.starts_with("vorhem-"));
    assert!(!report.evidence.is_empty());
    assert!(report
        .evidence
        .iter()
        .all(|e| expected.contains(&e.rule_id) && e.collector.id == "vorhem-git-collector"));
    assert!(report.evidence.iter().any(|e| e.parser.is_some()));
    let raw = serde_json::to_string(&report).unwrap();
    assert_eq!(validate_report_str(&raw).unwrap(), report);
    let md = render_markdown(&report);
    assert!(md.contains("# Vorhem Assurance Report"));
    assert!(md.contains("not** an ISO/IEC certificate"));
    assert!(md.contains("not prove runtime security"));
}

#[test]
fn namespace_and_version_mismatches_fail_even_with_recomputed_digest() {
    let (_fixture, report) = fixture();
    let base = serde_json::to_value(&report).unwrap();
    let mut wrong = base.clone();
    wrong["scope"]["profile_id"] = "OTHER-PROFILE-GITHUB-REPOSITORY-v0.1".into();
    rehash_and_reject(wrong);
    for invalid in [
        "OTHER-REPO-001",
        "VORHEM-REPO-013",
        "VORHEM-REPO-014",
        "VORHEM-REPO-999",
    ] {
        let mut wrong = base.clone();
        wrong["rules"][0]["rule_id"] = invalid.into();
        rehash_and_reject(wrong);
    }
    for (field, value) in [("profile_version", "9.0.0"), ("rule_pack_version", "9.0.0")] {
        let mut wrong = base.clone();
        wrong["assessment"][field] = value.into();
        rehash_and_reject(wrong);
    }
    let mut wrong = base.clone();
    wrong["evidence"][0]["collector"]["id"] = "other-git-collector".into();
    rehash_and_reject(wrong);
    let parser_idx = report
        .evidence
        .iter()
        .position(|e| e.parser.is_some())
        .unwrap();
    let mut wrong = base.clone();
    wrong["evidence"][parser_idx]["parser"]["id"] = "other-parser".into();
    rehash_and_reject(wrong);
}
