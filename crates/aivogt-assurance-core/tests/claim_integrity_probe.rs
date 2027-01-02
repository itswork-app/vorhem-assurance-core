use aivogt_assurance_core::{
    canonical::compute_manifest_digest,
    engine::{scan_repository, ScanOptions},
    model::{
        AssessmentStatus, AssuranceReport, FactValue, ParserStatus, ResourceLimits, RuleOutcome,
        Severity,
    },
    validate_report_str,
};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn report() -> AssuranceReport {
    let p = std::env::temp_dir().join(format!(
        "aivogt_claim_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&p).unwrap();
    let f = Fixture(p);
    let git = |a: &[&str]| {
        let o = Command::new("git")
            .current_dir(&f.0)
            .args(a)
            .output()
            .unwrap();
        assert!(o.status.success(), "fixture git failed {a:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "user.email", "fixture@example.invalid"]);
    fs::write(f.0.join("README.md"), "# Fixture\n").unwrap();
    fs::write(f.0.join("SECURITY.md"), "# Security\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "synthetic"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let r = scan_repository(&ScanOptions {
        repo_path: f.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/claim-fixture".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    });
    validate_report_str(&serde_json::to_string(&r).unwrap()).expect("positive source report");
    r
}
fn must_reject(mut r: AssuranceReport) {
    r.assessment.manifest_digest = compute_manifest_digest(&r).unwrap();
    assert!(
        validate_report_str(&serde_json::to_string(&r).unwrap()).is_err(),
        "rehashed contradictory report accepted"
    );
}
#[test]
fn independent_minimal_fixture_outcomes() {
    use RuleOutcome::*;
    let r = report();
    assert_eq!(r.assessment.status, AssessmentStatus::Completed);
    assert_eq!(r.coverage.files_discovered, 2);
    let expected = [
        (1, Pass),
        (2, Pass),
        (3, Fail),
        (4, NotApplicable),
        (5, Fail),
        (6, Fail),
        (7, NotApplicable),
        (8, NotApplicable),
        (9, NotApplicable),
        (10, NotApplicable),
        (11, NotApplicable),
        (12, Partial),
        (15, NotApplicable),
        (16, NotApplicable),
    ];
    assert_eq!(r.rules.len(), expected.len());
    for (n, outcome) in expected {
        let id = format!("AIVOGT-REPO-{n:03}");
        let actual = r
            .rules
            .iter()
            .find(|x| x.rule_id == id)
            .expect("missing rule");
        assert_eq!(actual.outcome, outcome, "{id}");
    }
    assert_eq!(r.findings.len(), 4);
}
#[test]
fn missing_rule_cannot_be_hidden() {
    let mut r = report();
    let id = "AIVOGT-REPO-003";
    r.rules.retain(|x| x.rule_id != id);
    r.evidence.retain(|x| x.rule_id != id);
    r.findings.retain(|x| x.rule_id != id);
    must_reject(r);
}
#[test]
fn empty_completed_report_cannot_be_valid() {
    let mut r = report();
    r.rules.clear();
    r.evidence.clear();
    r.findings.clear();
    must_reject(r);
}
#[test]
fn adverse_finding_cannot_be_dropped() {
    let mut r = report();
    r.findings.clear();
    must_reject(r);
}
#[test]
fn cancelled_or_failed_cannot_keep_dependent_verdicts() {
    for status in [AssessmentStatus::Cancelled, AssessmentStatus::Failed] {
        let mut r = report();
        r.assessment.status = status;
        must_reject(r);
    }
}
#[test]
fn completed_cannot_hide_unverified_rule() {
    let mut r = report();
    r.rules
        .iter_mut()
        .find(|x| x.rule_id == "AIVOGT-REPO-008")
        .unwrap()
        .outcome = RuleOutcome::Unverified;
    must_reject(r);
}
#[test]
fn completed_cannot_contain_collection_errors() {
    let mut r = report();
    r.coverage
        .errors
        .push("synthetic collection failure".into());
    must_reject(r);
}
#[test]
fn finding_severity_must_match_parent() {
    let mut r = report();
    r.findings[0].severity = Severity::Critical;
    must_reject(r);
}
#[test]
fn finding_cannot_omit_parent_evidence() {
    let mut r = report();
    r.findings[0].evidence_refs.clear();
    must_reject(r);
}
#[test]
fn duplicate_rule_evidence_reference_rejected() {
    let mut r = report();
    let reference = r.rules[0].evidence_refs[0].clone();
    r.rules[0].evidence_refs.push(reference);
    must_reject(r);
}
#[test]
fn failed_parser_cannot_support_accepted_pass() {
    let mut r = report();
    let id = r
        .rules
        .iter()
        .find(|x| x.rule_id == "AIVOGT-REPO-002")
        .unwrap()
        .evidence_refs[0]
        .clone();
    r.evidence
        .iter_mut()
        .find(|x| x.evidence_id == id)
        .unwrap()
        .parser_status = ParserStatus::Failed;
    must_reject(r);
}
#[test]
fn subject_binding_fact_cannot_contradict_pass() {
    let mut r = report();
    let id = r.rules[0].evidence_refs[0].clone();
    r.evidence
        .iter_mut()
        .find(|x| x.evidence_id == id)
        .unwrap()
        .facts
        .insert("subject_bound".into(), FactValue::Bool(false));
    must_reject(r);
}
#[test]
fn not_applicable_rule_still_needs_evidence() {
    let mut r = report();
    r.rules
        .iter_mut()
        .find(|x| x.rule_id == "AIVOGT-REPO-008")
        .unwrap()
        .evidence_refs
        .clear();
    must_reject(r);
}
#[test]
fn completed_cannot_hide_additional_exclusions() {
    let mut r = report();
    r.scope.excluded_paths.push("unreviewed/".into());
    must_reject(r);
}
#[test]
fn binding_evidence_commit_fact_must_match_declared_subject() {
    let mut r = report();
    let id = r.rules[0].evidence_refs[0].clone();
    r.evidence
        .iter_mut()
        .find(|x| x.evidence_id == id)
        .unwrap()
        .facts
        .insert(
            "resolved_commit_sha".into(),
            FactValue::String("0".repeat(40)),
        );
    must_reject(r);
}
