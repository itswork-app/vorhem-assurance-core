use aivogt_assurance_core::{
    collector::collect_tree_inventory,
    engine::{scan_repository, ScanOptions},
    model::{AssessmentStatus, ResourceLimits, RuleOutcome},
    validate_report_str,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "assurance_resource_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        git(&p, &["init", "-b", "main"]);
        git(&p, &["config", "user.name", "Synthetic fixture"]);
        git(&p, &["config", "user.email", "fixture@example.invalid"]);
        Self(p)
    }
    fn commit(&self) -> String {
        git(&self.0, &["add", "-A"]);
        git(&self.0, &["commit", "-m", "fixture"]);
        git(&self.0, &["rev-parse", "HEAD"])
    }
    fn scan(
        &self,
        sha: String,
        limits: ResourceLimits,
    ) -> aivogt_assurance_core::model::AssuranceReport {
        scan_repository(&ScanOptions {
            repo_path: self.0.clone(),
            commit_sha: sha,
            repo_name_override: Some("fixture/resource".into()),
            repository_id: None,
            limits,
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn git(p: &Path, a: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(p)
        .args(a)
        .output()
        .unwrap();
    assert!(o.status.success(), "fixture git failed {a:?}");
    String::from_utf8(o.stdout).unwrap().trim().into()
}
fn dependent_unverified(r: &aivogt_assurance_core::model::AssuranceReport) {
    assert!(
        r.rules
            .iter()
            .filter(|x| x.rule_id != "VORHEM-REPO-001")
            .all(|x| x.outcome == RuleOutcome::Unverified),
        "dependent rule verdicts must not rely on incomplete resource-limited evidence"
    );
    validate_report_str(&serde_json::to_string(r).unwrap()).expect("report validates");
}
#[cfg(unix)]
#[test]
fn tracked_limit_counts_excluded_symlinks() {
    let f = Fixture::new();
    std::os::unix::fs::symlink("README.md", f.0.join(".a")).unwrap();
    std::os::unix::fs::symlink("README.md", f.0.join(".b")).unwrap();
    fs::write(f.0.join("README.md"), b"readme\n").unwrap();
    let sha = f.commit();
    let limits = ResourceLimits {
        max_tracked_files: 1,
        ..Default::default()
    };
    let inv = collect_tree_inventory(&f.0, &sha, &limits);
    eprintln!(
        "discovered={} complete={}",
        inv.files_discovered, inv.discovery_complete
    );
    assert!(!inv.discovery_complete);
    assert!(inv.files_discovered <= 1);
}
#[test]
fn truncated_tree_must_not_make_dependent_verdicts() {
    let f = Fixture::new();
    fs::write(f.0.join("README.md"), b"readme\n").unwrap();
    fs::write(f.0.join("SECURITY.md"), b"# Security\n").unwrap();
    let sha = f.commit();
    let r = f.scan(
        sha,
        ResourceLimits {
            max_tracked_files: 1,
            ..Default::default()
        },
    );
    assert!(!r.coverage.discovery_complete);
    assert_eq!(r.assessment.status, AssessmentStatus::Incomplete);
    dependent_unverified(&r);
}
#[test]
fn zero_candidate_limit_must_not_make_dependent_verdicts() {
    let f = Fixture::new();
    fs::write(f.0.join("SECURITY.md"), b"# Security\n").unwrap();
    let sha = f.commit();
    let r = f.scan(
        sha,
        ResourceLimits {
            max_candidate_files: 0,
            ..Default::default()
        },
    );
    eprintln!(
        "retrieved={} status={:?}",
        r.coverage.files_retrieved, r.assessment.status
    );
    assert_eq!(r.coverage.files_retrieved, 0);
    assert_eq!(r.assessment.status, AssessmentStatus::Incomplete);
    dependent_unverified(&r);
}
#[test]
fn zero_assessment_time_must_deny_before_git() {
    let f = Fixture::new();
    fs::write(f.0.join("SECURITY.md"), b"# Security\n").unwrap();
    let sha = f.commit();
    let r = f.scan(
        sha,
        ResourceLimits {
            max_assessment_seconds: 0,
            ..Default::default()
        },
    );
    assert_eq!(r.assessment.status, AssessmentStatus::Incomplete);
    assert!(r.rules.iter().all(|x| x.outcome == RuleOutcome::Unverified));
    validate_report_str(&serde_json::to_string(&r).unwrap()).unwrap();
}

#[test]
fn validator_rejects_incomplete_report_with_rehashed_dependent_pass() {
    let f = Fixture::new();
    fs::write(
        f.0.join("SECURITY.md"),
        b"# Security policy\nReport privately.\n",
    )
    .unwrap();
    let sha = f.commit();
    let mut report = f.scan(sha, ResourceLimits::default());
    assert!(report
        .rules
        .iter()
        .any(|r| r.rule_id != "VORHEM-REPO-001" && r.outcome == RuleOutcome::Pass));
    report.coverage.discovery_complete = false;
    report.coverage.pagination_complete = false;
    report.assessment.status = AssessmentStatus::Incomplete;
    report.assessment.manifest_digest =
        aivogt_assurance_core::canonical::compute_manifest_digest(&report).unwrap();
    let modified = serde_json::to_string(&report).unwrap();
    assert!(
        validate_report_str(&modified).is_err(),
        "rehashing an incomplete report must not authorize dependent PASS"
    );
}

#[test]
fn tree_output_memory_fraction_must_fail_closed() {
    let f = Fixture::new();
    fs::write(f.0.join("README.md"), b"readme\n").unwrap();
    let sha = f.commit();
    let inv = collect_tree_inventory(
        &f.0,
        &sha,
        &ResourceLimits {
            max_memory_bytes: 8,
            ..Default::default()
        },
    );
    assert!(
        !inv.discovery_complete,
        "tree exceeds one-byte collector output cap"
    );
    assert!(
        inv.entries_by_path.is_empty(),
        "oversized tree cannot expose a partial prefix as complete"
    );
}
#[test]
fn oversized_symlink_blob_must_fail_closed() {
    let f = Fixture::new();
    fs::write(f.0.join("README.md"), b"readme\n").unwrap();
    git(&f.0, &["add", "README.md"]);
    fs::write(f.0.join("tmp-target"), vec![b'x'; 5000]).unwrap();
    let blob = git(&f.0, &["hash-object", "-w", "tmp-target"]);
    fs::remove_file(f.0.join("tmp-target")).unwrap();
    git(
        &f.0,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{blob},link"),
        ],
    );
    git(&f.0, &["commit", "-m", "oversized symlink object"]);
    let sha = git(&f.0, &["rev-parse", "HEAD"]);
    let inv = collect_tree_inventory(&f.0, &sha, &ResourceLimits::default());
    assert!(
        !inv.discovery_complete,
        "unreadable over-cap symlink cannot be complete"
    );
    assert!(!inv.entries_by_path.contains_key("link"));
}

#[test]
fn workflow_aggregate_exact_boundary_denies_next_blob_read() {
    use aivogt_assurance_core::parsers::yaml_safe::MAX_YAML_EVENTS;
    use aivogt_assurance_core::source_verify::{verify_source_report, SourceVerificationError};
    let f = Fixture::new();
    let workflows = f.0.join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    // Each explicit flow sequence consumes exactly the per-file event maximum.
    // Five consume the entire cumulative ceiling; the sixth must not be read.
    let input = format!("[{}]", vec!["0"; MAX_YAML_EVENTS - 6].join(","));
    for i in 0..6 {
        fs::write(workflows.join(format!("fixture-{i}.yml")), &input).unwrap();
    }
    let sha = f.commit();
    let r = f.scan(sha, ResourceLimits::default());
    assert!(r.coverage.discovery_complete);
    assert_eq!(r.coverage.files_discovered, 6);
    assert_eq!(r.coverage.files_retrieved, 5);
    assert_eq!(r.coverage.files_parsed, 5);
    assert_eq!(r.assessment.status, AssessmentStatus::Incomplete);
    assert!(r
        .coverage
        .errors
        .iter()
        .any(|x| x.contains("YAML_WORKFLOW_EVENT_BUDGET_EXCEEDED")));
    assert!(r.findings.is_empty());
    dependent_unverified(&r);
    let raw = serde_json::to_string(&r).unwrap();
    assert_eq!(
        verify_source_report(&f.0, &raw, &ResourceLimits::default()),
        Err(SourceVerificationError::Incomplete)
    );
}
