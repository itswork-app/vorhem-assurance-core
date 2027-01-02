use aivogt_assurance_core::{
    engine::{scan_repository, ScanOptions},
    model::{AssuranceReport, ResourceLimits, RuleOutcome},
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
fn scan(pyproject: &str, lock: bool, cargo: bool) -> AssuranceReport {
    let p = std::env::temp_dir().join(format!(
        "vorhem_poetry_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&p).unwrap();
    let f = Fixture(p);
    let git = |args: &[&str]| {
        let o = Command::new("git")
            .current_dir(&f.0)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Fixture"]);
    git(&["config", "user.email", "fixture@example.invalid"]);
    fs::write(f.0.join("pyproject.toml"), pyproject).unwrap();
    if lock {
        fs::write(f.0.join("poetry.lock"), "# synthetic lock\n").unwrap();
    }
    if cargo {
        fs::write(
            f.0.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'",
        )
        .unwrap();
        fs::write(f.0.join("Cargo.lock"), "version = 3").unwrap();
    }
    git(&["add", "."]);
    git(&["commit", "-qm", "synthetic"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let r = scan_repository(&ScanOptions {
        repo_path: f.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/poetry".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    });
    let raw = serde_json::to_string(&r).unwrap();
    validate_report_str(&raw).unwrap();
    // Declared source metadata and raw hash must be independently readable
    // from the pinned commit, even for an unverified classification.
    aivogt_assurance_core::source_verify::verify_source_report(
        &f.0,
        &raw,
        &ResourceLimits::default(),
    )
    .unwrap();
    r
}
fn outcome(r: &AssuranceReport) -> RuleOutcome {
    r.rules
        .iter()
        .find(|x| x.rule_id == "VORHEM-REPO-004")
        .unwrap()
        .outcome
}
#[test]
fn comment_is_not_poetry() {
    assert_eq!(
        outcome(&scan(
            "# [tool.poetry]\n[project]\nname='demo'\n",
            false,
            false
        )),
        RuleOutcome::NotApplicable
    );
}
#[test]
fn quoted_table_is_poetry() {
    assert_eq!(
        outcome(&scan("[tool.\"poetry\"]\nname='demo'\n", false, false)),
        RuleOutcome::Fail
    );
}
#[test]
fn spaced_table_is_poetry() {
    assert_eq!(
        outcome(&scan("[ tool . poetry ]\nname='demo'\n", false, false)),
        RuleOutcome::Fail
    );
}
#[test]
fn dotted_key_is_poetry() {
    assert_eq!(
        outcome(&scan("tool.poetry.name='demo'\n", false, false)),
        RuleOutcome::Fail
    );
}
#[test]
fn backend_only_is_poetry() {
    assert_eq!(outcome(&scan("[project]\nname='demo'\n[build-system]\nrequires=['poetry-core']\nbuild-backend='poetry.core.masonry.api'\n",false,false)),RuleOutcome::Fail);
}
#[test]
fn invalid_toml_is_unverified() {
    assert_eq!(
        outcome(&scan("[tool.poetry\nname='demo'\n", false, false)),
        RuleOutcome::Unverified
    );
}
#[test]
fn invalid_poetry_shape_is_unverified() {
    assert_eq!(
        outcome(&scan("tool.poetry='not-a-table'\n", false, false)),
        RuleOutcome::Unverified
    );
}
#[test]
fn known_cargo_coverage_cannot_hide_invalid_manifest() {
    assert_eq!(
        outcome(&scan("[tool.poetry\nname='demo'\n", false, true)),
        RuleOutcome::Unverified
    );
}
#[test]
fn quoted_string_does_not_classify_poetry() {
    assert_eq!(
        outcome(&scan(
            "[project]\nname='demo'\ndescription='literal [tool.poetry]'\n",
            false,
            false
        )),
        RuleOutcome::NotApplicable
    );
}
#[test]
fn nesting_beyond_policy_limit_is_unverified() {
    let content = format!(
        "nested={}1{}\n[tool.poetry]\nname='demo'\n",
        "[".repeat(40),
        "]".repeat(40)
    );
    assert_eq!(
        outcome(&scan(&content, false, false)),
        RuleOutcome::Unverified
    );
}
#[test]
fn genuine_poetry_lock_is_pass_and_classification_has_content_evidence() {
    let r = scan("[tool.poetry]\nname='demo'\n", true, false);
    assert_eq!(outcome(&r), RuleOutcome::Pass);
    let rule = r
        .rules
        .iter()
        .find(|rule| rule.rule_id == "VORHEM-REPO-004")
        .unwrap();
    assert_eq!(rule.rule_version, "0.1.6");
    assert!(r
        .evidence
        .iter()
        .filter(|ev| ev.rule_id == "VORHEM-REPO-004")
        .all(|ev| ev.rule_version == "0.1.6"));
    let mut forged = r.clone();
    forged
        .rules
        .iter_mut()
        .find(|rule| rule.rule_id == "VORHEM-REPO-004")
        .unwrap()
        .rule_version = "0.1.0".into();
    forged.assessment.manifest_digest =
        aivogt_assurance_core::canonical::compute_manifest_digest(&forged).unwrap();
    assert!(validate_report_str(&serde_json::to_string(&forged).unwrap()).is_err());

    assert!(
        r.evidence.iter().any(|e| e.rule_id == "VORHEM-REPO-004"
            && e.source_locator.path.as_deref() == Some("pyproject.toml")
            && e.content_sha256.is_some()),
        "classification proof missing raw manifest hash"
    );
}
#[test]
fn vanilla_project_is_not_applicable() {
    assert_eq!(
        outcome(&scan("[project]\nname='demo'\n", false, false)),
        RuleOutcome::NotApplicable
    );
}
