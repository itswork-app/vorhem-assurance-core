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
fn scan(files: &[(&str, &str)]) -> AssuranceReport {
    let f = Fixture(std::env::temp_dir().join(format!(
        "vorhem_direct_policy_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&f.0).unwrap();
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
    for (path, content) in files {
        let p = f.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        #[cfg(unix)]
        if let Some(target) = content.strip_prefix("@symlink:") {
            std::os::unix::fs::symlink(target, p).unwrap();
            continue;
        }
        fs::write(p, content).unwrap();
    }
    fs::write(f.0.join("README.fixture"), "fixture").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "synthetic"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let r = scan_repository(&ScanOptions {
        repo_path: f.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/direct-policy".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    });
    let raw = serde_json::to_string(&r).unwrap();
    validate_report_str(&raw).unwrap();
    aivogt_assurance_core::source_verify::verify_source_report(
        &f.0,
        &raw,
        &ResourceLimits::default(),
    )
    .unwrap();
    r
}

fn outcome(r: &AssuranceReport, id: &str) -> RuleOutcome {
    r.rules.iter().find(|r| r.rule_id == id).unwrap().outcome
}
const SEC: &str = "VORHEM-REPO-002";
const OWN: &str = "VORHEM-REPO-003";
const POLICY: &str = "# Security\nReport privately";
const OWNERS: &str = "* @fixture-owner\n";
#[test]
fn direct_positive_and_absence() {
    let r = scan(&[("SECURITY.md", POLICY), ("CODEOWNERS", OWNERS)]);
    assert_eq!(outcome(&r, SEC), RuleOutcome::Pass);
    assert_eq!(outcome(&r, OWN), RuleOutcome::Pass);
    let r = scan(&[]);
    assert_eq!(outcome(&r, SEC), RuleOutcome::Fail);
    assert_eq!(outcome(&r, OWN), RuleOutcome::Fail);
}
#[cfg(target_os = "linux")]
#[test]
fn policy_excluded_candidates() {
    for files in [
        vec![("README.md", POLICY), ("SECURITY.md", "@symlink:README.md")],
        vec![
            ("SECURITY.md", POLICY),
            ("security.md", "@symlink:SECURITY.md"),
        ],
        vec![
            ("SECURITY.md", POLICY),
            ("docs/SECURITY.md", "@symlink:../SECURITY.md"),
        ],
    ] {
        assert_eq!(outcome(&scan(&files), SEC), RuleOutcome::Unverified);
    }
}
#[cfg(target_os = "linux")]
#[test]
fn owners_excluded_candidates() {
    for files in [
        vec![("README.md", OWNERS), ("CODEOWNERS", "@symlink:README.md")],
        vec![
            ("CODEOWNERS", OWNERS),
            ("codeowners", "@symlink:CODEOWNERS"),
        ],
        vec![
            ("CODEOWNERS", OWNERS),
            (".github/CODEOWNERS", "@symlink:../CODEOWNERS"),
        ],
    ] {
        assert_eq!(outcome(&scan(&files), OWN), RuleOutcome::Unverified);
    }
}
#[cfg(target_os = "linux")]
#[test]
fn unrelated_exclusion_is_not_candidate() {
    let r = scan(&[
        ("SECURITY.md", POLICY),
        ("CODEOWNERS", OWNERS),
        ("unrelated", "@symlink:SECURITY.md"),
    ]);
    assert_eq!(outcome(&r, SEC), RuleOutcome::Pass);
    assert_eq!(outcome(&r, OWN), RuleOutcome::Pass);
}
#[test]
fn unsupported_patterns_never_establish_valid_entries() {
    for bad in [
        "!private/* @fixture-owner\n",
        "/[ab].txt @fixture-owner\n",
        "\\#secret @fixture-owner\n",
    ] {
        assert_eq!(
            outcome(&scan(&[("CODEOWNERS", bad)]), OWN),
            RuleOutcome::Unverified
        );
        let mixed = format!("{OWNERS}{bad}");
        assert_eq!(
            outcome(&scan(&[("CODEOWNERS", &mixed)]), OWN),
            RuleOutcome::Partial
        );
    }
}
