use aivogt_assurance_core::{
    engine::{scan_repository, ScanOptions},
    model::{
        AssuranceReport, EvidenceDisposition, FactValue, ParserStatus, ResourceLimits, RuleOutcome,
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
const MEMBER: &str = "[package]\nname='demo'\nversion='0.1.0'\n";
const ROOT: &str = "[workspace]\nmembers=['crates/demo']\nresolver='2'\n";
fn scan(files: &[(&str, &str)]) -> AssuranceReport {
    let f = Fixture(std::env::temp_dir().join(format!(
        "vorhem_cargo_workspace_{}_{}",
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
    git(&["add", "."]);
    git(&["commit", "-qm", "synthetic"]);
    let sha = git(&["rev-parse", "HEAD"]);
    let r = scan_repository(&ScanOptions {
        repo_path: f.0.clone(),
        commit_sha: sha,
        repo_name_override: Some("example-org/cargo-workspaces".into()),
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
fn result(root: &str, member: &str, extra: &[(&str, &str)]) -> AssuranceReport {
    let mut files = vec![
        ("Cargo.toml", root),
        ("Cargo.lock", "version = 4"),
        ("crates/demo/Cargo.toml", member),
    ];
    files.extend_from_slice(extra);
    scan(&files)
}
fn outcome(r: &AssuranceReport) -> RuleOutcome {
    r.rules
        .iter()
        .find(|r| r.rule_id == "VORHEM-REPO-004")
        .unwrap()
        .outcome
}
#[test]
fn explicit_member_pass_and_hash_evidence() {
    let r = result(ROOT, MEMBER, &[]);
    assert_eq!(outcome(&r), RuleOutcome::Pass);
    for path in ["Cargo.toml", "crates/demo/Cargo.toml"] {
        assert!(
            r.evidence.iter().any(|e| e.rule_id == "VORHEM-REPO-004"
                && e.source_locator.path.as_deref() == Some(path)
                && e.content_sha256.is_some()
                && e.parser_status == ParserStatus::Success
                && e.disposition == EvidenceDisposition::Accepted),
            "missing hash for {path}"
        );
    }
    assert!(r.evidence.iter().any(|e| e.rule_id == "VORHEM-REPO-004"
        && e.source_locator.path.as_deref() == Some("Cargo.lock")
        && matches!(e.facts.get("workspace_attribution"), Some(FactValue::String(s)) if s == "explicit_literal_membership")
        && matches!(e.facts.get("manifest_path"), Some(FactValue::String(s)) if s == "crates/demo/Cargo.toml")));
}
#[test]
fn unrelated_root_package() {
    assert_eq!(
        outcome(&result(
            "[package]\nname='root'\nversion='0.1.0'",
            MEMBER,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn root_manifest_absent() {
    assert_eq!(
        outcome(&scan(&[
            ("Cargo.lock", "version=4"),
            ("crates/demo/Cargo.toml", MEMBER)
        ])),
        RuleOutcome::Unverified
    );
}
#[test]
fn member_excluded() {
    assert_eq!(
        outcome(&result(
            "[workspace]\nmembers=['crates/demo']\nexclude=['crates/demo']",
            MEMBER,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn different_member() {
    assert_eq!(
        outcome(&result(
            "[workspace]\nmembers=['crates/demonstration']",
            MEMBER,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn malformed_root() {
    assert_eq!(
        outcome(&result("[workspace\nmembers=['crates/demo']", MEMBER, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn malformed_member() {
    assert_eq!(
        outcome(&result(ROOT, "[package\nname='demo'", &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn glob_not_claimed() {
    assert_eq!(
        outcome(&result("[workspace]\nmembers=['crates/*']", MEMBER, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn uncertain_exclude() {
    assert_eq!(
        outcome(&result(
            "[workspace]\nmembers=['crates/demo']\nexclude=['crates/*']",
            MEMBER,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn nested_workspace() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[
                ("crates/Cargo.toml", "[workspace]\nmembers=['demo']"),
                ("crates/Cargo.lock", "version=4")
            ]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn member_override() {
    assert_eq!(
        outcome(&result(
            ROOT,
            "[package]\nname='demo'\nversion='0.1.0'\nworkspace='../other'",
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn nested_own_workspace() {
    assert_eq!(
        outcome(&result(ROOT, "[workspace]\nmembers=[]", &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn local_lock_control() {
    assert_eq!(
        outcome(&result(
            "[package]\nname='root'\nversion='0.1.0'",
            MEMBER,
            &[("crates/demo/Cargo.lock", "version=4")]
        )),
        RuleOutcome::Pass
    );
}
#[test]
fn standalone_missing_lock_control() {
    assert_eq!(
        outcome(&scan(&[("crates/demo/Cargo.toml", MEMBER)])),
        RuleOutcome::Fail
    );
}
#[test]
fn wrong_shape() {
    assert_eq!(
        outcome(&result("[workspace]\nmembers='crates/demo'", MEMBER, &[])),
        RuleOutcome::Unverified
    );
}

#[test]
fn unrelated_exclusion_and_quoted_keys_pass() {
    assert_eq!(
        outcome(&result(
            "[\"workspace\"]\n\"members\"=['crates/demo']\nexclude=['crates/other']",
            MEMBER,
            &[]
        )),
        RuleOutcome::Pass
    );
}
#[test]
fn lfs_manifest_uncertain() {
    assert_eq!(outcome(&result("version https://git-lfs.github.com/spec/v1\noid sha256:1111111111111111111111111111111111111111111111111111111111111111\nsize 123\n", MEMBER, &[])), RuleOutcome::Unverified);
}
#[test]
fn noncanonical_exclusion_uncertain() {
    assert_eq!(
        outcome(&result(
            "[workspace]\nmembers=['crates/demo']\nexclude=['crates/../crates/demo']",
            MEMBER,
            &[]
        )),
        RuleOutcome::Unverified
    );
}

#[cfg(target_os = "linux")]
#[test]
fn excluded_root_manifest_alias() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[("CARGO.TOML", "@symlink:Cargo.toml")]
        )),
        RuleOutcome::Unverified
    );
}
#[cfg(target_os = "linux")]
#[test]
fn excluded_member_manifest_alias() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[("crates/demo/CARGO.TOML", "@symlink:Cargo.toml")]
        )),
        RuleOutcome::Unverified
    );
}
#[cfg(target_os = "linux")]
#[test]
fn excluded_root_lock_alias() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[("CARGO.LOCK", "@symlink:Cargo.lock")]
        )),
        RuleOutcome::Unverified
    );
}
#[cfg(target_os = "linux")]
#[test]
fn excluded_ancestor_manifest_alias() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[("crates/CARGO.TOML", "@symlink:../Cargo.toml")]
        )),
        RuleOutcome::Unverified
    );
}
#[cfg(target_os = "linux")]
#[test]
fn regular_root_manifest_alias() {
    assert_eq!(
        outcome(&result(ROOT, MEMBER, &[("CARGO.TOML", ROOT)])),
        RuleOutcome::Unverified
    );
}
#[cfg(target_os = "linux")]
#[test]
fn unrelated_excluded_path_not_attributed() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            &[("other/CARGO.TOML", "@symlink:../Cargo.toml")]
        )),
        RuleOutcome::Pass
    );
}
