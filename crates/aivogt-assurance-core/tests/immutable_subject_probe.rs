use aivogt_assurance_core::{
    collector::{collect_tree_inventory, resolve_commit},
    engine::{scan_repository, ScanOptions},
    model::{ResourceLimits, RuleOutcome},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn git(repo: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "synthetic git command failed: {:?}",
        args
    );
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}
#[test]
fn immutable_subject_must_not_accept_local_replace_ref() {
    let root =
        std::env::temp_dir().join(format!("assurance_immutable_probe_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let repo = &fixture.0;
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.name", "Synthetic fixture"]);
    git(repo, &["config", "user.email", "fixture@example.invalid"]);
    fs::write(repo.join("README.md"), b"# Original\n").unwrap();
    git(repo, &["add", "README.md"]);
    git(repo, &["commit", "-m", "original"]);
    let old = git(repo, &["rev-parse", "HEAD"]);
    fs::write(
        repo.join("SECURITY.md"),
        b"# Security policy\nReport privately.\n",
    )
    .unwrap();
    git(repo, &["add", "SECURITY.md"]);
    git(repo, &["commit", "-m", "replacement with policy"]);
    let new = git(repo, &["rev-parse", "HEAD"]);
    let limits = ResourceLimits::default();
    let before = collect_tree_inventory(repo, &old, &limits);
    assert!(!before.entries_by_path.contains_key("SECURITY.md"));
    git(repo, &["replace", &old, &new]);
    let oracle = git(
        repo,
        &["--no-replace-objects", "ls-tree", "-r", "--name-only", &old],
    );
    assert!(!oracle.lines().any(|x| x == "SECURITY.md"));
    let resolved = resolve_commit(repo, &old);
    let inventory = collect_tree_inventory(repo, &old, &limits);
    let report = scan_repository(&ScanOptions {
        repo_path: repo.clone(),
        commit_sha: old.clone(),
        repo_name_override: Some("fixture/immutable".to_string()),
        repository_id: None,
        limits,
    });
    let subject = report
        .rules
        .iter()
        .find(|r| r.rule_id == "VORHEM-REPO-001")
        .unwrap()
        .outcome;
    let security = report
        .rules
        .iter()
        .find(|r| r.rule_id == "VORHEM-REPO-002")
        .unwrap()
        .outcome;
    eprintln!(
        "oracle_has_security=false scanner_has_security={} subject_bound={} security_rule={:?}",
        inventory.entries_by_path.contains_key("SECURITY.md"),
        resolved.is_ok(),
        security
    );
    assert!(!inventory.entries_by_path.contains_key("SECURITY.md"),"immutable source binding violated: scanner inspected replacement commit under original SHA");
    assert!(
        subject != RuleOutcome::Pass || security != RuleOutcome::Pass,
        "replacement incorrectly yielded passes"
    );
}

#[test]
fn immutable_blob_must_not_accept_local_replace_ref() {
    use aivogt_assurance_core::collector::{read_blob_bounded, BlobReadOutcome};
    let root = std::env::temp_dir().join(format!("assurance_blob_probe_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let repo = &fixture.0;
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.name", "Synthetic fixture"]);
    git(repo, &["config", "user.email", "fixture@example.invalid"]);
    fs::write(repo.join("README.md"), b"AAAA\n").unwrap();
    git(repo, &["add", "README.md"]);
    git(repo, &["commit", "-m", "original"]);
    let commit = git(repo, &["rev-parse", "HEAD"]);
    let original = git(repo, &["rev-parse", "HEAD:README.md"]);
    fs::write(repo.join("README.md"), b"BBBB\n").unwrap();
    let replacement = git(repo, &["hash-object", "-w", "README.md"]);
    git(repo, &["replace", &original, &replacement]);
    let oracle = git(
        repo,
        &["--no-replace-objects", "cat-file", "blob", &original],
    );
    assert_eq!(oracle, "AAAA");
    let limits = ResourceLimits::default();
    let inv = collect_tree_inventory(repo, &commit, &limits);
    let entry = inv.entries_by_path.get("README.md").unwrap();
    let mut total = 0;
    let BlobReadOutcome::Ok { bytes, .. } = read_blob_bounded(repo, entry, &limits, &mut total)
    else {
        panic!("original blob should remain readable");
    };
    assert_eq!(entry.blob_sha, original);
    assert_eq!(
        bytes, b"AAAA\n",
        "blob substitution under original blob SHA"
    );
}
