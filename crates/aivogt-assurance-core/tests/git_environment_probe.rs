#![cfg(unix)]
use aivogt_assurance_core::{
    collector::{collect_tree_inventory, resolve_commit, resolve_repository_name},
    engine::{scan_repository, ScanOptions},
    model::ResourceLimits,
    source_verify::verify_source_report,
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
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(out.status.success(), "fixture git failed: {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().into()
}
fn repo(root: &Path, name: &str, text: &str) -> (PathBuf, String) {
    let repo = root.join(name);
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.name", "Synthetic fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://example.invalid/fixture/target.git",
        ],
    );
    fs::write(repo.join("README.md"), text).unwrap();
    git(&repo, &["add", "README.md"]);
    git(&repo, &["commit", "-qm", "synthetic"]);
    let sha = git(&repo, &["rev-parse", "HEAD"]);
    (repo, sha)
}
fn scan(repo: &Path, sha: &str) -> aivogt_assurance_core::model::AssuranceReport {
    scan_repository(&ScanOptions {
        repo_path: repo.to_owned(),
        commit_sha: sha.into(),
        repo_name_override: Some("fixture/target".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    })
}
#[test]
fn child_library_entrypoints() {
    let Ok(root) = std::env::var("ASSURANCE_PROBE_ROOT") else {
        return;
    };
    let repo = PathBuf::from(root).join("target");
    let sha = std::env::var("ASSURANCE_PROBE_SHA").unwrap();
    let foreign = std::env::var("ASSURANCE_PROBE_FOREIGN_SHA").unwrap();
    let hostile_before: Vec<_> = std::env::vars_os()
        .filter(|(k, _)| k.to_string_lossy().starts_with("GIT_"))
        .collect();
    let limits = ResourceLimits::default();
    let bound = resolve_commit(&repo, &sha).is_ok();
    let rejects_foreign = resolve_commit(&repo, &foreign).is_err();
    let inventory = collect_tree_inventory(&repo, &sha, &limits);
    let origin = resolve_repository_name(&repo, None);
    let report = scan(&repo, &sha);
    let raw = fs::read_to_string(repo.parent().unwrap().join("report.json")).unwrap();
    let verified = verify_source_report(&repo, &raw, &limits).is_ok();
    let unchanged = hostile_before
        == std::env::vars_os()
            .filter(|(k, _)| k.to_string_lossy().starts_with("GIT_"))
            .collect::<Vec<_>>();
    println!("bound={bound}; foreign_denied={rejects_foreign}; discovery={}; origin={origin}; scan={}; verify_source={verified}; env_unchanged={unchanged}", inventory.discovery_complete, report.coverage.discovery_complete);
    assert!(
        bound
            && rejects_foreign
            && inventory.discovery_complete
            && inventory.entries_by_path.contains_key("README.md")
            && origin == "fixture/target"
            && report.coverage.discovery_complete
            && verified
            && unchanged
    );
}
#[test]
fn library_git_environment_isolation_actual_git() {
    let root = std::env::temp_dir().join(format!("assurance_git_env_probe_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let (target, sha) = repo(&fixture.0, "target", "# Target\n");
    let (other, foreign) = repo(&fixture.0, "other", "# Other\n");
    let raw = serde_json::to_string(&scan(&target, &sha)).unwrap();
    fs::write(fixture.0.join("report.json"), raw).unwrap();
    let bad = fixture.0.join("malformed-config");
    fs::write(&bad, b"[invalid\n").unwrap();
    let config = fixture.0.join("rewrite-config");
    fs::write(&config, b"[url \"https://example.invalid/foreign/\"]\n insteadOf = https://example.invalid/fixture/\n").unwrap();
    let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
        ("positive clean", vec![]),
        (
            "foreign selectors",
            vec![
                ("GIT_DIR", other.join(".git").display().to_string()),
                ("GIT_WORK_TREE", other.display().to_string()),
                (
                    "GIT_OBJECT_DIRECTORY",
                    other.join(".git/objects").display().to_string(),
                ),
            ],
        ),
        (
            "malformed command config",
            vec![("GIT_CONFIG_COUNT", "1".into())],
        ),
        (
            "malformed global config",
            vec![("GIT_CONFIG_GLOBAL", bad.display().to_string())],
        ),
        (
            "malformed system config",
            vec![
                ("GIT_CONFIG_SYSTEM", bad.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM", "0".into()),
            ],
        ),
        (
            "global origin rewrite",
            vec![("GIT_CONFIG_GLOBAL", config.display().to_string())],
        ),
        (
            "ambient alternate object store",
            vec![(
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                other.join(".git/objects").display().to_string(),
            )],
        ),
    ];
    let mut failures = vec![];
    for (label, vars) in cases {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "child_library_entrypoints", "--nocapture"])
            .env("ASSURANCE_PROBE_ROOT", &fixture.0)
            .env("ASSURANCE_PROBE_SHA", &sha)
            .env("ASSURANCE_PROBE_FOREIGN_SHA", &foreign);
        for (key, _) in std::env::vars_os().filter(|(k, _)| k.to_string_lossy().starts_with("GIT_"))
        {
            cmd.env_remove(key);
        }
        for (key, value) in vars {
            cmd.env(key, value);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let result = stdout
            .lines()
            .find(|l| l.starts_with("bound="))
            .unwrap_or("no result");
        println!(
            "{label}: {}: {result}",
            if out.status.success() { "PASS" } else { "FAIL" }
        );
        if !out.status.success() {
            failures.push(label);
        }
    }
    assert!(
        failures.is_empty(),
        "Git context contamination: {failures:?}"
    );
}

#[test]
fn stored_alternate_object_layout_denied_at_all_collector_entrypoints() {
    use aivogt_assurance_core::collector::{read_blob_bounded, BlobReadOutcome};
    use aivogt_assurance_core::source_verify::SourceVerificationError;
    let root = std::env::temp_dir().join(format!(
        "assurance_stored_alternates_{}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let (target, own) = repo(&fixture.0, "target", "# Local\n");
    let (other, foreign) = repo(&fixture.0, "other", "# Foreign\n");
    let limits = ResourceLimits::default();
    let raw = serde_json::to_string(&scan(&other, &foreign)).unwrap();
    let local = collect_tree_inventory(&target, &own, &limits);
    let entry = local.entries_by_path.get("README.md").unwrap();
    assert!(matches!(
        read_blob_bounded(&target, entry, &limits, &mut 0),
        BlobReadOutcome::Ok { .. }
    ));
    assert!(resolve_commit(&target, &foreign).is_err());
    let alternates = target.join(".git/objects/info/alternates");
    fs::write(
        &alternates,
        format!("{}\n", other.join(".git/objects").display()),
    )
    .unwrap();
    assert_eq!(
        git(
            &target,
            &["rev-parse", "--verify", &format!("{foreign}^{{commit}}")]
        ),
        foreign
    );
    assert!(resolve_commit(&target, &own).is_err());
    assert!(resolve_commit(&target, &foreign).is_err());
    assert!(!collect_tree_inventory(&target, &own, &limits).discovery_complete);
    assert!(matches!(
        read_blob_bounded(&target, entry, &limits, &mut 0),
        BlobReadOutcome::Error { .. }
    ));
    assert_eq!(resolve_repository_name(&target, None), "local/target");
    assert_eq!(
        verify_source_report(&target, &raw, &limits),
        Err(SourceVerificationError::Incomplete)
    );
    fs::remove_file(&alternates).unwrap();
    assert!(resolve_commit(&target, &own).is_ok());
    assert!(collect_tree_inventory(&target, &own, &limits).discovery_complete);
}

#[test]
fn repository_config_includes_denied_across_collector_entrypoints() {
    use aivogt_assurance_core::collector::{read_blob_bounded, BlobReadOutcome};
    use aivogt_assurance_core::source_verify::SourceVerificationError;
    let root =
        std::env::temp_dir().join(format!("assurance_config_includes_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let fixture = Fixture(root);
    let (target, own) = repo(&fixture.0, "target", "# Local\n");
    let limits = ResourceLimits::default();
    let raw = serde_json::to_string(&scan(&target, &own)).unwrap();
    let local = collect_tree_inventory(&target, &own, &limits);
    let entry = local.entries_by_path.get("README.md").unwrap();
    let config = target.join(".git/config");
    let original = fs::read_to_string(&config).unwrap();
    let external = fixture.0.join("external-config");
    fs::write(&external, "[user]\n name = Synthetic outside\n").unwrap();
    for addition in [
        format!("\n[InClUdE]\n PaTh = {}\n", external.display()),
        format!(
            "\n[includeIf \"gitdir:/nonexistent/\"]\n path = {}\n",
            external.display()
        ),
        "\n[malformed\n".into(),
    ] {
        fs::write(&config, format!("{original}{addition}")).unwrap();
        assert!(resolve_commit(&target, &own).is_err());
        assert!(!collect_tree_inventory(&target, &own, &limits).discovery_complete);
        assert!(matches!(
            read_blob_bounded(&target, entry, &limits, &mut 0),
            BlobReadOutcome::Error { .. }
        ));
        assert_eq!(resolve_repository_name(&target, None), "local/target");
        assert_eq!(
            verify_source_report(&target, &raw, &limits),
            Err(SourceVerificationError::Incomplete)
        );
    }
    fs::write(
        &config,
        format!("{original}\n[user]\n name = \"include.path is only a value\"\n"),
    )
    .unwrap();
    assert!(resolve_commit(&target, &own).is_ok());
    fs::write(&config, vec![b'#'; 256 * 1024 + 1]).unwrap();
    assert!(resolve_commit(&target, &own).is_err());
    fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink(&external, &config).unwrap();
    assert!(resolve_commit(&target, &own).is_err());
    fs::remove_file(&config).unwrap();
    fs::write(&config, original).unwrap();
    assert!(resolve_commit(&target, &own).is_ok());
    assert!(verify_source_report(&target, &raw, &limits).is_ok());
}
