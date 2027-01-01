#![cfg(unix)]
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use vorhem_assurance_core::{model::AssuranceReport, validate_report_str};
const BIN: &str = env!("CARGO_BIN_EXE_vorhem-assurance");
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vorhem_cli_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let fixture = Self(root);
        fixture.git(&["init", "-q", "-b", "main"]);
        fixture.git(&["config", "user.name", "Synthetic fixture"]);
        fixture.git(&["config", "user.email", "fixture@example.invalid"]);
        fixture
    }
    fn git(&self, args: &[&str]) -> String {
        let r = Command::new("git")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            r.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        String::from_utf8(r.stdout).unwrap().trim().into()
    }
    fn write(&self, path: &str, data: &str) {
        let file = self.0.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, data).unwrap();
    }
    fn commit(&self) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", "synthetic fixture"]);
        self.git(&["rev-parse", "HEAD"])
    }
    fn command(&self, sha: &str) -> Command {
        let mut c = Command::new(BIN);
        c.arg("scan").arg("--repo").arg(&self.0).args([
            "--commit",
            sha,
            "--repository",
            "example-org/cli-fixture",
        ]);
        c
    }
    fn report(&self, sha: &str) -> Output {
        self.command(sha).output().unwrap()
    }
}
fn output_report(r: &Output) -> AssuranceReport {
    validate_report_str(std::str::from_utf8(&r.stdout).unwrap()).unwrap()
}
fn verify(path: &Path) -> Output {
    Command::new(BIN)
        .arg("verify-report")
        .arg("--report")
        .arg(path)
        .output()
        .unwrap()
}
fn code(r: &Output) -> i32 {
    r.status.code().unwrap()
}

#[test]
fn usage_version_and_no_hosted_commands() {
    let r = Command::new(BIN).arg("version").output().unwrap();
    assert_eq!(code(&r), 0);
    assert!(String::from_utf8_lossy(&r.stdout).contains("0.1.0-alpha.26"));
    let r = Command::new(BIN).arg("--help").output().unwrap();
    assert_eq!(code(&r), 0);
    assert!(String::from_utf8_lossy(&r.stdout).contains("verify-report"));
    for args in [
        vec![],
        vec!["push"],
        vec!["scan"],
        vec!["scan", "--repo", "."],
        vec!["version", "extra"],
        vec!["verify-report", "--report", "a", "--report", "b"],
    ] {
        let r = Command::new(BIN).args(args).output().unwrap();
        assert_eq!(code(&r), 2);
        assert!(r.stdout.is_empty());
    }
}

#[test]
fn actual_clean_scan_exit_zero_and_markdown() {
    let f = Fixture::new();
    f.write("README.md", "# Test\n");
    f.write("CONTRIBUTING.md", "# Guide\n");
    f.write("SECURITY.md", "# Policy\n");
    f.write(".github/CODEOWNERS", "* @example-org/core\n");
    f.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    f.write("Cargo.lock", "# lockfile\nversion = 3\n");
    f.write(".github/dependabot.yml","version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n");
    f.write(".github/workflows/ci.yml","name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@1111111111111111111111111111111111111111\n        with:\n          persist-credentials: false\n      - run: cargo test --workspace\n");
    let sha = f.commit();
    let r = f.report(&sha);
    assert_eq!(code(&r), 0, "{}", String::from_utf8_lossy(&r.stderr));
    let report = output_report(&r);
    assert_eq!(report.subject.commit_sha, sha);
    assert_eq!(report.rules.len(), 14);
    let path = f.0.join("clean-report.json");
    fs::write(&path, &r.stdout).unwrap();
    let checked = Command::new(BIN)
        .arg("verify-source")
        .arg("--repo")
        .arg(&f.0)
        .arg("--report")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(
        code(&checked),
        0,
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let md = f
        .command(&sha)
        .args(["--format", "markdown"])
        .output()
        .unwrap();
    assert_eq!(code(&md), 0);
    assert!(String::from_utf8_lossy(&md.stdout).contains("# Vorhem Assurance Report"));
}

#[test]
fn adverse_scan_is_not_success_and_verification_is_integrity_only() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    let sha = f.commit();
    let r = f.report(&sha);
    assert_eq!(code(&r), 1);
    let report = output_report(&r);
    assert!(!report.findings.is_empty());
    let path = f.0.join("report.json");
    fs::write(&path, &r.stdout).unwrap();
    let ok = verify(&path);
    assert_eq!(code(&ok), 0);
    assert!(String::from_utf8_lossy(&ok.stdout).contains("integrity only"));
    let mut bad: Value = serde_json::from_slice(&r.stdout).unwrap();
    bad["assessment"]["manifest_digest"] = "0".repeat(64).into();
    fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
    let invalid = verify(&path);
    assert_eq!(code(&invalid), 4);
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("INVALID_REPORT"));
    fs::write(
        &path,
        b"{\"schema_version\":\"0.1.0\",\"schema_version\":\"0.1.0\"}",
    )
    .unwrap();
    assert_eq!(code(&verify(&path)), 4);
}

#[test]
fn missing_commit_is_incomplete_no_false_verdict() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    f.commit();
    let missing = "e".repeat(40);
    let r = f.report(&missing);
    assert_eq!(code(&r), 3);
    let report = output_report(&r);
    assert_eq!(
        report.assessment.status,
        vorhem_assurance_core::model::AssessmentStatus::Incomplete
    );
    assert!(report
        .rules
        .iter()
        .all(|x| x.outcome == vorhem_assurance_core::model::RuleOutcome::Unverified));
}

#[test]
fn immutable_input_invalid_options_and_parent_discovery_denied() {
    let f = Fixture::new();
    f.write("src/README.md", "# Fixture\n");
    let sha = f.commit();
    for bad in [
        "HEAD",
        "main",
        "deadbeef",
        "a".repeat(41).as_str(),
        "A".repeat(40).as_str(),
    ] {
        let r = f.report(bad);
        assert_eq!(code(&r), 2);
        assert!(r.stdout.is_empty());
    }
    assert_eq!(
        code(&f.command(&sha).args(["--commit", &sha]).output().unwrap()),
        2
    );
    assert_eq!(
        code(&f.command(&sha).args(["--format", "html"]).output().unwrap()),
        2
    );
    let sub = Command::new(BIN)
        .arg("scan")
        .arg("--repo")
        .arg(f.0.join("src"))
        .args(["--commit", &sha, "--repository", "example-org/cli-fixture"])
        .output()
        .unwrap();
    assert_eq!(code(&sub), 2);
    assert!(sub.stdout.is_empty());
    let invalid = Command::new(BIN)
        .arg("scan")
        .arg("--repo")
        .arg(&f.0)
        .args(["--commit", &sha, "--repository", "https://host/example"])
        .output()
        .unwrap();
    assert_eq!(code(&invalid), 2);
}

#[test]
fn git_env_cannot_redirect_explicit_repository_and_worktree_is_read_only() {
    let first = Fixture::new();
    first.write("README.md", "# Target\n");
    let sha = first.commit();
    let second = Fixture::new();
    second.write("README.md", "# Other\n");
    let other = second.commit();
    assert_ne!(sha, other);
    // A hostile remote and workflow are not contacted or executed by a static scan.
    first.git(&[
        "remote",
        "add",
        "origin",
        "https://example.invalid/never-connect.git",
    ]);
    first.write(".github/workflows/ci.yml","name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: touch SHOULD_NOT_EXIST\n");
    let committed = first.commit();
    let before = first.git(&["status", "--porcelain"]);
    let unpoisoned = first.report(&committed);
    let baseline_report = output_report(&unpoisoned);
    let r = first
        .command(&committed)
        .env("GIT_DIR", second.0.join(".git"))
        .env("GIT_WORK_TREE", &second.0)
        .env("GIT_OBJECT_DIRECTORY", second.0.join(".git/objects"))
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", "false")
        .output()
        .unwrap();
    assert_eq!(code(&r), code(&unpoisoned));
    let report = output_report(&r);
    assert_eq!(
        report.assessment.manifest_digest,
        baseline_report.assessment.manifest_digest
    );
    assert_eq!(report.assessment.status, baseline_report.assessment.status);
    assert!(report.coverage.discovery_complete);
    assert_eq!(
        report.rules[0].outcome,
        vorhem_assurance_core::model::RuleOutcome::Pass
    );
    assert_eq!(report.subject.commit_sha, committed);
    assert_ne!(report.subject.commit_sha, other);
    assert!(!first.0.join("SHOULD_NOT_EXIST").exists());
    assert_eq!(first.git(&["status", "--porcelain"]), before);
}

#[test]
fn verifier_rejects_nonregular_symlink_oversize_and_non_utf8() {
    let f = Fixture::new();
    let symlink = f.0.join("link");
    std::os::unix::fs::symlink("/dev/null", &symlink).unwrap();
    assert_eq!(code(&verify(&symlink)), 2);
    assert_eq!(code(&verify(Path::new("/dev/null"))), 2);
    let fifo = f.0.join("fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let start = std::time::Instant::now();
    assert_eq!(code(&verify(&fifo)), 2);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    let big = f.0.join("big");
    fs::File::create(&big)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(code(&verify(&big)), 2);
    let bytes = f.0.join("bytes");
    fs::write(&bytes, [0xff, 0xfe]).unwrap();
    assert_eq!(code(&verify(&bytes)), 2);
}

#[test]
fn bare_repository_and_real_sha256_commit_are_accepted() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    let sha = f.commit();
    let bare = f.0.join("bare.git");
    let output = Command::new("git")
        .args(["clone", "--bare", "--quiet"])
        .arg(&f.0)
        .arg(&bare)
        .output()
        .unwrap();
    assert!(output.status.success());
    let run = |path: &Path, sha: &str| {
        Command::new(BIN)
            .arg("scan")
            .arg("--repo")
            .arg(path)
            .args(["--commit", sha, "--repository", "example-org/cli-fixture"])
            .output()
            .unwrap()
    };
    let result = run(&bare, &sha);
    assert_eq!(code(&result), 1);
    assert_eq!(output_report(&result).subject.commit_sha, sha);

    let root = f.0.join("sha256");
    fs::create_dir(&root).unwrap();
    let g = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    g(&["init", "--object-format=sha256", "-q"]);
    g(&["config", "user.name", "Fixture"]);
    g(&["config", "user.email", "fixture@example.invalid"]);
    fs::write(root.join("README.md"), "# Fixture\n").unwrap();
    g(&["add", "README.md"]);
    g(&["commit", "-qm", "synthetic sha256"]);
    let sha = g(&["rev-parse", "HEAD"]);
    assert_eq!(sha.len(), 64);
    let result = run(&root, &sha);
    assert_eq!(code(&result), 1);
    assert_eq!(output_report(&result).subject.commit_sha, sha);
}

#[test]
fn cli_rejects_rehashed_report_with_hidden_adverse_findings() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    let sha = f.commit();
    let scan = f.report(&sha);
    assert_eq!(code(&scan), 1);
    let mut report = output_report(&scan);
    assert!(!report.findings.is_empty());
    report.findings.clear();
    report.assessment.manifest_digest =
        vorhem_assurance_core::canonical::compute_manifest_digest(&report).unwrap();
    let path = f.0.join("forged-report.json");
    fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
    let result = verify(&path);
    assert_eq!(code(&result), 4);
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("INVALID_REPORT"));
}

#[test]
fn source_verification_rejects_rehashed_forged_blob_metadata_and_content() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    f.write("SECURITY.md", "# Policy\n");
    f.write("Dockerfile", "FROM debian:bookworm-slim\nUSER nonroot\n");
    let sha = f.commit();
    let scan = f.report(&sha);
    let r = output_report(&scan);
    let path = f.0.join("report.json");
    fs::write(&path, &scan.stdout).unwrap();
    let source_check = || {
        Command::new(BIN)
            .arg("verify-source")
            .arg("--repo")
            .arg(&f.0)
            .arg("--report")
            .arg(&path)
            .output()
            .unwrap()
    };
    let valid = source_check();
    assert_eq!(
        code(&valid),
        0,
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert!(String::from_utf8_lossy(&valid.stdout).contains("rule verdict truth not verified"));
    for mutation in 0..6 {
        let mut modified = r.clone();
        match mutation {
            0 => {
                modified
                    .evidence
                    .iter_mut()
                    .find(|e| e.content_sha256.is_some())
                    .unwrap()
                    .content_sha256 = Some("0".repeat(64))
            }
            1 => {
                modified
                    .evidence
                    .iter_mut()
                    .find(|e| e.blob_sha.is_some())
                    .unwrap()
                    .blob_sha = Some("0".repeat(40))
            }
            2 => modified.coverage.files_discovered += 1,
            3 => {
                modified
                    .evidence
                    .iter_mut()
                    .find(|e| e.blob_sha.is_some())
                    .unwrap()
                    .source_locator
                    .path = Some("missing.txt".into())
            }
            4 => {
                modified
                    .evidence
                    .iter_mut()
                    .find(|e| e.parser.is_some() && e.content_sha256.is_some())
                    .unwrap()
                    .content_sha256 = None
            }
            _ => modified.scope.included_paths = vec!["README.md".into()],
        }
        modified.assessment.manifest_digest =
            vorhem_assurance_core::canonical::compute_manifest_digest(&modified).unwrap();
        fs::write(&path, serde_json::to_vec(&modified).unwrap()).unwrap();
        assert_eq!(
            code(&verify(&path)),
            0,
            "integrity-only verification may accept consistent false source claims"
        );
        let invalid = source_check();
        assert_eq!(code(&invalid), 4);
        assert!(invalid.stdout.is_empty());
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("SOURCE_EVIDENCE_MISMATCH"));
    }
}

#[test]
fn source_verification_refuses_an_unavailable_commit_or_incomplete_assessment() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    let sha = f.commit();
    let scan = f.report(&sha);
    let path = f.0.join("report.json");
    fs::write(&path, &scan.stdout).unwrap();
    let other = Fixture::new();
    other.write("README.md", "# Other\n");
    other.commit();
    let run = |repo: &Path| {
        Command::new(BIN)
            .arg("verify-source")
            .arg("--repo")
            .arg(repo)
            .arg("--report")
            .arg(&path)
            .output()
            .unwrap()
    };
    assert_eq!(code(&run(&other.0)), 3);
    let incomplete = f.report(&"f".repeat(40));
    assert_eq!(code(&incomplete), 3);
    fs::write(&path, &incomplete.stdout).unwrap();
    assert_eq!(code(&run(&f.0)), 3);
}

#[test]
fn source_verification_uses_commit_bytes_not_dirty_worktree() {
    let f = Fixture::new();
    f.write("README.md", "# Fixture\n");
    f.write("SECURITY.md", "# Policy\n");
    let sha = f.commit();
    let scan = f.report(&sha);
    let path = f.0.join("report.json");
    fs::write(&path, &scan.stdout).unwrap();
    f.write("SECURITY.md", "# changed only in working tree\n");
    let result = Command::new(BIN)
        .arg("verify-source")
        .arg("--repo")
        .arg(&f.0)
        .arg("--report")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(
        code(&result),
        0,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
