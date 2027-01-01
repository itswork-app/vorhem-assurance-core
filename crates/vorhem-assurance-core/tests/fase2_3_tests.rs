use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use vorhem_assurance_core::engine::{scan_repository, ScanOptions};
use vorhem_assurance_core::model::{AssessmentStatus, ResourceLimits, RuleOutcome};
use vorhem_assurance_core::render::render_markdown;
use vorhem_assurance_core::validate_report_str;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempGitRepo {
    path: PathBuf,
}

impl TempGitRepo {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vorhem_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();

        run_git(&path, &["init", "-b", "main"]);
        run_git(&path, &["config", "user.name", "Vorhem Test"]);
        run_git(&path, &["config", "user.email", "fixture@example.invalid"]);
        run_git(
            &path,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/example-org/test-fixture.git",
            ],
        );
        Self { path }
    }

    fn write(&self, rel: &str, content: &[u8]) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn commit_all(&self, msg: &str) -> String {
        run_git(&self.path, &["add", "-A"]);
        run_git(&self.path, &["commit", "-m", msg]);
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.path)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for TempGitRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn outcome_of(
    report: &vorhem_assurance_core::model::AssuranceReport,
    rule_id: &str,
) -> RuleOutcome {
    report
        .rules
        .iter()
        .find(|r| r.rule_id == rule_id)
        .unwrap_or_else(|| panic!("missing rule {rule_id}"))
        .outcome
}

#[test]
fn test_fase2_01_golden_compliant_repo_all_12_pass_and_deterministic() {
    let repo = TempGitRepo::new("compliant");
    repo.write("README.md", b"# Test Project\n");
    repo.write("CONTRIBUTING.md", b"# Contributing\n");
    repo.write(
        "SECURITY.md",
        b"# Security Policy\nReport via security@example.invalid\n",
    );
    repo.write(".github/CODEOWNERS", b"* @example-org/core\n");
    repo.write(
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    repo.write("Cargo.lock", b"# lockfile\nversion = 3\n");
    repo.write(
        ".github/dependabot.yml",
        b"version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n",
    );
    repo.write(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
        with:
          persist-credentials: false
      - run: cargo test --workspace
"#,
    );
    repo.write(
        "Dockerfile",
        b"FROM rust:1.98 AS builder\nFROM debian:bookworm-slim\nUSER nonroot\n",
    );
    repo.write(
        "docker-compose.yml",
        b"services:\n  app:\n    image: debian:bookworm-slim\n",
    );

    let sha = repo.commit_all("initial compliant fixture");
    let opts = ScanOptions {
        repo_path: repo.path.clone(),
        commit_sha: sha,
        repo_name_override: None,
        repository_id: Some("999".to_string()),
        limits: ResourceLimits::default(),
    };

    let r1 = scan_repository(&opts);
    let r2 = scan_repository(&opts);

    assert_eq!(r1.assessment.status, AssessmentStatus::Completed);
    assert_eq!(r1.assessment.manifest_digest, r2.assessment.manifest_digest);
    assert!(r1.findings.is_empty());

    for i in 1..=12 {
        let rid = format!("VORHEM-REPO-{i:03}");
        assert_eq!(outcome_of(&r1, &rid), RuleOutcome::Pass, "{rid} must PASS");
    }
    assert_eq!(
        outcome_of(&r1, "VORHEM-REPO-015"),
        RuleOutcome::Pass,
        "VORHEM-REPO-015 must PASS"
    );
    assert_eq!(
        outcome_of(&r1, "VORHEM-REPO-016"),
        RuleOutcome::Pass,
        "VORHEM-REPO-016 must PASS"
    );

    let json = serde_json::to_string_pretty(&r1).unwrap();
    validate_report_str(&json)
        .expect("generated report must pass Draft 2020-12 + semantic validation");

    let md = render_markdown(&r1);
    assert!(md.contains("# Vorhem Assurance Report"));
    assert!(!md.contains('%'));

    // Ensure scanner did not modify target repo (EAC-11)
    let st = Command::new("git")
        .arg("-C")
        .arg(&repo.path)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        st.stdout.is_empty(),
        "scanner must never mutate target repo"
    );
}

#[test]
fn test_fase2_02_adverse_findings_repo() {
    let repo = TempGitRepo::new("adverse");
    repo.write(
        "Cargo.toml",
        b"[package]\nname = \"bad\"\nversion = \"0.1.0\"\n",
    );
    repo.write(
        ".github/workflows/bad.yml",
        br#"name: Bad
on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: true
      - run: echo "building without tests"
"#,
    );
    repo.write("Dockerfile", b"FROM alpine:3.20\nUSER root\n");

    let sha = repo.commit_all("adverse fixture");
    let report = scan_repository(&ScanOptions {
        repo_path: repo.path.clone(),
        commit_sha: sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert_eq!(outcome_of(&report, "VORHEM-REPO-001"), RuleOutcome::Pass);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-002"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-003"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-004"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-005"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-006"), RuleOutcome::Partial);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-007"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-008"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-009"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-010"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-011"), RuleOutcome::Fail);
    assert_eq!(outcome_of(&report, "VORHEM-REPO-012"), RuleOutcome::Fail);

    let json = serde_json::to_string_pretty(&report).unwrap();
    validate_report_str(&json).expect("adverse report must pass schema + semantic validation");
}

#[test]
fn test_fase2_03_minimal_not_applicable_repo() {
    let repo = TempGitRepo::new("minimal");
    repo.write("README.md", b"# Minimal\n");
    repo.write("main.txt", b"hello\n");

    let sha = repo.commit_all("minimal");
    let report = scan_repository(&ScanOptions {
        repo_path: repo.path.clone(),
        commit_sha: sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-004"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(outcome_of(&report, "VORHEM-REPO-006"), RuleOutcome::Fail);
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-007"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-008"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-009"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-010"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-011"),
        RuleOutcome::NotApplicable
    );
    assert_eq!(outcome_of(&report, "VORHEM-REPO-012"), RuleOutcome::Partial);

    let json = serde_json::to_string_pretty(&report).unwrap();
    validate_report_str(&json).expect("minimal report must pass schema + semantic validation");
}

#[test]
fn test_fase2_04_adversarial_yaml_symlink_lfs_and_no_execution() {
    let sentinel = std::env::temp_dir().join("vorhem_must_not_exist_sentinel");
    let _ = fs::remove_file(&sentinel);

    let repo = TempGitRepo::new("adversarial");
    // Duplicate YAML keys in dependabot
    repo.write(
        ".github/dependabot.yml",
        b"version: 2\nversion: 3\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: daily\n",
    );
    // YAML alias bomb (> 50 aliases) in workflow + shell injection string
    let mut alias_wf = format!(
        "name: Evil\non: push\npermissions:\n  contents: read\nx: &a\n  k: \"$(touch {})\"\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test $(touch {})\n    aliases:\n",
        sentinel.display(),
        sentinel.display()
    );
    for i in 0..55 {
        alias_wf.push_str(&format!("      - *a # {i}\n"));
    }
    repo.write(".github/workflows/evil.yml", alias_wf.as_bytes());

    // Deep nesting (> 32) in a second workflow
    let mut deep_wf =
        String::from("name: Deep\non: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps: ");
    for _ in 0..40 {
        deep_wf.push('[');
    }
    deep_wf.push('1');
    for _ in 0..40 {
        deep_wf.push(']');
    }
    deep_wf.push('\n');
    repo.write(".github/workflows/deep.yml", deep_wf.as_bytes());

    // Git LFS pointer stored at SECURITY.md
    repo.write(
        "SECURITY.md",
        b"version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n",
    );

    // Symlink escaping repository root
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../../etc/passwd", repo.path.join("escape_link")).unwrap();
    }

    let sha = repo.commit_all("adversarial corpus");
    let report = scan_repository(&ScanOptions {
        repo_path: repo.path.clone(),
        commit_sha: sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert!(
        !sentinel.exists(),
        "EAC-10 violation: shell command inside repo was executed!"
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-002"),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-005"),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-006"),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-007"),
        RuleOutcome::Unverified
    );

    #[cfg(unix)]
    {
        assert!(
            report
                .coverage
                .errors
                .iter()
                .any(|e| e.contains("PATH_ESCAPE_REJECTED")),
            "escaping symlink must emit PATH_ESCAPE_REJECTED"
        );
    }

    let json = serde_json::to_string_pretty(&report).unwrap();
    validate_report_str(&json).expect("adversarial report must remain schema + semantically valid");
}

#[test]
fn test_fase2_05_unresolved_commit_blocks_all_dependent_rules() {
    let repo = TempGitRepo::new("unresolved");
    repo.write("README.md", b"# Hello\n");
    let _ = repo.commit_all("init");

    let missing_sha = "deadbeef".repeat(5);
    let report = scan_repository(&ScanOptions {
        repo_path: repo.path.clone(),
        commit_sha: missing_sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert_eq!(report.assessment.status, AssessmentStatus::Incomplete);
    for i in 1..=12 {
        let rid = format!("VORHEM-REPO-{i:03}");
        assert_eq!(
            outcome_of(&report, &rid),
            RuleOutcome::Unverified,
            "{rid} must be UNVERIFIED"
        );
    }
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-015"),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome_of(&report, "VORHEM-REPO-016"),
        RuleOutcome::Unverified
    );

    let json = serde_json::to_string_pretty(&report).unwrap();
    validate_report_str(&json).expect("incomplete report must pass schema + semantic validation");
}

#[test]
fn test_fase2_06_container_pinning_and_iac_safety_rules() {
    let bad_repo = TempGitRepo::new("unsafe_iac");
    bad_repo.write(
        "Dockerfile",
        b"FROM node:latest\nRUN curl -sSL https://example.com/setup.sh | sh\n",
    );
    bad_repo.write(
        "docker-compose.yml",
        b"services:\n  api:\n    image: node:22-alpine\n    privileged: true\n",
    );
    bad_repo.write(
        "infra/main.tf",
        b"resource \"aws_security_group\" \"open\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
    );
    let bad_sha = bad_repo.commit_all("unsafe container & iac");

    let bad_report = scan_repository(&ScanOptions {
        repo_path: bad_repo.path.clone(),
        commit_sha: bad_sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert_eq!(bad_report.rules.len(), 14);
    assert_eq!(
        outcome_of(&bad_report, "VORHEM-REPO-015"),
        RuleOutcome::Fail
    );
    assert_eq!(
        outcome_of(&bad_report, "VORHEM-REPO-016"),
        RuleOutcome::Fail
    );
    let bad_json = serde_json::to_string_pretty(&bad_report).unwrap();
    validate_report_str(&bad_json).expect("adverse 14-rule CLI report must validate cleanly");

    let good_repo = TempGitRepo::new("safe_iac");
    good_repo.write("Dockerfile", b"FROM node:22-alpine\nUSER node\n");
    good_repo.write(
        "docker-compose.yml",
        b"services:\n  api:\n    image: node:22-alpine\n",
    );
    let good_sha = good_repo.commit_all("hardened container & iac");

    let good_report = scan_repository(&ScanOptions {
        repo_path: good_repo.path.clone(),
        commit_sha: good_sha,
        repo_name_override: None,
        repository_id: None,
        limits: ResourceLimits::default(),
    });

    assert_eq!(good_report.rules.len(), 14);
    assert_eq!(
        outcome_of(&good_report, "VORHEM-REPO-015"),
        RuleOutcome::Pass
    );
    assert_eq!(
        outcome_of(&good_report, "VORHEM-REPO-016"),
        RuleOutcome::Pass
    );
    let good_json = serde_json::to_string_pretty(&good_report).unwrap();
    validate_report_str(&good_json).expect("hardened 14-rule CLI report must validate cleanly");
}
