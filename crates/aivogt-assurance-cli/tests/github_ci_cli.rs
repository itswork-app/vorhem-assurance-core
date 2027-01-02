#![cfg(target_os = "linux")]

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_aivogt-assurance");
const REPO: &str = "itswork-app/aivogt-assurance-core";
const REPO_ID: u64 = 1_519_774_536;
const SHA: &str = "b3d774ce0869f7b9741dc798c8962f58aa439fe5";
const WORKFLOW: &str = ".github/workflows/ci.yml";
const WORKFLOW_ID: u64 = 475_935_315;
const RUN_ID: u64 = 53_282_799_416;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "aivogt_ci_cli_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

fn valid_bundle() -> Value {
    let run = json!({
        "id": RUN_ID,
        "name": "CI",
        "workflow_id": WORKFLOW_ID,
        "path": WORKFLOW,
        "head_sha": SHA,
        "run_number": 18,
        "run_attempt": 1,
        "event": "push",
        "status": "completed",
        "conclusion": "success",
        "url": format!("https://api.github.com/repos/{REPO}/actions/runs/{RUN_ID}"),
        "html_url": format!("https://github.com/{REPO}/actions/runs/{RUN_ID}"),
        "repository": { "id": REPO_ID, "full_name": REPO },
        "head_repository": { "id": REPO_ID, "full_name": REPO }
    });
    let jobs = json!([
        {
            "id": 165_009_150_260_u64,
            "name": "oss-foundation",
            "run_id": RUN_ID,
            "run_attempt": 1,
            "head_sha": SHA,
            "status": "completed",
            "conclusion": "success",
            "run_url": format!("https://api.github.com/repos/{REPO}/actions/runs/{RUN_ID}"),
            "steps": [
                {"number": 3, "name": "Verify public foundation files", "status": "completed", "conclusion": "success"}
            ]
        },
        {
            "id": 165_009_150_612_u64,
            "name": "core-candidate",
            "run_id": RUN_ID,
            "run_attempt": 1,
            "head_sha": SHA,
            "status": "completed",
            "conclusion": "success",
            "run_url": format!("https://api.github.com/repos/{REPO}/actions/runs/{RUN_ID}"),
            "steps": [
                {"number": 4, "name": "Verify pinned toolchain and locked workspace", "status": "completed", "conclusion": "success"}
            ]
        }
    ]);
    json!({
        "bundle_version": "0.2.0",
        "source_declaration": "unauthenticated-exported-github-api-json",
        "repository_response": {
            "id": REPO_ID,
            "full_name": REPO,
            "private": false,
            "visibility": "public"
        },
        "runs_pages": [{"page": 1, "total_count": 1, "workflow_runs": [run.clone()]}],
        "run_response": run.clone(),
        "attempt_response": run,
        "jobs_pages": [{"page": 1, "total_count": 2, "jobs": jobs}]
    })
}

fn run_import(dir: &TempDir, bundle: &str, extra_args: &[&str]) -> Output {
    let path = dir.0.join("bundle.json");
    fs::write(&path, bundle).unwrap();
    let mut cmd = Command::new(BIN);
    cmd.args([
        "import-github-ci",
        "--bundle",
        path.to_str().unwrap(),
        "--repository",
        REPO,
        "--repo-id",
        &REPO_ID.to_string(),
        "--commit",
        SHA,
        "--workflow",
        WORKFLOW,
        "--workflow-id",
        &WORKFLOW_ID.to_string(),
        "--run-id",
        &RUN_ID.to_string(),
        "--attempt",
        "1",
        "--require-job",
        "oss-foundation",
        "--require-job",
        "core-candidate",
        "--require-step",
        "oss-foundation::Verify public foundation files",
        "--require-step",
        "core-candidate::Verify pinned toolchain and locked workspace",
    ]);
    cmd.args(extra_args);
    cmd.output().unwrap()
}

#[test]
fn imported_json_always_exits_3_unverified_and_verifies_as_unauthenticated() {
    let dir = TempDir::new();
    let raw = valid_bundle().to_string();
    let first = run_import(&dir, &raw, &[]);
    let second = run_import(&dir, &raw, &[]);

    assert_eq!(first.status.code(), Some(3));
    assert_eq!(first.stdout, second.stdout);
    let evidence: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(evidence["evidence_origin"], "IMPORTED_UNAUTHENTICATED_JSON");
    assert_eq!(evidence["status"], "UNVERIFIED");
    assert_eq!(evidence["api_observation_proof"], "UNVERIFIED");
    assert_eq!(evidence["core_verdict_impact"], "NONE");
    assert_eq!(evidence["software_correctness_claim"], "NONE");

    let ev_file = dir.0.join("imported_evidence.json");
    fs::write(&ev_file, &first.stdout).unwrap();
    let verify = Command::new(BIN)
        .args([
            "verify-ci-evidence",
            "--evidence",
            ev_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(3));
    let verify_stdout = String::from_utf8(verify.stdout).unwrap();
    assert!(verify_stdout.contains("VALID_UNAUTHENTICATED_CI_IMPORT"));
    assert!(verify_stdout.contains("does not prove whole-software correctness"));

    // Tampered evidence fails closed with exit 4.
    let mut tampered = evidence;
    tampered["status"] = json!("OBSERVED_CI_PASS");
    let tampered_file = dir.0.join("tampered.json");
    fs::write(&tampered_file, tampered.to_string()).unwrap();
    let verify_tampered = Command::new(BIN)
        .args([
            "verify-ci-evidence",
            "--evidence",
            tampered_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(verify_tampered.status.code(), Some(4));
    assert!(verify_tampered.stdout.is_empty());
}

#[test]
fn cli_adversarial_exit_codes_and_symlink_rejection() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new();

    // Skipped required job -> exit 1, empty stdout.
    let mut skipped = valid_bundle();
    skipped["jobs_pages"][0]["jobs"][0]["conclusion"] = json!("skipped");
    let out = run_import(&dir, &skipped.to_string(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_SKIPPED"));

    // Cancelled required step -> exit 1, empty stdout.
    let mut cancelled = valid_bundle();
    cancelled["jobs_pages"][0]["jobs"][1]["steps"][0]["conclusion"] = json!("cancelled");
    let out = run_import(&dir, &cancelled.to_string(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_CANCELLED"));

    // Pending run -> exit 3, empty stdout (never emits a verified or admitted record).
    let mut pending = valid_bundle();
    pending["attempt_response"]["status"] = json!("in_progress");
    pending["attempt_response"]["conclusion"] = Value::Null;
    let out = run_import(&dir, &pending.to_string(), &[]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_PENDING_OR_INCOMPLETE"));

    // Private repo without --allow-private -> exit 4, empty stdout.
    let mut priv_bundle = valid_bundle();
    priv_bundle["repository_response"]["private"] = json!(true);
    priv_bundle["repository_response"]["visibility"] = json!("private");
    let out = run_import(&dir, &priv_bundle.to_string(), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_PRIVATE_ACCESS_DENIED"));

    // Private repo WITH --allow-private -> admitted as UNVERIFIED (exit 3).
    let out = run_import(&dir, &priv_bundle.to_string(), &["--allow-private"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(!out.stdout.is_empty());

    // Symlinked bundle rejected with exit 2.
    let real_file = dir.0.join("real.json");
    let link_file = dir.0.join("link.json");
    fs::write(&real_file, valid_bundle().to_string()).unwrap();
    symlink(&real_file, &link_file).unwrap();
    let out = Command::new(BIN)
        .args([
            "import-github-ci",
            "--bundle",
            link_file.to_str().unwrap(),
            "--repository",
            REPO,
            "--commit",
            SHA,
            "--workflow",
            WORKFLOW,
            "--require-job",
            "oss-foundation",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    // Invalid CLI args (missing --require-job, bad step format, bad token-env) -> exit 2.
    let out = Command::new(BIN)
        .args([
            "observe-github-ci",
            "--repository",
            REPO,
            "--commit",
            SHA,
            "--workflow",
            WORKFLOW,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = Command::new(BIN)
        .args([
            "observe-github-ci",
            "--repository",
            REPO,
            "--commit",
            SHA,
            "--workflow",
            WORKFLOW,
            "--require-job",
            "oss-foundation",
            "--token-env",
            "AIVOGT_NONEXISTENT_TOKEN_VAR_FOR_TEST",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_INVALID_TOKEN_POLICY"));
}

#[test]
fn does_not_execute_target_or_leak_ambient_tokens() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let shim = dir.0.join("bin");
    fs::create_dir(&shim).unwrap();
    let marker = dir.0.join("unexpected-exec");
    for tool in ["git", "curl", "sh"] {
        let script = shim.join(tool);
        fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let bundle_path = dir.0.join("bundle.json");
    fs::write(&bundle_path, valid_bundle().to_string()).unwrap();

    let ambient_a = "ghp_AmbientTokenMustNotLeakA123456";
    let ambient_b = "github_pat_AmbientTokenMustNotLeakB7890";
    let out = Command::new(BIN)
        .env("PATH", format!("{}:/usr/bin:/bin", shim.display()))
        .env("GITHUB_TOKEN", ambient_a)
        .env("GH_TOKEN", ambient_b)
        .args([
            "import-github-ci",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--repository",
            REPO,
            "--repo-id",
            &REPO_ID.to_string(),
            "--commit",
            SHA,
            "--workflow",
            WORKFLOW,
            "--require-job",
            "oss-foundation",
            "--require-job",
            "core-candidate",
        ])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(3));
    assert!(
        !marker.exists(),
        "import-github-ci must not execute external commands"
    );
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout_s.contains(ambient_a) && !stdout_s.contains(ambient_b));
    assert!(!stderr_s.contains(ambient_a) && !stderr_s.contains(ambient_b));
}

#[test]
fn cli_enforces_p3c2a_contradiction_ref_normalization_and_post_jobs_snapshot() {
    let dir = TempDir::new();

    // 1. Contradictory run_response (failure) vs attempt_response (success) -> exit 1, no stdout.
    let mut contradictory = valid_bundle();
    contradictory["run_response"]["conclusion"] = json!("failure");
    let out = run_import(&dir, &contradictory.to_string(), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_FAILED"));

    // 2. Valid @main ref-qualified workflow path -> admitted as UNVERIFIED (exit 3) with canonical bare workflow_path.
    let mut ref_ok = valid_bundle();
    let qualified = format!("{WORKFLOW}@main");
    ref_ok["runs_pages"][0]["workflow_runs"][0]["path"] = json!(qualified);
    ref_ok["run_response"]["path"] = json!(qualified);
    ref_ok["attempt_response"]["path"] = json!(qualified);
    let out = run_import(&dir, &ref_ok.to_string(), &[]);
    assert_eq!(out.status.code(), Some(3));
    let ev: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ev["workflow_path"], WORKFLOW);
    assert_eq!(ev["evidence_origin"], "IMPORTED_UNAUTHENTICATED_JSON");
    assert_eq!(ev["status"], "UNVERIFIED");
    let ev_file = dir.0.join("ref_qualified_evidence.json");
    fs::write(&ev_file, &out.stdout).unwrap();
    let verify = Command::new(BIN)
        .args([
            "verify-ci-evidence",
            "--evidence",
            ev_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(3));

    // 3. Malformed @ref -> exit 4, empty stdout.
    let mut ref_bad = valid_bundle();
    let bad_path = format!("{WORKFLOW}@../escape");
    ref_bad["runs_pages"][0]["workflow_runs"][0]["path"] = json!(bad_path);
    ref_bad["run_response"]["path"] = json!(bad_path);
    ref_bad["attempt_response"]["path"] = json!(bad_path);
    let out = run_import(&dir, &ref_bad.to_string(), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());

    // 4. Post-jobs snapshot shows superseded rerun attempt 2 (in_progress) -> exit 4, empty stdout.
    let mut post_race = valid_bundle();
    let mut superseded = post_race["run_response"].clone();
    superseded["run_attempt"] = json!(2);
    superseded["status"] = json!("in_progress");
    superseded["conclusion"] = Value::Null;
    post_race["post_jobs_run_response"] = superseded;
    let out = run_import(&dir, &post_race.to_string(), &[]);
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CI_EVIDENCE_ATTEMPT_MISMATCH"));
}
