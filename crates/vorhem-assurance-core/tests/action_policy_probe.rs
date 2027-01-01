use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
use vorhem_assurance_core::{
    engine::{scan_repository, ScanOptions},
    model::{AssuranceReport, ResourceLimits, RuleOutcome},
    validate_report_str,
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
        "vorhem_action_policy_{}_{}",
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
        repo_name_override: Some("example-org/action-policy".into()),
        repository_id: None,
        limits: ResourceLimits::default(),
    });
    let raw = serde_json::to_string(&r).unwrap();
    validate_report_str(&raw).unwrap();
    vorhem_assurance_core::source_verify::verify_source_report(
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

const P: &str = "VORHEM-REPO-007";
const A: &str = "VORHEM-REPO-008";
const W: &str = ".github/workflows/ci.yml";
fn workflow(root: &str, job: &str, step: &str) -> String {
    format!("name: CI\non: push\n{root}jobs:\n  build:\n{job}    runs-on: ubuntu-latest\n    steps:\n      - {step}\n")
}
#[test]
fn scoped_permission_values() {
    for (root, expected) in [
        ("permissions: {}\n", RuleOutcome::Pass),
        ("permissions: read-all\n", RuleOutcome::Pass),
        ("permissions: write-all\n", RuleOutcome::Fail),
        ("permissions: null\n", RuleOutcome::Unverified),
        ("permissions: {made-up: read}\n", RuleOutcome::Unverified),
        ("permissions: {made-up: write}\n", RuleOutcome::Unverified),
        ("permissions: {id-token: read}\n", RuleOutcome::Unverified),
        ("permissions: {id-token: write}\n", RuleOutcome::Fail),
        (
            "permissions: {vulnerability-alerts: write}\n",
            RuleOutcome::Unverified,
        ),
        (
            "permissions: {contents: read, issues: none}\n",
            RuleOutcome::Pass,
        ),
    ] {
        assert_eq!(
            outcome(&scan(&[(W, &workflow(root, "", "run: echo ok"))]), P),
            expected,
            "{root}"
        );
    }
}
#[test]
fn permission_override_and_invalid_declaration() {
    for (root, job, expected) in [
        (
            "permissions: banana\n",
            "    permissions: {}\n",
            RuleOutcome::Partial,
        ),
        (
            "permissions: {}\n",
            "    permissions: {contents: banana}\n",
            RuleOutcome::Partial,
        ),
        (
            "permissions: {}\n",
            "    permissions: {contents: write}\n",
            RuleOutcome::Fail,
        ),
        (
            "permissions: write-all\n",
            "    permissions: {}\n",
            RuleOutcome::Fail,
        ),
        ("", "    permissions: {}\n", RuleOutcome::Pass),
        ("", "", RuleOutcome::Unverified),
    ] {
        assert_eq!(
            outcome(&scan(&[(W, &workflow(root, job, "run: echo ok"))]), P),
            expected
        );
    }
}
#[test]
fn literal_reference_shape_and_digest() {
    let sha = "a".repeat(40);
    let digest = "b".repeat(64);
    for (reference, expected) in [
        (format!("owner/action@{sha}"), RuleOutcome::Pass),
        (
            format!("owner/action@{}", sha.to_uppercase()),
            RuleOutcome::Unverified,
        ),
        ("owner/action@v3".into(), RuleOutcome::Fail),
        (format!("owner@{sha}"), RuleOutcome::Unverified),
        (format!("owner/action/path@{sha}"), RuleOutcome::Pass),
        (
            format!("owner/action/../other@{sha}"),
            RuleOutcome::Unverified,
        ),
        ("./local/action".into(), RuleOutcome::NotApplicable),
        ("../local/action".into(), RuleOutcome::Unverified),
        (
            format!("docker://alpine@sha256:{digest}"),
            RuleOutcome::Pass,
        ),
        ("docker://alpine@sha256:abc".into(), RuleOutcome::Unverified),
        (
            format!("docker://@sha256:{digest}"),
            RuleOutcome::Unverified,
        ),
        ("docker://alpine:3".into(), RuleOutcome::Fail),
        ("false".into(), RuleOutcome::Unverified),
    ] {
        assert_eq!(
            outcome(
                &scan(&[(
                    W,
                    &workflow("permissions: {}\n", "", &format!("uses: {reference}"))
                )]),
                A
            ),
            expected,
            "{reference}"
        );
    }
}
#[test]
fn reusable_reference_only_at_workflow_path() {
    let sha = "a".repeat(40);
    for (reference, expected) in [
        (
            format!("owner/repo/.github/workflows/build.yml@{sha}"),
            RuleOutcome::Pass,
        ),
        (
            "owner/repo/.github/workflows/build.yml@v1".into(),
            RuleOutcome::Fail,
        ),
        (format!("owner/repo@{sha}"), RuleOutcome::Unverified),
        ("42".into(), RuleOutcome::Unverified),
        (
            "./.github/workflows/build.yml".into(),
            RuleOutcome::NotApplicable,
        ),
    ] {
        let w = format!("name: CI\non: push\npermissions: {{}}\njobs:\n  build:\n    permissions: {{}}\n    uses: {reference}\n");
        assert_eq!(outcome(&scan(&[(W, &w)]), A), expected);
    }
}
#[test]
fn malformed_or_ambiguous_workflows() {
    let sha = "a".repeat(40);
    let w = workflow(
        "permissions: {}\n",
        "",
        &format!("uses: owner/action@{sha}"),
    );
    for r in [
        scan(&[(W, "name: CI\non: push\npermissions: {}\n")]),
        scan(&[(
            W,
            "name: CI\non: push\npermissions: {}\njobs: {build: false}\n",
        )]),
        scan(&[(
            W,
            &workflow(
                "permissions: !custom {}\n",
                "",
                &format!("uses: owner/action@{sha}"),
            ),
        )]),
        scan(&[(W, &w), (".github/workflows/CI.yml", &w)]),
    ] {
        assert_eq!(outcome(&r, P), RuleOutcome::Unverified);
        assert_eq!(outcome(&r, A), RuleOutcome::Unverified);
    }
    #[cfg(unix)]
    {
        let r = scan(&[(W, &w), (".github/workflows/hidden.yml", "@symlink:ci.yml")]);
        assert_eq!(outcome(&r, P), RuleOutcome::Unverified);
        assert_eq!(outcome(&r, A), RuleOutcome::Unverified);
    }
}
#[test]
fn malformed_action_graph_has_no_positive_absence_or_pin() {
    let sha = "a".repeat(40);
    for w in [
        "name: CI\non: push\njobs: {build: {}}\n".into(),
        "name: CI\non: push\njobs: {build: {steps: []}}\n".into(),
        "name: CI\non: push\njobs: {build: {steps: [{}]}}\n".into(),
        workflow(
            "permissions: {}\n",
            "",
            &format!("uses: docker://:@sha256:{}", "b".repeat(64)),
        ),
        workflow(
            "permissions: {}\n",
            &format!("    uses: owner/repo/.github/workflows/build.yml@{sha}\n"),
            &format!("uses: owner/action@{sha}"),
        ),
    ] {
        assert_eq!(outcome(&scan(&[(W, &w)]), A), RuleOutcome::Unverified);
    }
}
