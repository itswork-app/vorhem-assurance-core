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
        "vorhem_checkout_trigger_{}_{}",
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
        repo_name_override: Some("example-org/checkout-trigger".into()),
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

const C: &str = "VORHEM-REPO-009";
const T: &str = "VORHEM-REPO-010";
const W: &str = ".github/workflows/ci.yml";
fn workflow(on: &str, step: &str) -> String {
    format!("name: CI\non: {on}\npermissions: {{}}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{step}")
}
fn checkout(action: &str, key: &str, value: &str) -> String {
    format!("      - uses: {action}\n        with:\n          {key}: {value}\n")
}
#[test]
fn literal_checkout_inputs() {
    for (action, v, expected) in [
        ("actions/checkout@v4", "false", RuleOutcome::Pass),
        ("actions/checkout@v4", "'false'", RuleOutcome::Pass),
        ("actions/checkout@v4", "'TRUE'", RuleOutcome::Fail),
        ("Actions/Checkout@v4", "true", RuleOutcome::Fail),
        ("ACTIONS/CHECKOUT@v4", "'FaLsE'", RuleOutcome::Pass),
        ("actions/checkout@v4", "null", RuleOutcome::Unverified),
        (
            "actions/checkout@v4",
            "${{ inputs.persist }}",
            RuleOutcome::Unverified,
        ),
        ("actions/checkout", "false", RuleOutcome::Unverified),
        ("actions/checkout@", "true", RuleOutcome::Unverified),
        ("actions/checkout@v4@junk", "false", RuleOutcome::Unverified),
        (
            "actions/checkout@${{ inputs.ref }}",
            "false",
            RuleOutcome::Unverified,
        ),
        ("example/checkout@v4", "true", RuleOutcome::NotApplicable),
    ] {
        let w = workflow("push", &checkout(action, "persist-credentials", v));
        assert_eq!(outcome(&scan(&[(W, &w)]), C), expected, "{action} {v}");
    }
}
#[test]
fn unknown_checkout_and_mixed() {
    let good = checkout("actions/checkout@v4", "persist-credentials", "false");
    let w = workflow("push", &format!("{good}      - uses: false\n"));
    assert_eq!(outcome(&scan(&[(W, &w)]), C), RuleOutcome::Partial);
    for step in [
        "      - uses: false\n",
        "      - uses: ${{ inputs.action }}\n",
        "      - {}\n",
        "      - uses: actions/checkout@v4\n",
    ] {
        let w = workflow("push", step);
        assert_eq!(outcome(&scan(&[(W, &w)]), C), RuleOutcome::Unverified);
    }
}
#[test]
fn trigger_shapes() {
    for (on, expected) in [
        ("push", RuleOutcome::Pass),
        ("[push, issue_comment]", RuleOutcome::Partial),
        (
            "{workflow_run: {workflows: [CI], types: [completed]}}",
            RuleOutcome::Partial,
        ),
        ("null", RuleOutcome::Unverified),
        ("true", RuleOutcome::Unverified),
        ("[]", RuleOutcome::Unverified),
        ("{}", RuleOutcome::Unverified),
        ("[push, false]", RuleOutcome::Unverified),
        ("typo_event", RuleOutcome::Unverified),
        ("{pull_request_target: false}", RuleOutcome::Unverified),
        ("!x push", RuleOutcome::Unverified),
        ("{push: {branches: [main]}}", RuleOutcome::Pass),
        ("{schedule: [{cron: '0 0 * * *'}]}", RuleOutcome::Pass),
    ] {
        assert_eq!(
            outcome(&scan(&[(W, &workflow(on, "      - run: echo ok\n"))]), T),
            expected,
            "{on}"
        );
    }
}
#[test]
fn exact_head_expression_not_substring() {
    for (action, reference, expected) in [
        (
            "Actions/Checkout@v4",
            "${{ github.event.pull_request.head.sha }}",
            RuleOutcome::Fail,
        ),
        (
            "actions/checkout@v4",
            "${{github.event.pull_request.head.ref}}",
            RuleOutcome::Fail,
        ),
        (
            "actions/checkout@v4",
            "github.event.pull_request.head.sha",
            RuleOutcome::Partial,
        ),
        (
            "actions/checkout@v4",
            "${{ github.event.pull_request.head.sha_extra }}",
            RuleOutcome::Partial,
        ),
        (
            "actions/checkout@v4",
            "\"${{ 'github.event.pull_request.head.sha' }}\"",
            RuleOutcome::Partial,
        ),
        (
            "actions/checkout@",
            "${{ github.event.pull_request.head.sha }}",
            RuleOutcome::Partial,
        ),
    ] {
        let w = workflow("pull_request_target", &checkout(action, "ref", reference));
        assert_eq!(
            outcome(&scan(&[(W, &w)]), T),
            expected,
            "{action} {reference}"
        );
    }
}
#[test]
fn strict_workflow_selection() {
    let w = workflow(
        "push",
        &checkout("actions/checkout@v4", "persist-credentials", "false"),
    );
    let tagged = workflow(
        "!x push",
        &checkout("actions/checkout@v4", "persist-credentials", "false"),
    );
    for report in [
        scan(&[(W, &tagged)]),
        scan(&[(W, &w), (".github/workflows/CI.yml", &w)]),
        scan(&[(W, "name: CI\non: push\n")]),
    ] {
        assert_eq!(outcome(&report, C), RuleOutcome::Unverified);
        assert_eq!(outcome(&report, T), RuleOutcome::Unverified);
    }
    #[cfg(unix)]
    {
        let report = scan(&[(W, &w), (".github/workflows/other.yml", "@symlink:ci.yml")]);
        assert_eq!(outcome(&report, C), RuleOutcome::Unverified);
        assert_eq!(outcome(&report, T), RuleOutcome::Unverified);
    }
}
#[test]
fn mixed_failure_claims_only_accepted() {
    use vorhem_assurance_core::model::EvidenceDisposition;
    let w = workflow(
        "push",
        &format!(
            "{}      - uses: false\n",
            checkout("actions/checkout@v4", "persist-credentials", "true")
        ),
    );
    let r = scan(&[(W, &w)]);
    let p = workflow("push", "      - run: echo ok\n")
        .replace("permissions: {}", "permissions: write-all")
        .replace("  build:\n", "  build:\n    permissions: invalid\n");
    let rp = scan(&[(W, &p)]);
    let h = workflow(
        "pull_request_target",
        &checkout(
            "actions/checkout@v4",
            "ref",
            "${{ github.event.pull_request.head.sha }}",
        ),
    );
    let invalid = workflow("null", "      - run: echo ok\n");
    let rt = scan(&[(W, &h), (".github/workflows/other.yml", &invalid)]);
    for (report, id) in [
        (&r, C),
        (&r, "VORHEM-REPO-008"),
        (&rp, "VORHEM-REPO-007"),
        (&rt, T),
    ] {
        let rule = report.rules.iter().find(|r| r.rule_id == id).unwrap();
        assert_eq!(rule.outcome, RuleOutcome::Fail);
        assert!(report
            .evidence
            .iter()
            .filter(|e| rule.evidence_refs.contains(&e.evidence_id))
            .all(|e| e.disposition == EvidenceDisposition::Accepted));
        assert!(report.evidence.iter().any(|e| e.rule_id == id
            && e.disposition != EvidenceDisposition::Accepted
            && !rule.evidence_refs.contains(&e.evidence_id)));
    }
}
