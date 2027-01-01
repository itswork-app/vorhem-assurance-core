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
        "vorhem_ci_decl_{}_{}",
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
        repo_name_override: Some("example-org/ci-declaration".into()),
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

const DEP: &str = "VORHEM-REPO-005";
const CI: &str = "VORHEM-REPO-006";
const D: &str = ".github/dependabot.yml";
const W: &str = ".github/workflows/ci.yml";
const CONFIG: &str = "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n";
fn workflow(step: &str) -> String {
    format!("name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - {step}\n")
}
#[test]
fn valid_and_absent_controls() {
    let w = workflow("run: cargo test --workspace");
    let r = scan(&[(D, CONFIG), (W, &w)]);
    assert_eq!(outcome(&r, DEP), RuleOutcome::Pass);
    assert_eq!(outcome(&r, CI), RuleOutcome::Pass);
    let r = scan(&[]);
    assert_eq!(outcome(&r, DEP), RuleOutcome::Fail);
    assert_eq!(outcome(&r, CI), RuleOutcome::Fail);
}
#[test]
fn dependabot_bad_version_interval_and_tag() {
    for data in [
        CONFIG.replace("version: 2", "version: 99"),
        CONFIG.replace("weekly", "banana"),
    ] {
        assert_eq!(outcome(&scan(&[(D, &data)]), DEP), RuleOutcome::Partial);
    }
    let tag = CONFIG.replace("version: 2", "version: !custom 2");
    assert_eq!(outcome(&scan(&[(D, &tag)]), DEP), RuleOutcome::Unverified);
}
#[cfg(target_os = "linux")]
#[test]
fn dependabot_excluded_candidates() {
    for files in [
        vec![("fixture.yml", CONFIG), (D, "@symlink:../fixture.yml")],
        vec![
            (D, CONFIG),
            (".github/DEPENDABOT.YML", "@symlink:dependabot.yml"),
        ],
    ] {
        assert_eq!(outcome(&scan(&files), DEP), RuleOutcome::Unverified);
    }
}
#[cfg(target_os = "linux")]
#[test]
fn workflow_excluded_candidates() {
    let w = workflow("run: cargo test");
    for files in [
        vec![
            ("fixture.yml", w.as_str()),
            (W, "@symlink:../../fixture.yml"),
        ],
        vec![
            (W, w.as_str()),
            (".github/workflows/CI.YML", "@symlink:ci.yml"),
        ],
        vec![
            (W, w.as_str()),
            (".github/workflows/other.yml", "@symlink:ci.yml"),
        ],
    ] {
        assert_eq!(outcome(&scan(&files), CI), RuleOutcome::Unverified);
    }
    assert_eq!(
        outcome(&scan(&[(W, &w), ("other", "@symlink:README.fixture")]), CI),
        RuleOutcome::Pass
    );
}
#[test]
fn ci_declaration_is_not_substring_or_reporter() {
    for step in [
        "run: echo cargo test",
        "run: |\n          # cargo test",
        "run: cargo tester",
        "run: CARGO TEST",
        "run: cargo nextest list",
        "run: cargo test --no-run",
        "uses: dorny/test-reporter@v2",
    ] {
        let w = workflow(step);
        assert_eq!(
            outcome(&scan(&[(W, &w)]), CI),
            RuleOutcome::Partial,
            "{step}"
        );
    }
    let w = workflow("run: cargo nextest run");
    assert_eq!(outcome(&scan(&[(W, &w)]), CI), RuleOutcome::Pass);
}
#[test]
fn ci_explicit_tags_not_proven() {
    let w = workflow("run: !custom cargo test");
    assert_eq!(outcome(&scan(&[(W, &w)]), CI), RuleOutcome::Unverified);
}

#[test]
fn bounded_tool_execution_options_exclude_nonexecution_modes() {
    for cmd in [
        "go test -c",
        "go test -c=true",
        "go test -count=0",
        "go test -count 0",
        "go test -list Foo",
        "go test -test.list=Foo",
        "go test -args -c",
        "go test -run",
        "ctest -N",
        "ctest -NV",
        "ctest --show-only=json-v1",
        "ctest --show-only",
        "ctest --test-dir",
        "pytest --co",
        "python -m pytest --collect-only",
        "pytest --collectonly",
        "pytest --setup-only",
        "pytest --setup-plan",
        "pytest --fixtures",
        "pytest --fixtures-per-test",
        "pytest --unknown-mode",
        "pytest --maxfail",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(
            outcome(&scan(&[(W, &w)]), CI),
            RuleOutcome::Partial,
            "{cmd}"
        );
    }
    for cmd in [
        "go test",
        "go test -v -race -count=1 ./...",
        "go test ./... -run TestFixture",
        "ctest",
        "ctest --test-dir build --output-on-failure -j2",
        "ctest -V -C Release",
        "pytest",
        "pytest -q tests/test_fixture.py",
        "python -m pytest -vv --maxfail=1 tests",
        "cargo test --workspace",
        "cargo nextest run",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(outcome(&scan(&[(W, &w)]), CI), RuleOutcome::Pass, "{cmd}");
    }
}

#[test]
fn ctest_parallel_optional_level_retains_nonexecution_denial() {
    for cmd in [
        "ctest -j",
        "ctest --parallel",
        "ctest -j --output-on-failure",
        "ctest --parallel --output-on-failure",
        "ctest --test-dir build -j",
        "ctest -j -V",
        "ctest -j 2",
        "ctest -j2",
        "ctest --parallel 2",
        "ctest -j 0",
        "ctest -j0",
        "ctest --parallel 0",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(outcome(&scan(&[(W, &w)]), CI), RuleOutcome::Pass, "{cmd}");
    }
    for cmd in [
        "ctest -j=2",
        "ctest --parallel=2",
        "ctest --parallel=0",
        "ctest -j abc",
        "ctest --parallel abc",
        "ctest -j=abc",
        "ctest --parallel=",
        "ctest -j -1",
        "ctest -j18446744073709551616",
        "ctest -j -N",
        "ctest --parallel --show-only=json-v1",
        "ctest -j2 -N",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(
            outcome(&scan(&[(W, &w)]), CI),
            RuleOutcome::Partial,
            "{cmd}"
        );
    }
}

#[test]
fn ctest_parallel_numeric_sign_and_supported_grammar() {
    for cmd in [
        "ctest -j +2",
        "ctest --parallel +2",
        "ctest -j+2",
        "ctest -j +0",
        "ctest --parallel +0",
        "ctest -j+0",
        "ctest -j+0002",
        "ctest -j +0002",
        "ctest --parallel +0002",
        "ctest -j +2 --output-on-failure",
        "ctest --parallel +2 -V",
        "ctest -j+4294967296",
        "ctest -j+18446744073709551615",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(outcome(&scan(&[(W, &w)]), CI), RuleOutcome::Pass, "{cmd}");
    }
    for cmd in [
        "ctest -j=+2",
        "ctest --parallel=+2",
        "ctest -j=0",
        "ctest --parallel=abc",
        "ctest -j +",
        "ctest --parallel +",
        "ctest -j+",
        "ctest -j ++2",
        "ctest -j++2",
        "ctest --parallel +-2",
        "ctest -j -1",
        "ctest -j-1",
        "ctest -j+18446744073709551616",
        "ctest --parallel +18446744073709551616",
        "ctest --parallel +12a",
        "ctest -j+2 -N",
        "ctest --parallel +2 --show-only=json-v1",
        "ctest --parallel +2 --unknown-mode",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        assert_eq!(
            outcome(&scan(&[(W, &w)]), CI),
            RuleOutcome::Partial,
            "{cmd}"
        );
    }
}
