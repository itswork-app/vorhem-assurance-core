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
        "aivogt_ci_decl_{}_{}",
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

const DEP: &str = "AIVOGT-REPO-005";
const CI: &str = "AIVOGT-REPO-006";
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

const PUB: &str = "AIVOGT-REPO-004";
const PUBSPEC: &str = "name: demo\nenvironment:\n  sdk: '>=3.6.0 <4.0.0'\n";
const PUBLOCK: &str = "packages: {}\nsdks:\n  dart: '>=3.6.0 <4.0.0'\n";

#[test]
fn dart_pub_same_directory_pair_and_distinct_nested_pair() {
    let r = scan(&[("pubspec.yaml", PUBSPEC), ("pubspec.lock", PUBLOCK)]);
    assert_eq!(outcome(&r, PUB), RuleOutcome::Pass);
    assert!(r.evidence.iter().any(|e| e.rule_id == PUB
        && e.source_locator.path.as_deref() == Some("pubspec.yaml")
        && e.content_sha256.is_some()));
    assert!(r.evidence.iter().any(|e| e.rule_id == PUB
        && e.source_locator.path.as_deref() == Some("pubspec.lock")
        && e.content_sha256.is_some()));
    let r = scan(&[
        ("packages/a/pubspec.yaml", PUBSPEC),
        ("packages/a/pubspec.lock", PUBLOCK),
        ("apps/b/pubspec.yaml", PUBSPEC),
        ("apps/b/pubspec.lock", PUBLOCK),
    ]);
    assert_eq!(outcome(&r, PUB), RuleOutcome::Pass);
}

#[test]
fn dart_pub_missing_or_parent_lock_is_unverified_not_an_app_failure() {
    for files in [
        vec![("pubspec.yaml", PUBSPEC)],
        vec![
            ("pubspec.yaml", PUBSPEC),
            ("pubspec.lock", PUBLOCK),
            ("example/pubspec.yaml", PUBSPEC),
        ],
        vec![("pubspec.lock", PUBLOCK), ("app/pubspec.yaml", PUBSPEC)],
        vec![
            ("pubspec.yaml", PUBSPEC),
            ("Cargo.toml", "[package]\nname='x'\nversion='0.1.0'\n"),
            ("Cargo.lock", "version=4"),
        ],
        vec![("pubspec.yaml", PUBSPEC), ("PUBSPEC.LOCK", PUBLOCK)],
    ] {
        assert_eq!(
            outcome(&scan(&files), PUB),
            RuleOutcome::Unverified,
            "{files:?}"
        );
    }
}

#[test]
fn dart_pub_manifest_and_lock_ambiguous_shapes_fail_closed() {
    for manifest in [
        "name: [demo]",
        "name: demo\nname: evil",
        "name: !custom demo",
        "name: Demo",
        "name: demo\nworkspace: [app]",
        "name: demo\nresolution: workspace",
        "name: &alias demo\nversion: *alias",
        "name: demo\n---\nname: other",
    ] {
        let r = scan(&[("pubspec.yaml", manifest), ("pubspec.lock", PUBLOCK)]);
        assert_eq!(outcome(&r, PUB), RuleOutcome::Unverified, "{manifest}");
    }
    for lock in [
        "",
        "garbage",
        "packages: 0\nsdks: {}",
        "packages: {}\nsdks: []",
        "packages: {}\npackages: {}\nsdks: {}",
        "packages: !custom {}\nsdks: {}",
    ] {
        assert_eq!(
            outcome(
                &scan(&[("pubspec.yaml", PUBSPEC), ("pubspec.lock", lock)]),
                PUB
            ),
            RuleOutcome::Unverified,
            "{lock}"
        );
    }
    for extra in [
        "pubspec_overrides.yaml",
        "PUBSPEC_OVERRIDES.YAML",
        "PUBSPEC.YAML",
        "PUBSPEC.LOCK",
    ] {
        let r = scan(&[
            ("pubspec.yaml", PUBSPEC),
            ("pubspec.lock", PUBLOCK),
            (extra, "name: demo"),
        ]);
        assert_eq!(outcome(&r, PUB), RuleOutcome::Unverified, "{extra}");
    }
    assert_eq!(
        outcome(&scan(&[("PUBSPEC.YAML", PUBSPEC)]), PUB),
        RuleOutcome::Unverified
    );
}

#[cfg(unix)]
#[test]
fn dart_pub_excluded_symlink_candidates_fail_closed() {
    for files in [
        vec![
            ("pubspec.yaml", "@symlink:actual.yaml"),
            ("actual.yaml", PUBSPEC),
            ("pubspec.lock", PUBLOCK),
        ],
        vec![
            ("pubspec.yaml", PUBSPEC),
            ("pubspec.lock", "@symlink:actual.lock"),
            ("actual.lock", PUBLOCK),
        ],
        vec![
            ("pubspec.yaml", PUBSPEC),
            ("pubspec.lock", PUBLOCK),
            ("pubspec_overrides.yaml", "@symlink:missing"),
        ],
        vec![
            ("pubspec.yaml", PUBSPEC),
            ("pubspec.lock", PUBLOCK),
            ("PUBSPEC.YAML", "@symlink:pubspec.yaml"),
        ],
    ] {
        assert_eq!(
            outcome(&scan(&files), PUB),
            RuleOutcome::Unverified,
            "{files:?}"
        );
    }
}

#[test]
fn flutter_and_dart_direct_test_declarations_are_supported() {
    for (cmd, pattern) in [
        ("flutter test", "flutter_test"),
        (
            "flutter test --dart-define=LK_TEST_SINGLE_PC=false",
            "flutter_test",
        ),
        (
            "flutter test --dart-define=NAME=value --no-pub --coverage -j 1 test",
            "flutter_test",
        ),
        (
            "flutter test --concurrency=2 test/foo_test.dart",
            "flutter_test",
        ),
        (
            "flutter test integration_test/app_test.dart",
            "flutter_test",
        ),
        ("dart test", "dart_test"),
        ("dart test --concurrency 3 test/foo_test.dart", "dart_test"),
    ] {
        let r = scan(&[(W, &workflow(&format!("run: {cmd}")))]);
        assert_eq!(outcome(&r, CI), RuleOutcome::Pass, "{cmd}");
        assert!(
            r.evidence.iter().any(|ev| ev.rule_id == CI
                && ev.facts.get("pattern_id")
                    == Some(&aivogt_assurance_core::model::FactValue::String(
                        pattern.into()
                    ))),
            "{cmd}"
        );
    }
}

#[test]
fn flutter_and_dart_nonexecution_or_ambiguous_commands_not_affirmative() {
    for cmd in [
        "flutter test --help",
        "flutter test --version",
        "flutter test --list",
        "flutter test --dry-run",
        "flutter test --no-run",
        "flutter tester",
        "dart test --help",
        "dart test --list",
        "dart test --dry-run",
        "dart test --dart-define=X=y",
        "flutter test --dart-define=NAME",
        "flutter test --dart-define=NAME=",
        "flutter test --dart-define==value",
        "flutter test --dart-define=1NAME=x",
        "flutter test -j",
        "flutter test -j 0",
        "flutter test -j -1",
        "flutter test --concurrency=0",
        "flutter test --concurrency=invalid",
        "flutter test --concurrency=4294967296",
        "flutter test --unknown",
        "flutter test -- --help",
        "flutter test test/../evil.dart",
        "dart test integration_test/a.dart",
        "echo flutter test",
        "flutter test && echo pass",
        "flutter test $INPUT",
    ] {
        let r = scan(&[(W, &workflow(&format!("run: \"{cmd}\"")))]);
        assert_eq!(outcome(&r, CI), RuleOutcome::Partial, "{cmd}");
    }
}

#[test]
fn flutter_mixed_test_roots_are_not_affirmative() {
    for cmd in [
        "flutter test test/widget_test.dart integration_test/app_test.dart",
        "flutter test integration_test/app_test.dart --no-pub test/widget_test.dart",
        "flutter test test integration_test",
        "flutter test integration_test/ test/",
    ] {
        let w = workflow(&format!("run: {cmd}"));
        let r = scan(&[
            (W, &w),
            ("test/widget_test.dart", "// synthetic widget test"),
            (
                "integration_test/app_test.dart",
                "// synthetic integration test",
            ),
        ]);
        assert_eq!(outcome(&r, CI), RuleOutcome::Partial, "{cmd}");
    }
}

#[test]
fn dart_flutter_directory_targets_and_same_root_targets_supported() {
    for (cmd, expected) in [
        ("flutter test test/", RuleOutcome::Pass),
        ("flutter test integration_test/", RuleOutcome::Pass),
        ("dart test test/", RuleOutcome::Pass),
        (
            "flutter test test/sub/ test/widget_test.dart",
            RuleOutcome::Pass,
        ),
        (
            "flutter test integration_test/sub/ integration_test/app_test.dart",
            RuleOutcome::Pass,
        ),
        ("flutter test test//", RuleOutcome::Partial),
        ("flutter test test//sub/", RuleOutcome::Partial),
        ("flutter test test/../", RuleOutcome::Partial),
        ("dart test test/./", RuleOutcome::Partial),
        ("dart test integration_test/", RuleOutcome::Partial),
    ] {
        let w = workflow(&format!("run: {cmd}"));
        let r = scan(&[
            (W, &w),
            ("test/widget_test.dart", "// synthetic widget test"),
            ("test/sub/other_test.dart", "// synthetic widget test"),
            (
                "integration_test/app_test.dart",
                "// synthetic integration test",
            ),
            (
                "integration_test/sub/other_test.dart",
                "// synthetic integration test",
            ),
        ]);
        assert_eq!(outcome(&r, CI), expected, "{cmd}");
    }
}

#[test]
fn bun_literal_declaration_only() {
    for command in ["bun test", "bun run test"] {
        assert_eq!(
            outcome(&scan(&[(W, &workflow(&format!("run: {command}")))]), CI),
            RuleOutcome::Pass
        );
    }
    for command in [
        "bun test --help",
        "bun test --dry-run",
        "bun run test --help",
        "bun test --unknown",
        "bun run test -- list",
        "echo bun test",
        "bun test && echo done",
    ] {
        assert_ne!(
            outcome(&scan(&[(W, &workflow(&format!("run: {command}")))]), CI),
            RuleOutcome::Pass,
            "{command}"
        );
    }
}
