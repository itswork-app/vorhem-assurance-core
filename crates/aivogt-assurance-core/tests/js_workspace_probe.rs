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
fn scan(files: &[(&str, &str)]) -> AssuranceReport {
    let f = Fixture(std::env::temp_dir().join(format!(
        "aivogt_js_workspace_{}_{}",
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
        repo_name_override: Some("example-org/js-workspaces".into()),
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

const ROOT: &str = r#"{"name":"root","private":true,"workspaces":["packages/demo"]}"#;
const MEMBER: &str = r#"{"name":"demo","version":"1.0.0"}"#;
const NPM: &str = "package-lock.json";
const YARN: &str = "yarn.lock";
const PNPM: &str = "pnpm-lock.yaml";
fn result(root: &str, member: &str, lock: &str, extra: &[(&str, &str)]) -> AssuranceReport {
    let mut files = vec![
        ("package.json", root),
        (lock, "# synthetic lock"),
        ("packages/demo/package.json", member),
    ];
    files.extend_from_slice(extra);
    scan(&files)
}
fn outcome(r: &AssuranceReport) -> RuleOutcome {
    r.rules
        .iter()
        .find(|r| r.rule_id == "AIVOGT-REPO-004")
        .unwrap()
        .outcome
}
fn proof(r: &AssuranceReport, lock: &str) {
    assert_eq!(outcome(r), RuleOutcome::Pass);
    for path in ["package.json", "packages/demo/package.json"] {
        assert!(
            r.evidence.iter().any(|e| e.rule_id == "AIVOGT-REPO-004"
                && e.source_locator.path.as_deref() == Some(path)
                && e.content_sha256.is_some()
                && e.parser_status == ParserStatus::Success
                && e.disposition == EvidenceDisposition::Accepted),
            "missing proof {path}"
        );
    }
    assert!(r.evidence.iter().any(|e|e.rule_id=="AIVOGT-REPO-004" && e.source_locator.path.as_deref()==Some(lock) && matches!(e.facts.get("workspace_attribution"),Some(FactValue::String(s)) if s=="explicit_literal_membership") && matches!(e.facts.get("manifest_path"),Some(FactValue::String(s)) if s=="packages/demo/package.json")));
}
#[test]
fn npm_explicit_member() {
    proof(&result(ROOT, MEMBER, NPM, &[]), NPM);
}
#[test]
fn yarn_explicit_member() {
    proof(&result(ROOT, MEMBER, YARN, &[]), YARN);
}
#[test]
fn unrelated() {
    assert_eq!(
        outcome(&result(r#"{"name":"root"}"#, MEMBER, NPM, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn absent_root() {
    assert_eq!(
        outcome(&scan(&[
            (NPM, "{}"),
            ("packages/demo/package.json", MEMBER)
        ])),
        RuleOutcome::Unverified
    );
}
#[test]
fn wrong_member() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":["packages/demolition"]}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn duplicate_keys() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":[],"workspaces":["packages/demo"]}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn invalid_root() {
    assert_eq!(
        outcome(&result(
            r#"{"workspaces":["packages/demo"]"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn invalid_member() {
    assert_eq!(
        outcome(&result(ROOT, "not JSON", NPM, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn glob() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":["packages/*"]}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn wrong_type() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":"packages/demo"}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn yarn_object_unverified() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","private":true,"workspaces":{"packages":["packages/demo"]}}"#,
            MEMBER,
            YARN,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn conflicting_locks() {
    assert_eq!(
        outcome(&result(ROOT, MEMBER, NPM, &[(YARN, "# lock")])),
        RuleOutcome::Unverified
    );
}
#[test]
fn manager_mismatch() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","private":true,"packageManager":"pnpm@10.0.0","workspaces":["packages/demo"]}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn member_manager_mismatch() {
    assert_eq!(
        outcome(&result(
            ROOT,
            r#"{"name":"demo","packageManager":"yarn@4.0.0"}"#,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn child_workspace() {
    assert_eq!(
        outcome(&result(
            ROOT,
            r#"{"name":"demo","workspaces":["inner"]}"#,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn nested_manifest() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            NPM,
            &[
                (
                    "packages/package.json",
                    r#"{"name":"other","workspaces":["demo"]}"#
                ),
                ("packages/package-lock.json", "{}")
            ]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn npmrc_unknown() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            NPM,
            &[(".npmrc", "workspaces=false")]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn competing_pnpm_config() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            NPM,
            &[("pnpm-workspace.yaml", "packages: [other]")]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn pnpm_unsupported_root() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            PNPM,
            &[("pnpm-workspace.yaml", "packages: [packages/demo]")]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn pnpm_unrelated() {
    assert_eq!(
        outcome(&result(ROOT, MEMBER, PNPM, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn local_lock_control() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            NPM,
            &[("packages/demo/package-lock.json", "{}")]
        )),
        RuleOutcome::Pass
    );
}
#[test]
fn standalone_missing_lock_control() {
    assert_eq!(
        outcome(&scan(&[("packages/demo/package.json", MEMBER)])),
        RuleOutcome::Fail
    );
}

#[test]
fn yarn_missing_leaf_version() {
    assert_eq!(
        outcome(&result(ROOT, r#"{"name":"demo"}"#, YARN, &[])),
        RuleOutcome::Unverified
    );
}
#[test]
fn noncanonical_path() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":["packages/demo","packages/../other"]}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn duplicate_leaf_keys() {
    assert_eq!(
        outcome(&result(
            ROOT,
            r#"{"name":"demo","version":"1.0.0","name":"other"}"#,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn json_floating_point_outside_strict_profile() {
    assert_eq!(
        outcome(&result(
            r#"{"name":"root","workspaces":["packages/demo"],"metadata":1.5}"#,
            MEMBER,
            NPM,
            &[]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn oversized_json() {
    let root = format!(
        r#"{{"name":"root","workspaces":["packages/demo"],"description":"{}"}}"#,
        "x".repeat(256 * 1024)
    );
    assert_eq!(
        outcome(&result(&root, MEMBER, NPM, &[])),
        RuleOutcome::Unverified
    );
}

#[cfg(unix)]
#[test]
fn case_variant_excluded_root_alias() {
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            NPM,
            &[("PACKAGE.JSON", "@symlink:package.json")]
        )),
        RuleOutcome::Unverified
    );
}

const PNPM_ROOT: &str = r#"{"name":"root","private":true,"packageManager":"pnpm@11.25.0"}"#;
const PNPM_CFG: &str = "packages: [packages/demo]";
fn pnpm_result(config: &str, extra: &[(&str, &str)]) -> AssuranceReport {
    let mut files = vec![("pnpm-workspace.yaml", config)];
    files.extend_from_slice(extra);
    result(PNPM_ROOT, MEMBER, PNPM, &files)
}
#[test]
fn pnpm_literal_member() {
    let r = pnpm_result(PNPM_CFG, &[]);
    proof(&r, PNPM);
    assert!(r.evidence.iter().any(|e| e.rule_id == "AIVOGT-REPO-004"
        && e.source_locator.path.as_deref() == Some("pnpm-workspace.yaml")
        && e.content_sha256.is_some()
        && e.parser_status == ParserStatus::Success
        && e.disposition == EvidenceDisposition::Accepted));
}
#[test]
fn pnpm_shared_explicit_true() {
    proof(
        &pnpm_result(
            "packages: [packages/demo]\nsharedWorkspaceLockfile: true",
            &[],
        ),
        PNPM,
    );
}
#[test]
fn pnpm_unsupported_yamls() {
    for config in [
        "packages: [packages/other]",
        "packages: [packages/*]",
        "packages: [packages/demo, '!packages/demo']",
        "packages: [packages/demo]\nsharedWorkspaceLockfile: false",
        "packages: [packages/demo]\nsharedWorkspaceLockfile: 'true'",
        "packages: [packages/demo]\nlockfile: false",
        "packages: [packages/demo]\npackages: [packages/other]",
        "packages: !custom [packages/demo]",
        "packages: [!custom packages/demo]",
        "!custom {packages: [packages/demo]}",
        "packages: &p [packages/demo]\nother: *p",
        "packages: [packages/demo]\n---\npackages: [other]",
        "packages: [packages/demo",
        "packages: [packages/demo]\n<<: {sharedWorkspaceLockfile: false}",
        "packages: [packages/demo, packages/../other]",
        "packages: [packages/demo]\nunknownSetting: true",
        "sharedWorkspaceLockfile: true",
    ] {
        assert_eq!(
            outcome(&pnpm_result(config, &[])),
            RuleOutcome::Unverified,
            "{config}"
        );
    }
}
#[test]
fn pnpm_conflicting_configs() {
    for p in [
        ".npmrc",
        "packages/.npmrc",
        "packages/demo/.npmrc",
        "packages/pnpm-workspace.yaml",
        "packages/demo/pnpm-workspace.yaml",
        ".pnpmfile.cjs",
        "yarn.lock",
        "packages/package.json",
    ] {
        assert_eq!(
            outcome(&pnpm_result(PNPM_CFG, &[(p, "{}")])),
            RuleOutcome::Unverified,
            "{p}"
        );
    }
}
#[cfg(unix)]
#[test]
fn pnpm_excluded_alias() {
    assert_eq!(
        outcome(&pnpm_result(
            PNPM_CFG,
            &[("PNPM-WORKSPACE.YAML", "@symlink:pnpm-workspace.yaml")]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn pnpm_manager_conflict() {
    assert_eq!(
        outcome(&result(
            PNPM_ROOT,
            r#"{"name":"demo","version":"1.0.0","packageManager":"npm@11.0.0"}"#,
            PNPM,
            &[("pnpm-workspace.yaml", PNPM_CFG)]
        )),
        RuleOutcome::Unverified
    );
}
#[test]
fn pnpm_oversized_yaml() {
    assert_eq!(
        outcome(&pnpm_result(
            &format!("{PNPM_CFG}\n#{}", "x".repeat(256 * 1024)),
            &[]
        )),
        RuleOutcome::Unverified
    );
}

#[test]
fn bun_canonical_and_legacy_presence_and_bounded_workspaces() {
    for lock in ["bun.lock", "bun.lockb"] {
        assert_eq!(
            outcome(&scan(&[("package.json", MEMBER), (lock, "synthetic")])),
            RuleOutcome::Pass
        );
        proof(&result(ROOT, MEMBER, lock, &[]), lock);
        assert_eq!(
            outcome(&result(
                r#"{"name":"root","workspaces":["packages/*"]}"#,
                MEMBER,
                lock,
                &[]
            )),
            RuleOutcome::Unverified
        );
        assert_eq!(
            outcome(&result(ROOT, MEMBER, lock, &[("bunfig.toml", "[install]")])),
            RuleOutcome::Unverified
        );
    }
    assert_eq!(
        outcome(&scan(&[
            ("package.json", MEMBER),
            ("bun.lock", "a"),
            ("bun.lockb", "b")
        ])),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(&scan(&[("package.json", MEMBER), ("BUN.LOCK", "a")])),
        RuleOutcome::Unverified
    );
    assert_eq!(
        outcome(&result(
            ROOT,
            MEMBER,
            "bun.lock",
            &[("package-lock.json", "{}")]
        )),
        RuleOutcome::Unverified
    );
    #[cfg(unix)]
    assert_eq!(
        outcome(&scan(&[
            ("package.json", MEMBER),
            ("bun.lock", "@symlink:missing")
        ])),
        RuleOutcome::Unverified
    );
}

#[test]
fn bun_explicit_manager_pin_must_be_bounded_stable_release() {
    for version in ["1.2.3", "0.0.0", "12.34.56"] {
        let root = format!(
            r#"{{"name":"root","workspaces":["packages/demo"],"packageManager":"bun@{version}"}}"#
        );
        let member =
            format!(r#"{{"name":"demo","version":"1.0.0","packageManager":"bun@{version}"}}"#);
        proof(&result(&root, &member, "bun.lock", &[]), "bun.lock");
    }
    for version in [
        "1not-version",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.03",
        "1.2.3-canary.1",
        "1.2.3+sha",
        "1.*.0",
        "18446744073709551616.2.3",
        "1.2.-3",
    ] {
        let root = format!(
            r#"{{"name":"root","workspaces":["packages/demo"],"packageManager":"bun@{version}"}}"#
        );
        let member =
            format!(r#"{{"name":"demo","version":"1.0.0","packageManager":"bun@{version}"}}"#);
        assert_eq!(
            outcome(&result(&root, MEMBER, "bun.lock", &[])),
            RuleOutcome::Unverified,
            "root {version}"
        );
        assert_eq!(
            outcome(&result(ROOT, &member, "bun.lock", &[])),
            RuleOutcome::Unverified,
            "member {version}"
        );
    }
    let conflicting = r#"{"name":"demo","version":"1.0.0","packageManager":"npm@11.0.0"}"#;
    assert_eq!(
        outcome(&result(ROOT, conflicting, "bun.lock", &[])),
        RuleOutcome::Unverified
    );
}
