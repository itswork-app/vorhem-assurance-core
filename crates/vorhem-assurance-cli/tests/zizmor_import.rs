#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use vorhem_assurance_core::external_evidence::CONFIG_DESCRIPTOR;

static COUNTER: AtomicUsize = AtomicUsize::new(0);
struct Fixture {
    root: PathBuf,
    repo: PathBuf,
    sha: String,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().into()
}
fn sha256(bytes: &[u8]) -> String {
    // Fixture hashes computed using the system SHA256 utility independently of adapter.
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .into()
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "zizmor-import-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let repo = root.join("repo");
        fs::create_dir_all(repo.join(".github/workflows")).unwrap();
        git(&repo, &["init", "-q"]);
        for (n, content) in [
            ("clean", include_str!("fixtures/zizmor/clean.yml")),
            ("bad", include_str!("fixtures/zizmor/bad.yml")),
        ] {
            fs::write(repo.join(format!(".github/workflows/{n}.yml")), content).unwrap();
        }
        git(&repo, &["add", "."]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Synthetic",
                "-c",
                "user.email=synthetic@example.invalid",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        let sha = git(&repo, &["rev-parse", "HEAD"]);
        Self { root, repo, sha }
    }
    fn manifest(&self, n: &str, raw: &str) -> Value {
        let path = format!(".github/workflows/{n}.yml");
        json!({"version":"0.1.0","commit":self.sha,"raw_report_sha256":sha256(raw.as_bytes()),
            "tool":"zizmor","tool_version":"1.34.0","config_sha256":sha256(CONFIG_DESCRIPTOR.as_bytes()),
            "exit_code":0,"scope":[{"path":path,"content_sha256":sha256(&fs::read(self.repo.join(&path)).unwrap())}]})
    }
    fn invoke(&self, raw: &str, manifest: Option<&Value>) -> Output {
        let report = self.root.join("report.json");
        fs::write(&report, raw).unwrap();
        let provenance = self.root.join("provenance.json");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vorhem-assurance"));
        cmd.arg("import-zizmor")
            .arg("--repo")
            .arg(&self.repo)
            .args(["--commit", &self.sha, "--report"])
            .arg(report);
        if let Some(m) = manifest {
            fs::write(&provenance, serde_json::to_vec(m).unwrap()).unwrap();
            cmd.arg("--provenance").arg(provenance);
        }
        cmd.output().unwrap()
    }
}
const CLEAN: &str = include_str!("fixtures/zizmor/clean.sarif.json");
const BAD: &str = include_str!("fixtures/zizmor/bad.sarif.json");
fn unverified(out: Output) -> Value {
    assert_eq!(
        out.status.code(),
        Some(3),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "UNVERIFIED");
    assert_eq!(v["coverage_proof"], "UNVERIFIED");
    assert_eq!(v["execution_proof"], "UNVERIFIED");
    assert_eq!(v["invocation_profile_proof"], "UNVERIFIED");
    assert_eq!(v["authority"], "ADVISORY_ONLY");
    v
}
fn rejected(out: Output) {
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty());
}
#[test]
fn actual_outputs_bind_but_never_prove_execution_or_coverage() {
    let f = Fixture::new();
    for (n, raw, count) in [("clean", CLEAN, 0), ("bad", BAD, 2)] {
        let m = f.manifest(n, raw);
        let first = f.invoke(raw, Some(&m));
        let second = f.invoke(raw, Some(&m));
        assert_eq!(first.stdout, second.stdout);
        let v = unverified(first);
        assert_eq!(v["source_binding"], "DECLARED_SOURCE_MATCH");
        assert_eq!(v["advisory_result_count"], count);
        assert_eq!(v["raw_report_sha256"], sha256(raw.as_bytes()));
        assert!(!String::from_utf8(second.stdout)
            .unwrap()
            .contains("actions/checkout@v4"));
    }
    assert_eq!(
        unverified(f.invoke(CLEAN, None))["source_binding"],
        "UNVERIFIED"
    );
    let mut m = f.manifest("clean", CLEAN);
    m["scope"] = Value::Null;
    assert_eq!(
        unverified(f.invoke(CLEAN, Some(&m)))["source_binding"],
        "UNVERIFIED"
    );
    m = f.manifest("clean", CLEAN);
    m["exit_code"] = json!(1);
    assert_eq!(
        unverified(f.invoke(CLEAN, Some(&m)))["source_binding"],
        "UNVERIFIED"
    );
    let mut raw: Value = serde_json::from_str(CLEAN).unwrap();
    raw["runs"][0]["invocations"][0]["executionSuccessful"] = json!(false);
    let text = raw.to_string();
    assert_eq!(
        unverified(f.invoke(&text, Some(&f.manifest("clean", &text))))["source_binding"],
        "UNVERIFIED"
    );
}
#[test]
fn tampering_and_unsupported_shapes_are_rejected() {
    let f = Fixture::new();
    let m = f.manifest("bad", BAD);
    rejected(f.invoke(&format!("{BAD} "), Some(&m)));
    for (key, value) in [
        ("commit", json!("0".repeat(40))),
        ("tool_version", json!("1.33.0")),
        ("tool", json!("other")),
        ("config_sha256", json!("0".repeat(64))),
    ] {
        let mut m = m.clone();
        m[key] = value;
        rejected(f.invoke(BAD, Some(&m)));
    }
    let mut m = m.clone();
    m["scope"][0]["content_sha256"] = json!("0".repeat(64));
    rejected(f.invoke(BAD, Some(&m)));
    let mut m = f.manifest("bad", BAD);
    m["scope"][0]["path"] = json!("../bad.yml");
    rejected(f.invoke(BAD, Some(&m)));
    let mut m = f.manifest("clean", BAD);
    rejected(f.invoke(BAD, Some(&m)));
    m = f.manifest("bad", BAD);
    let duplicate = m["scope"][0].clone();
    m["scope"].as_array_mut().unwrap().push(duplicate);
    rejected(f.invoke(BAD, Some(&m)));
    for path in [
        "../bad.yml",
        "https://example.com/bad.yml",
        ".github/workflows/%2e%2e.yml",
        "/absolute.yml",
    ] {
        let mut sarif: Value = serde_json::from_str(BAD).unwrap();
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
            ["uri"] = json!(path);
        rejected(f.invoke(&sarif.to_string(), None));
    }
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    sarif["runs"][0]["externalPropertyFileReferences"] = json!({});
    rejected(f.invoke(&sarif.to_string(), None));
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    sarif["runs"][0]["tool"]["driver"]["semanticVersion"] = json!("1.33.0");
    rejected(f.invoke(&sarif.to_string(), None));
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    sarif["runs"][0]["results"][0]["ruleId"] = json!("zizmor/unregistered");
    rejected(f.invoke(&sarif.to_string(), None));
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["index"] = json!(0);
    rejected(f.invoke(&sarif.to_string(), None));
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    let repeated = sarif["runs"][0]["results"][0].clone();
    sarif["runs"][0]["results"]
        .as_array_mut()
        .unwrap()
        .push(repeated);
    rejected(f.invoke(&sarif.to_string(), None));
    let duplicate = CLEAN.replacen(
        r#""version": "2.1.0""#,
        r#""version":"2.1.0","version":"2.1.0""#,
        1,
    );
    rejected(f.invoke(&duplicate, None));
    rejected(f.invoke("{", None));
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    sarif["version"] = json!("2.0.0");
    rejected(f.invoke(&sarif.to_string(), None));
    assert_eq!(
        f.invoke(&" ".repeat(16 * 1024 * 1024 + 1), None)
            .status
            .code(),
        Some(2)
    );
}
#[test]
fn immutable_source_mismatch_and_dirty_checkout() {
    let mut f = Fixture::new();
    let m = f.manifest("bad", BAD);
    fs::write(f.repo.join(".github/workflows/bad.yml"), "different").unwrap();
    assert_eq!(
        unverified(f.invoke(BAD, Some(&m)))["source_binding"],
        "DECLARED_SOURCE_MATCH"
    );
    git(&f.repo, &["add", "."]);
    git(
        &f.repo,
        &[
            "-c",
            "user.name=Synthetic",
            "-c",
            "user.email=synthetic@example.invalid",
            "commit",
            "-qm",
            "change",
        ],
    );
    f.sha = git(&f.repo, &["rev-parse", "HEAD"]);
    rejected(f.invoke(BAD, Some(&m)));
    let mut m = m;
    m["commit"] = json!(f.sha);
    rejected(f.invoke(BAD, Some(&m)));
}

#[test]
fn importer_does_not_execute_scanner_or_mutate_target_and_rejects_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let shim = f.root.join("bin");
    fs::create_dir(&shim).unwrap();
    let marker = f.root.join("scanner-ran");
    let scanner = shim.join("zizmor");
    fs::write(
        &scanner,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o755)).unwrap();
    let raw = f.root.join("report.json");
    fs::write(&raw, CLEAN).unwrap();
    let link = f.root.join("report-link");
    symlink(&raw, &link).unwrap();
    let baseline = git(&f.repo, &["status", "--porcelain"]);
    let invoke = |report: &Path| {
        Command::new(env!("CARGO_BIN_EXE_vorhem-assurance"))
            .env("PATH", format!("{}:/usr/bin:/bin", shim.display()))
            .args(["import-zizmor", "--repo"])
            .arg(&f.repo)
            .args(["--commit", &f.sha, "--report"])
            .arg(report)
            .output()
            .unwrap()
    };
    unverified(invoke(&raw));
    assert!(!marker.exists());
    assert_eq!(baseline, git(&f.repo, &["status", "--porcelain"]));
    let output = invoke(&link);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn actual_non_regular_personas_are_rejected_even_with_matching_declaration() {
    let f = Fixture::new();
    // Both actual pinned persona invocations produced byte-identical
    // reports; retain one raw fixture and provenance for both.
    let raw = include_str!("fixtures/zizmor/bad.non-regular.sarif.json");
    let sarif: Value = serde_json::from_str(raw).unwrap();
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["properties"]["zizmor/persona"] != "Regular"));
    rejected(f.invoke(raw, Some(&f.manifest("bad", raw))));
    rejected(f.invoke(raw, None));
    // A real auditor+severity-filtered invocation produced a report
    // byte-identical to CLEAN. No adapter can distinguish this from the raw
    // bytes alone. The explicit invocation-profile proof remains UNVERIFIED.
    let ambiguous = unverified(f.invoke(CLEAN, Some(&f.manifest("clean", CLEAN))));
    assert_eq!(ambiguous["source_binding"], "DECLARED_SOURCE_MATCH");
    assert_eq!(ambiguous["invocation_profile_proof"], "UNVERIFIED");
}

#[test]
fn semantic_duplicates_cannot_inflate_advisory_counts() {
    let f = Fixture::new();
    let mut sarif: Value = serde_json::from_str(BAD).unwrap();
    let mut duplicate = sarif["runs"][0]["results"][0].clone();
    duplicate["message"]["text"] = json!("altered diagnostic to bypass literal identity");
    sarif["runs"][0]["results"]
        .as_array_mut()
        .unwrap()
        .push(duplicate.clone());
    let raw = sarif.to_string();
    rejected(f.invoke(&raw, Some(&f.manifest("bad", &raw))));
    sarif["runs"][0]["results"].as_array_mut().unwrap().pop();
    // Alter all presentation fields in the duplicate's location and
    // matching code-flow location, retaining the physical primary anchor.
    duplicate["locations"][0]["message"]["text"] = json!("different location message");
    duplicate["locations"][0]["logicalLocations"][0]["properties"]["symbolic"]["annotation"] =
        json!("different annotation");
    duplicate["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] =
        json!("different snippet");
    duplicate["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"] =
        duplicate["locations"][0].clone();
    sarif["runs"][0]["results"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let raw = sarif.to_string();
    rejected(f.invoke(&raw, Some(&f.manifest("bad", &raw))));
}
