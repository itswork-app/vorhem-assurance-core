use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
use vorhem_assurance_core::{
    canonical::compute_manifest_digest,
    engine::{scan_repository, ScanOptions},
    model::{AssuranceReport, ResourceLimits},
    validate_report_str,
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "vorhem_coverage_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        let f = Self(p);
        f.git(&["init", "-q"]);
        f.git(&["config", "user.name", "Fixture"]);
        f.git(&["config", "user.email", "fixture@example.invalid"]);
        f
    }
    fn git(&self, a: &[&str]) -> String {
        String::from_utf8(self.git_bytes(a))
            .unwrap()
            .trim()
            .to_owned()
    }
    fn git_bytes(&self, a: &[&str]) -> Vec<u8> {
        let o = Command::new("git")
            .current_dir(&self.0)
            .args(a)
            .output()
            .unwrap();
        assert!(o.status.success(), "{a:?}");
        o.stdout
    }
    fn write(&self, p: &str, b: &[u8]) {
        let p = self.0.join(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b).unwrap();
    }
    fn commit(&self) -> String {
        self.git(&["add", "."]);
        self.git(&["commit", "-qm", "synthetic"]);
        self.git(&["rev-parse", "HEAD"])
    }
    fn scan(&self, sha: &str) -> AssuranceReport {
        scan_repository(&ScanOptions {
            repo_path: self.0.clone(),
            commit_sha: sha.into(),
            repo_name_override: Some("example-org/coverage".into()),
            repository_id: None,
            limits: ResourceLimits::default(),
        })
    }
}
fn assert_rejected(mut r: AssuranceReport) {
    r.assessment.manifest_digest = compute_manifest_digest(&r).unwrap();
    assert!(
        validate_report_str(&serde_json::to_string(&r).unwrap()).is_err(),
        "forged coverage accepted"
    );
}
#[test]
fn repeat_dockerfile_reads_count_distinct_paths_not_reads_or_blob_ids() {
    let f = Fixture::new();
    let b = b"FROM debian:bookworm-slim\nUSER nonroot\n";
    f.write("Dockerfile", b);
    f.write("nested/Dockerfile", b);
    let sha = f.commit();
    let r = f.scan(&sha);
    assert_eq!(r.coverage.files_discovered, 2);
    assert_eq!(
        r.coverage.files_retrieved, 2,
        "same content at two paths still two files, not four repeated reads"
    );
    assert_eq!(r.coverage.files_parsed, 2);
    assert_eq!(r.coverage.files_skipped, 0);
}
#[test]
fn repeated_lfs_read_is_one_retrieved_and_one_skipped_path() {
    let f = Fixture::new();
    f.write("Dockerfile",b"version https://git-lfs.github.com/spec/v1\noid sha256:1111111111111111111111111111111111111111111111111111111111111111\nsize 1234\n");
    let sha = f.commit();
    let r = f.scan(&sha);
    assert_eq!(r.coverage.files_discovered, 1);
    assert_eq!(r.coverage.files_retrieved, 1);
    assert_eq!(r.coverage.files_parsed, 0);
    assert_eq!(r.coverage.files_skipped, 1);
}
#[test]
fn overclaimed_retrieval_parse_and_skip_counts_rejected() {
    let f = Fixture::new();
    f.write("README.md", b"# fixture");
    let sha = f.commit();
    let r = f.scan(&sha);
    let mut a = r.clone();
    a.coverage.files_retrieved = a.coverage.files_discovered + 1;
    assert_rejected(a);
    let mut b = r.clone();
    b.coverage.files_parsed = b.coverage.files_retrieved + 1;
    assert_rejected(b);
    let mut c = r;
    c.coverage.files_skipped = c.coverage.files_discovered + 1;
    assert_rejected(c);
}
#[test]
fn evidence_hash_facts_match_independent_git_commands() {
    use sha2::{Digest, Sha256};
    let f = Fixture::new();
    f.write("README.md", b"# Fixture\r\n");
    f.write("SECURITY.md", b"# Security\n");
    f.write("Dockerfile", b"FROM debian:bookworm-slim\nUSER nonroot\n");
    let sha = f.commit();
    let r = f.scan(&sha);
    let mut compared = 0;
    for e in &r.evidence {
        let Some(path) = e.source_locator.path.as_deref() else {
            continue;
        };
        let expected_oid = f.git(&["rev-parse", &format!("{sha}:{path}")]);
        assert_eq!(e.blob_sha.as_deref(), Some(expected_oid.as_str()));
        let raw = f.git_bytes(&["cat-file", "blob", &expected_oid]);
        if let Some(n) = e.byte_length {
            assert_eq!(n, raw.len() as u64);
        }
        if let Some(hash) = &e.content_sha256 {
            assert_eq!(*hash, hex::encode(Sha256::digest(&raw)));
            compared += 1;
        }
    }
    assert!(compared >= 3);
}
#[test]
fn duplicate_tracked_path_in_raw_tree_cannot_be_complete() {
    use std::{io::Write, process::Stdio};
    let f = Fixture::new();
    f.write("README.md", b"# Fixture\n");
    let sha = f.commit();
    let blob = f.git(&["rev-parse", &format!("{sha}:README.md")]);
    let bytes = hex::decode(blob).unwrap();
    let mut raw = Vec::new();
    for _ in 0..2 {
        raw.extend_from_slice(b"100644 README.md\0");
        raw.extend_from_slice(&bytes);
    }
    let mut child = Command::new("git")
        .current_dir(&f.0)
        .args(["hash-object", "--literally", "-t", "tree", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&raw).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let tree = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    let malformed = f.git(&["commit-tree", &tree, "-m", "synthetic duplicate path"]);
    let r = f.scan(&malformed);
    assert!(
        !r.coverage.discovery_complete,
        "duplicate path tree was accepted as complete"
    );
    assert_eq!(
        r.assessment.status,
        vorhem_assurance_core::model::AssessmentStatus::Incomplete
    );
}
