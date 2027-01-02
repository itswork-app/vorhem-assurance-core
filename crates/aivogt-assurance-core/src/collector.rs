use crate::bounded_process::{run_bounded, ProcessError};
use crate::error::ErrorCode;
use crate::model::{ResourceLimits, Subject};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const LFS_POINTER_PREFIX: &str = "version https://git-lfs.github.com/spec/v1\n";

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub mode: String,
    pub object_type: String,
    pub blob_sha: String,
    pub byte_length: Option<u64>,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct TreeInventory {
    pub entries_by_path: HashMap<String, TreeEntry>,
    pub ordered_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub files_discovered: u64,
    pub files_skipped: u64,
    pub discovery_complete: bool,
    pub case_collisions: HashSet<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum BlobReadOutcome {
    Ok {
        bytes: Vec<u8>,
        content_sha256: String,
        byte_length: u64,
        logical_lines: usize,
    },
    LimitExceeded {
        reason: String,
    },
    LfsPointer {
        byte_length: u64,
        content_sha256: String,
    },
    Error {
        code: ErrorCode,
        reason: String,
    },
}

fn trusted_git() -> Command {
    let mut cmd = Command::new("git");
    // Apply isolation to every library entry point, rather than mutating the
    // embedding process's environment. The installed Git and caller PATH are
    // trusted runtime inputs. Local configuration and concurrent metadata
    // mutation remain outside this boundary.
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        )
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0");
    cmd
}

fn git_readonly(repo: &Path) -> Command {
    let mut cmd = trusted_git();
    // A mutable local refs/replace/* must not change the object behind a pinned SHA.
    cmd.arg("--no-replace-objects")
        .arg("-C")
        .arg(repo)
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("protocol.file.allow=never")
        .arg("-c")
        .arg("protocol.allow=never");
    cmd
}

// Reject repository-stored redirection before any Git invocation. The supported
// layout is an ordinary worktree with its own .git directory or a bare root.
// Do not follow gitfiles, commondir, symlinks or alternate declarations. This
// preflight is not an OS sandbox and assumes metadata is stable during scanning.
fn check_object_layout(repo: &Path) -> Result<std::path::PathBuf, ProcessError> {
    fn absent(path: &Path) -> Result<bool, ProcessError> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
            Err(_) => Err(ProcessError::UnsupportedRepositoryLayout),
        }
    }
    fn directory(path: &Path) -> Result<(), ProcessError> {
        if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()) {
            Ok(())
        } else {
            Err(ProcessError::UnsupportedRepositoryLayout)
        }
    }
    let marker = repo.join(".git");
    let git_dir = if absent(&marker)? {
        repo.to_path_buf()
    } else {
        directory(&marker)?;
        marker
    };
    if !fs::symlink_metadata(git_dir.join("HEAD")).is_ok_and(|m| m.is_file())
        || !absent(&git_dir.join("commondir"))?
    {
        return Err(ProcessError::UnsupportedRepositoryLayout);
    }
    directory(&git_dir.join("refs"))?;
    let objects = git_dir.join("objects");
    directory(&objects)?;
    let info = objects.join("info");
    if !absent(&info)? {
        directory(&info)?;
        if !absent(&info.join("alternates"))? || !absent(&info.join("http-alternates"))? {
            return Err(ProcessError::UnsupportedRepositoryLayout);
        }
    }
    Ok(git_dir)
}

// Use the trusted Git parser on only one explicitly named regular config file,
// outside repository discovery, with recursive includes disabled. Inspect keys
// (never values); avoid implementing an incompatible Git config lexer. Apply
// the same deadline and subprocess output cap as the actual collector. Stable
// metadata is assumed: this does not sandbox other local Git settings.
fn check_config_includes(git_dir: &Path, deadline: Instant) -> Result<(), ProcessError> {
    const MAX_CONFIG_BYTES: usize = 256 * 1024;
    for name in ["config", "config.worktree"] {
        let path = git_dir.join(name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Err(ProcessError::UnsupportedRepositoryLayout),
        };
        if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES as u64 {
            return Err(ProcessError::UnsupportedRepositoryLayout);
        }
        let absolute =
            std::path::absolute(&path).map_err(|_| ProcessError::UnsupportedRepositoryLayout)?;
        let root = absolute
            .ancestors()
            .last()
            .ok_or(ProcessError::UnsupportedRepositoryLayout)?;
        let keys = run_bounded(
            trusted_git()
                .current_dir(root)
                .args(["config", "--file"])
                .arg(&absolute)
                .args(["--no-includes", "--null", "--name-only", "--list"]),
            MAX_CONFIG_BYTES,
            deadline,
        )?;
        if !keys.is_empty() && !keys.ends_with(&[0]) {
            return Err(ProcessError::UnsupportedRepositoryLayout);
        }
        for key in keys.split(|b| *b == 0) {
            let key = key.to_ascii_lowercase();
            if key == b"include.path" || (key.starts_with(b"includeif.") && key.ends_with(b".path"))
            {
                return Err(ProcessError::UnsupportedRepositoryLayout);
            }
        }
    }
    Ok(())
}

fn run_git_readonly(
    repo: &Path,
    args: &[&str],
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ProcessError> {
    let git_dir = check_object_layout(repo)?;
    check_config_includes(&git_dir, deadline)?;
    run_bounded(git_readonly(repo).args(args), cap, deadline)
}

pub(crate) fn assessment_deadline(limits: &ResourceLimits) -> Instant {
    Instant::now()
        + Duration::from_secs(
            limits
                .max_assessment_seconds
                .min(ResourceLimits::default().max_assessment_seconds),
        )
}
fn command_deadline(limits: &ResourceLimits, deadline: Instant) -> Instant {
    deadline.min(
        Instant::now()
            + Duration::from_secs(
                limits
                    .max_file_parse_seconds
                    .min(ResourceLimits::default().max_file_parse_seconds),
            ),
    )
}
fn bytes_cap(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}
const MAX_TREE_RECORD_BYTES: usize = 8192;
const MAX_TREE_OUTPUT: usize = 64 * 1024 * 1024;
fn incomplete_inventory(reason: String) -> TreeInventory {
    TreeInventory {
        entries_by_path: HashMap::new(),
        ordered_paths: Vec::new(),
        excluded_paths: Vec::new(),
        files_discovered: 0,
        files_skipped: 0,
        discovery_complete: false,
        case_collisions: HashSet::new(),
        errors: vec![reason],
    }
}

pub fn is_valid_commit_sha(commit: &str) -> bool {
    (commit.len() == 40 || commit.len() == 64)
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolves and verifies that `requested_commit` is an immutable commit object in `repo`.
pub fn resolve_commit(repo: &Path, requested_commit: &str) -> Result<String, (ErrorCode, String)> {
    let limits = ResourceLimits::default();
    resolve_commit_with_deadline(
        repo,
        requested_commit,
        &limits,
        assessment_deadline(&limits),
    )
}
pub(crate) fn resolve_commit_with_deadline(
    repo: &Path,
    requested_commit: &str,
    limits: &ResourceLimits,
    deadline: Instant,
) -> Result<String, (ErrorCode, String)> {
    if !is_valid_commit_sha(requested_commit) {
        return Err((
            ErrorCode::SubjectUnresolved,
            "requested commit must be a 40 or 64 character lowercase hex SHA".to_string(),
        ));
    }
    let rev_spec = format!("{requested_commit}^{{commit}}");
    let out = run_git_readonly(
        repo,
        &["rev-parse", "--verify", &rev_spec],
        256,
        command_deadline(limits, deadline),
    )
    .map_err(|e| {
        (
            ErrorCode::SubjectUnresolved,
            format!("git rev-parse could not verify commit: {e:?}"),
        )
    })?;
    let resolved = String::from_utf8_lossy(&out).trim().to_string();
    if resolved != requested_commit {
        return Err((
            ErrorCode::SubjectUnresolved,
            "resolved commit SHA does not match requested immutable SHA".to_string(),
        ));
    }
    Ok(resolved)
}

/// Resolves canonical `owner/repo` from `origin` without retaining credentials.
pub fn resolve_repository_name(repo: &Path, override_name: Option<&str>) -> String {
    let limits = ResourceLimits::default();
    resolve_repository_name_with_deadline(
        repo,
        override_name,
        &limits,
        assessment_deadline(&limits),
    )
}
fn resolve_repository_name_with_deadline(
    repo: &Path,
    override_name: Option<&str>,
    limits: &ResourceLimits,
    deadline: Instant,
) -> String {
    if let Some(name) = override_name {
        return name.to_string();
    }
    if let Ok(out) = run_git_readonly(
        repo,
        &["remote", "get-url", "origin"],
        8192,
        command_deadline(limits, deadline),
    ) {
        let raw = String::from_utf8_lossy(&out);
        if let Some(parsed) = parse_owner_repo_from_url(raw.trim()) {
            return parsed;
        }
    }
    repo.file_name()
        .and_then(|n| n.to_str())
        .map(|name| format!("local/{name}"))
        .unwrap_or_else(|| "local/unknown".to_string())
}

fn parse_owner_repo_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches(".git");
    // Strip userinfo if any (e.g. https://token@github.com/owner/repo)
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        rest.split('@').next_back().unwrap_or(rest)
    } else if let Some(colon_idx) = trimmed.find(':') {
        // scp-like git@github.com:owner/repo
        return Some(trimmed[colon_idx + 1..].trim_start_matches('/').to_string());
    } else {
        trimmed
    };

    let parts: Vec<&str> = after_scheme.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 3 {
        Some(format!(
            "{}/{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else {
        None
    }
}

pub fn build_subject(
    repo: &Path,
    commit_sha: &str,
    repo_name_override: Option<&str>,
    repository_id: Option<String>,
) -> Subject {
    let limits = ResourceLimits::default();
    build_subject_with_deadline(
        repo,
        commit_sha,
        repo_name_override,
        repository_id,
        &limits,
        assessment_deadline(&limits),
    )
}
pub(crate) fn build_subject_with_deadline(
    repo: &Path,
    commit_sha: &str,
    repo_name_override: Option<&str>,
    repository_id: Option<String>,
    limits: &ResourceLimits,
    deadline: Instant,
) -> Subject {
    Subject {
        provider: "github".to_string(),
        repository: resolve_repository_name_with_deadline(
            repo,
            repo_name_override,
            limits,
            deadline,
        ),
        repository_id,
        commit_sha: commit_sha.to_string(),
    }
}

fn is_safe_repo_rel_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return false;
    }
    !path.split('/').any(|seg| seg == ".." || seg == ".")
}

fn symlink_stays_within_root(symlink_path: &str, target_raw: &str) -> bool {
    if target_raw.starts_with('/') || target_raw.starts_with('\\') || target_raw.contains('\0') {
        return false;
    }
    let mut depth: isize = symlink_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.split('/').filter(|s| !s.is_empty()).count() as isize)
        .unwrap_or(0);
    for seg in target_raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => depth += 1,
        }
    }
    true
}

/// Enumerates the complete tracked tree at `commit_sha` via read-only `git ls-tree -r -l -z`.
pub fn collect_tree_inventory(
    repo: &Path,
    commit_sha: &str,
    limits: &ResourceLimits,
) -> TreeInventory {
    collect_tree_inventory_with_deadline(repo, commit_sha, limits, assessment_deadline(limits))
}
pub(crate) fn collect_tree_inventory_with_deadline(
    repo: &Path,
    commit_sha: &str,
    limits: &ResourceLimits,
    deadline: Instant,
) -> TreeInventory {
    if !is_valid_commit_sha(commit_sha) {
        return incomplete_inventory("DISCOVERY_PARTIAL: invalid commit identifier".into());
    }
    let max_records = limits
        .max_tracked_files
        .min(ResourceLimits::default().max_tracked_files);
    // Bound aggregate Git output before allocating it. An oversized path/tree is
    // incomplete evidence, not a reason to scan a silently truncated prefix.
    let tree_cap = max_records
        .saturating_add(1)
        .saturating_mul(MAX_TREE_RECORD_BYTES)
        .min(MAX_TREE_OUTPUT)
        .min(bytes_cap(limits.max_memory_bytes / 8));
    let out = match run_git_readonly(
        repo,
        &["ls-tree", "-r", "-l", "-z", commit_sha],
        tree_cap,
        command_deadline(limits, deadline),
    ) {
        Ok(bytes) => bytes,
        Err(e) => {
            return incomplete_inventory(format!(
                "DISCOVERY_PARTIAL: bounded git ls-tree failed: {e:?}"
            ))
        }
    };
    if !out.is_empty() && !out.ends_with(&[0]) {
        return incomplete_inventory("DISCOVERY_PARTIAL: unterminated tree record".into());
    }

    let mut entries_by_path = HashMap::new();
    let mut ordered_paths = Vec::new();
    let mut excluded_paths = Vec::new();
    let mut lower_seen: HashMap<String, String> = HashMap::new();
    let mut case_collisions = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut errors = Vec::new();
    let mut files_discovered: u64 = 0;
    let mut files_skipped: u64 = 0;
    let mut discovery_complete = true;

    for record in out.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        if files_discovered >= max_records as u64 || Instant::now() >= deadline {
            discovery_complete = false;
            errors.push(format!(
                "INPUT_LIMIT_EXCEEDED: tree entry count or assessment time exhausted (entry ceiling {})",
                max_records
            ));
            break;
        }

        files_discovered += 1;
        if record.len() > MAX_TREE_RECORD_BYTES {
            discovery_complete = false;
            files_skipped += 1;
            errors.push("INPUT_LIMIT_EXCEEDED: oversized tree record".into());
            continue;
        }
        let Some(tab_pos) = record.iter().position(|b| *b == b'\t') else {
            discovery_complete = false;
            files_skipped += 1;
            errors.push("DISCOVERY_PARTIAL: malformed ls-tree entry".to_string());
            continue;
        };
        let meta = String::from_utf8_lossy(&record[..tab_pos]);
        let path_bytes = &record[tab_pos + 1..];
        let Ok(path) = std::str::from_utf8(path_bytes) else {
            discovery_complete = false;
            files_skipped += 1;
            errors.push("UNSUPPORTED_FORMAT: non-UTF-8 repository path encountered".to_string());
            continue;
        };

        if !seen_paths.insert(path.to_string()) {
            discovery_complete = false;
            files_skipped += 1;
            errors.push("DISCOVERY_PARTIAL: duplicate tracked path".into());
            continue;
        }

        if !is_safe_repo_rel_path(path) {
            discovery_complete = false;
            files_skipped += 1;
            excluded_paths.push(format!("unsafe:{path}"));
            errors.push(format!("PATH_ESCAPE_REJECTED: unsafe path '{path}'"));
            continue;
        }

        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 4 {
            discovery_complete = false;
            files_skipped += 1;
            errors.push(format!(
                "DISCOVERY_PARTIAL: incomplete metadata for '{path}'"
            ));
            continue;
        }
        let mode = parts[0].to_string();
        let object_type = parts[1].to_string();
        let blob_sha = parts[2].to_string();
        let byte_length = parts[3].parse::<u64>().ok();

        if !is_valid_commit_sha(&blob_sha) || blob_sha.len() != commit_sha.len() {
            discovery_complete = false;
            files_skipped += 1;
            errors.push("DISCOVERY_PARTIAL: invalid tree object identifier".into());
            continue;
        }

        // Submodule (gitlink mode 160000)
        if mode == "160000" || object_type == "commit" {
            files_skipped += 1;
            excluded_paths.push(format!("submodule:{path}"));
            continue;
        }

        // Symlink (mode 120000): inspect target safely; reject root escapes and never follow outside root
        if mode == "120000" {
            files_skipped += 1;
            let link_cap = bytes_cap(limits.max_file_bytes.min(4096))
                .min(bytes_cap(limits.max_memory_bytes / 8));
            match run_git_readonly(
                repo,
                &["cat-file", "blob", &blob_sha],
                link_cap,
                command_deadline(limits, deadline),
            ) {
                Ok(out) => match String::from_utf8(out) {
                    Ok(target) if symlink_stays_within_root(path, &target) => {}
                    _ => {
                        discovery_complete = false;
                        errors.push(format!(
                            "PATH_ESCAPE_REJECTED: invalid symlink target at '{path}'"
                        ));
                    }
                },
                Err(e) => {
                    discovery_complete = false;
                    errors.push(format!(
                        "DISCOVERY_PARTIAL: bounded symlink read failed: {e:?}"
                    ));
                }
            }
            excluded_paths.push(format!("symlink:{path}"));
            continue;
        }

        let lower = path.to_ascii_lowercase();
        if let Some(prev) = lower_seen.insert(lower, path.to_string()) {
            case_collisions.insert(prev);
            case_collisions.insert(path.to_string());
        }

        ordered_paths.push(path.to_string());
        entries_by_path.insert(
            path.to_string(),
            TreeEntry {
                mode,
                object_type,
                blob_sha,
                byte_length,
                path: path.to_string(),
            },
        );
    }

    ordered_paths.sort();
    excluded_paths.sort();

    TreeInventory {
        entries_by_path,
        ordered_paths,
        excluded_paths,
        files_discovered,
        files_skipped,
        discovery_complete,
        case_collisions,
        errors,
    }
}

/// Reads a single tracked blob safely without executing hooks or mutating bytes.
pub fn read_blob_bounded(
    repo: &Path,
    entry: &TreeEntry,
    limits: &ResourceLimits,
    total_bytes_budget: &mut u64,
) -> BlobReadOutcome {
    read_blob_with_deadline(
        repo,
        entry,
        limits,
        total_bytes_budget,
        assessment_deadline(limits),
    )
}
pub(crate) fn read_blob_with_deadline(
    repo: &Path,
    entry: &TreeEntry,
    limits: &ResourceLimits,
    total_bytes_budget: &mut u64,
    deadline: Instant,
) -> BlobReadOutcome {
    if !is_valid_commit_sha(&entry.blob_sha) {
        return BlobReadOutcome::Error {
            code: ErrorCode::RuleExecutionError,
            reason: "invalid blob identifier".into(),
        };
    }
    let remain = limits
        .max_total_bytes
        .min(ResourceLimits::default().max_total_bytes)
        .saturating_sub(*total_bytes_budget);
    let cap = limits
        .max_file_bytes
        .min(ResourceLimits::default().max_file_bytes)
        .min(remain)
        .min(limits.max_memory_bytes / 8);
    if entry.byte_length.is_some_and(|n| n > cap) {
        return BlobReadOutcome::LimitExceeded {
            reason: format!(
                "file '{}' exceeds remaining bounded content budget",
                entry.path
            ),
        };
    }
    let bytes = match run_git_readonly(
        repo,
        &["cat-file", "blob", &entry.blob_sha],
        bytes_cap(cap),
        command_deadline(limits, deadline),
    ) {
        Ok(b) => b,
        Err(e @ (ProcessError::OutputLimit | ProcessError::Timeout)) => {
            return BlobReadOutcome::LimitExceeded {
                reason: format!("bounded Git blob read exceeded budget: {e:?}"),
            }
        }
        Err(e) => {
            return BlobReadOutcome::Error {
                code: ErrorCode::RuleExecutionError,
                reason: format!("bounded Git blob read failed: {e:?}"),
            }
        }
    };
    let actual_len = bytes.len() as u64;
    *total_bytes_budget = total_bytes_budget.saturating_add(actual_len);

    // Hash exact raw bytes without normalizing line endings
    let content_sha256 = hex::encode(Sha256::digest(&bytes));

    if bytes.starts_with(LFS_POINTER_PREFIX.as_bytes()) {
        return BlobReadOutcome::LfsPointer {
            byte_length: actual_len,
            content_sha256,
        };
    }

    let Ok(text) = std::str::from_utf8(&bytes) else {
        return BlobReadOutcome::Error {
            code: ErrorCode::UnsupportedFormat,
            reason: format!("file '{}' is not valid UTF-8", entry.path),
        };
    };

    let logical_lines = text.lines().count();
    if logical_lines > limits.max_logical_lines {
        return BlobReadOutcome::LimitExceeded {
            reason: format!(
                "file '{}' ({logical_lines} lines) exceeds {} line limit",
                entry.path, limits.max_logical_lines
            ),
        };
    }

    BlobReadOutcome::Ok {
        bytes,
        content_sha256,
        byte_length: actual_len,
        logical_lines,
    }
}
