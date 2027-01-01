//! Scoped source-evidence comparison; not independent re-evaluation of rule truth.
use crate::{
    collector::{
        assessment_deadline, collect_tree_inventory_with_deadline, read_blob_with_deadline,
        resolve_commit_with_deadline, BlobReadOutcome,
    },
    model::{AssessmentStatus, FactValue, ParserStatus, ResourceLimits},
    validate_report_str,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::Instant,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceVerificationError {
    InvalidReport,
    Incomplete,
    SourceMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceVerification {
    pub evidence_records: usize,
    pub tracked_paths: u64,
    pub file_paths_checked: usize,
    pub hashed_paths_checked: usize,
}

/// Compare report inventory and declared blob/hash claims against the pinned local
/// Git commit, using the same bounded collector. Does not re-evaluate rule facts,
/// prove repository ownership, or authenticate the report's author.
pub fn verify_source_report(
    repo: &Path,
    raw: &str,
    limits: &ResourceLimits,
) -> Result<SourceVerification, SourceVerificationError> {
    use SourceVerificationError::*;
    if raw.len() > 16 * 1024 * 1024 {
        return Err(InvalidReport);
    }
    let report = validate_report_str(raw).map_err(|_| InvalidReport)?;
    if !report.coverage.discovery_complete
        || !report.coverage.pagination_complete
        || !matches!(
            report.assessment.status,
            AssessmentStatus::Completed | AssessmentStatus::CompletedWithLimitations
        )
    {
        return Err(Incomplete);
    }
    let deadline = assessment_deadline(limits);
    let sha = resolve_commit_with_deadline(repo, &report.subject.commit_sha, limits, deadline)
        .map_err(|_| Incomplete)?;
    let inv = collect_tree_inventory_with_deadline(repo, &sha, limits, deadline);
    if !inv.discovery_complete {
        return Err(Incomplete);
    }
    if report.scope.included_paths != ["**/*"] {
        return Err(SourceMismatch);
    }
    let formats: HashSet<_> = report
        .scope
        .supported_formats
        .iter()
        .map(String::as_str)
        .collect();
    if formats
        != HashSet::from([
            "yaml",
            "dockerfile",
            "codeowners",
            "markdown",
            "toml",
            "json",
            "hcl",
        ])
    {
        return Err(SourceMismatch);
    }
    let mut excluded = inv.excluded_paths.clone();
    excluded.push(".git/**".into());
    excluded.sort();
    excluded.dedup();
    let mut declared = report.scope.excluded_paths.clone();
    declared.sort();
    if inv.files_discovered != report.coverage.files_discovered || excluded != declared {
        return Err(SourceMismatch);
    }
    let mut file_paths = HashSet::new();
    let mut checked_hashes: HashMap<&str, (String, u64)> = HashMap::new();
    let mut bytes = 0;
    for ev in &report.evidence {
        if Instant::now() >= deadline {
            return Err(Incomplete);
        }
        match ev.source_type.as_str() {
            "github.commit_tree_inventory" => {
                if ev.source_locator.path.is_some()
                    || ev.blob_sha.is_some()
                    || ev.content_sha256.is_some()
                    || ev.byte_length.is_some()
                    || ev.facts.get("files_discovered")
                        != Some(&FactValue::Int(inv.files_discovered as i64))
                    || ev.facts.get("discovery_complete") != Some(&FactValue::Bool(true))
                    || ev.facts.get("excluded_count")
                        != Some(&FactValue::Int(inv.excluded_paths.len() as i64))
                {
                    return Err(SourceMismatch);
                }
            }
            "github.blob_metadata" | "scanner.parser_result" => {
                let path = ev.source_locator.path.as_deref().ok_or(SourceMismatch)?;
                let entry = inv.entries_by_path.get(path).ok_or(SourceMismatch)?;
                if ev.blob_sha.as_deref() != Some(entry.blob_sha.as_str())
                    || ev.byte_length.is_some_and(|n| entry.byte_length != Some(n))
                {
                    return Err(SourceMismatch);
                }
                if ev.parser.is_some()
                    && matches!(
                        ev.parser_status,
                        ParserStatus::Success | ParserStatus::Partial
                    )
                    && (ev.content_sha256.is_none() || ev.byte_length.is_none())
                {
                    return Err(SourceMismatch);
                }
                if ev
                    .facts
                    .get("path")
                    .is_some_and(|fact| fact != &FactValue::String(path.to_owned()))
                {
                    return Err(SourceMismatch);
                }
                file_paths.insert(path);
                if file_paths.len()
                    > limits
                        .max_candidate_files
                        .min(ResourceLimits::default().max_candidate_files)
                {
                    return Err(Incomplete);
                }
                if let Some(hash) = &ev.content_sha256 {
                    if !checked_hashes.contains_key(path) {
                        let (actual, n) = match read_blob_with_deadline(
                            repo, entry, limits, &mut bytes, deadline,
                        ) {
                            BlobReadOutcome::Ok {
                                content_sha256,
                                byte_length,
                                ..
                            }
                            | BlobReadOutcome::LfsPointer {
                                content_sha256,
                                byte_length,
                            } => (content_sha256, byte_length),
                            _ => return Err(Incomplete),
                        };
                        checked_hashes.insert(path, (actual, n));
                    }
                    let (actual, n) = checked_hashes.get(path).ok_or(Incomplete)?;
                    if actual != hash || ev.byte_length != Some(*n) {
                        return Err(SourceMismatch);
                    }
                }
            }
            _ => return Err(SourceMismatch),
        }
    }
    if checked_hashes.len() as u64 > report.coverage.files_retrieved {
        return Err(SourceMismatch);
    }
    Ok(SourceVerification {
        evidence_records: report.evidence.len(),
        tracked_paths: inv.files_discovered,
        file_paths_checked: file_paths.len(),
        hashed_paths_checked: checked_hashes.len(),
    })
}
