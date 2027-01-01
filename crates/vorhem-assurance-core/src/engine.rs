use crate::canonical::compute_manifest_digest;
use crate::collector::{
    assessment_deadline, build_subject_with_deadline, collect_tree_inventory_with_deadline,
    resolve_commit_with_deadline, TreeInventory,
};
use crate::model::{
    AssessmentMetadata, AssessmentStatus, AssuranceReport, Coverage, EvidenceDisposition,
    ResourceLimits, RuleOutcome, RuleResult, Scope, Severity, MANIFEST_DIGEST_ALGORITHM,
    PROFILE_ID, PROFILE_VERSION, REPORT_SCHEMA_VERSION, RULE_PACK_VERSION, SCANNER_VERSION,
};
use crate::rules::repo_001_005::{
    eval_repo_001, eval_repo_002, eval_repo_003, eval_repo_004, eval_repo_005,
};
use crate::rules::repo_006_010::{
    eval_repo_006, eval_repo_007, eval_repo_008, eval_repo_009, eval_repo_010, load_workflows,
};
use crate::rules::repo_011_012::{eval_repo_011, eval_repo_012};
use crate::rules::repo_015_016::{eval_repo_015, eval_repo_016};
use crate::rules::{make_rule, EvalContext};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub repo_path: PathBuf,
    pub commit_sha: String,
    pub repo_name_override: Option<String>,
    pub repository_id: Option<String>,
    pub limits: ResourceLimits,
}

/// Runs a deterministic, read-only local repository assessment across the 14 registered repository rules.
pub fn scan_repository(opts: &ScanOptions) -> AssuranceReport {
    let deadline = assessment_deadline(&opts.limits);
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("zero nanoseconds always valid");
    let created_at = now
        .format(&Rfc3339)
        .expect("current UTC date is representable as RFC3339");
    let assessment_id = format!(
        "vorhem-{}-{}",
        opts.commit_sha.chars().take(12).collect::<String>(),
        now.unix_timestamp()
    );

    let commit_resolution =
        resolve_commit_with_deadline(&opts.repo_path, &opts.commit_sha, &opts.limits, deadline);
    let (subject_bound, subject_err, resolved_sha) = match commit_resolution {
        Ok(sha) => (true, None, sha),
        Err((_code, msg)) => (false, Some(msg), opts.commit_sha.clone()),
    };

    let subject = build_subject_with_deadline(
        &opts.repo_path,
        &resolved_sha,
        opts.repo_name_override.as_deref(),
        opts.repository_id.clone(),
        &opts.limits,
        deadline,
    );

    let inventory = if subject_bound {
        collect_tree_inventory_with_deadline(&opts.repo_path, &resolved_sha, &opts.limits, deadline)
    } else {
        TreeInventory {
            entries_by_path: Default::default(),
            ordered_paths: Vec::new(),
            excluded_paths: Vec::new(),
            files_discovered: 0,
            files_skipped: 0,
            discovery_complete: false,
            case_collisions: HashSet::new(),
            errors: subject_err
                .clone()
                .map(|m| vec![format!("SUBJECT_UNRESOLVED: {m}")])
                .unwrap_or_default(),
        }
    };

    let mut ctx = EvalContext::new_with_deadline(
        &opts.repo_path,
        &assessment_id,
        &created_at,
        &subject,
        &opts.limits,
        &inventory,
        deadline,
    );

    let r001 = eval_repo_001(&mut ctx, subject_bound, subject_err.as_deref());
    let mut rules: Vec<RuleResult> = vec![r001];

    if !subject_bound {
        mark_dependents_unverified(
            &mut ctx,
            &mut rules,
            "SUBJECT_UNRESOLVED",
            "Immutable commit binding did not complete.",
        );
    } else if !inventory.discovery_complete {
        mark_dependents_unverified(
            &mut ctx,
            &mut rules,
            "DISCOVERY_PARTIAL",
            "Tree discovery incomplete; dependent verdicts withheld.",
        );
    } else {
        rules.push(eval_repo_002(&mut ctx));
        rules.push(eval_repo_003(&mut ctx));
        rules.push(eval_repo_004(&mut ctx));
        rules.push(eval_repo_005(&mut ctx));

        let workflows = load_workflows(&mut ctx);
        rules.push(eval_repo_006(&mut ctx, &workflows));
        rules.push(eval_repo_007(&mut ctx, &workflows));
        rules.push(eval_repo_008(&mut ctx, &workflows));
        rules.push(eval_repo_009(&mut ctx, &workflows));
        rules.push(eval_repo_010(&mut ctx, &workflows));
        drop(workflows);

        rules.push(eval_repo_011(&mut ctx));
        rules.push(eval_repo_012(&mut ctx));
        rules.push(eval_repo_015(&mut ctx));
        rules.push(eval_repo_016(&mut ctx));
    }

    let assessment_budget_exhausted = ctx.resource_exhausted || Instant::now() >= deadline;
    if subject_bound && inventory.discovery_complete && assessment_budget_exhausted {
        ctx.extra_errors.push("INPUT_LIMIT_EXCEEDED: assessment resource budget exhausted; dependent results withheld".into());
        mark_dependents_unverified(
            &mut ctx,
            &mut rules,
            "INPUT_LIMIT_EXCEEDED",
            "Assessment resource budget exhausted; dependent verdicts withheld.",
        );
    }

    let (files_retrieved, files_parsed, files_skipped) = ctx.coverage_counts();
    let mut errors = inventory.errors.clone();
    errors.extend(ctx.extra_errors);
    let evidence = ctx.evidence;
    let findings = ctx.findings;

    let any_unverified = rules.iter().any(|r| r.outcome == RuleOutcome::Unverified);
    let status = if !subject_bound || !inventory.discovery_complete || assessment_budget_exhausted {
        AssessmentStatus::Incomplete
    } else if any_unverified || !errors.is_empty() || !inventory.excluded_paths.is_empty() {
        AssessmentStatus::CompletedWithLimitations
    } else {
        AssessmentStatus::Completed
    };

    let mut excluded_paths = vec![".git/**".to_string()];
    excluded_paths.extend(inventory.excluded_paths.iter().cloned());
    excluded_paths.sort();
    excluded_paths.dedup();

    let mut report = AssuranceReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        assessment: AssessmentMetadata {
            assessment_id,
            status,
            created_at,
            scanner_version: SCANNER_VERSION.to_string(),
            profile_version: PROFILE_VERSION.to_string(),
            rule_pack_version: RULE_PACK_VERSION.to_string(),
            manifest_digest: "0".repeat(64),
            manifest_digest_algorithm: MANIFEST_DIGEST_ALGORITHM.to_string(),
        },
        subject,
        scope: Scope {
            profile_id: PROFILE_ID.to_string(),
            included_paths: vec!["**/*".to_string()],
            excluded_paths,
            supported_formats: vec![
                "yaml".to_string(),
                "dockerfile".to_string(),
                "codeowners".to_string(),
                "markdown".to_string(),
                "toml".to_string(),
                "json".to_string(),
                "hcl".to_string(),
            ],
        },
        coverage: Coverage {
            discovery_complete: inventory.discovery_complete,
            pagination_complete: inventory.discovery_complete,
            files_discovered: inventory.files_discovered,
            files_retrieved,
            files_parsed,
            files_skipped,
            errors,
        },
        rules,
        evidence,
        findings,
    };

    if let Ok(digest) = compute_manifest_digest(&report) {
        report.assessment.manifest_digest = digest;
    }
    report
}

fn mark_dependents_unverified(
    ctx: &mut EvalContext<'_>,
    rules: &mut Vec<RuleResult>,
    code: &str,
    reason: &str,
) {
    rules.truncate(1);
    ctx.findings.clear();
    // Drop partial rule evidence rather than giving unused provisional items an
    // appearance of authoritative support. Retain the immutable subject evidence.
    ctx.evidence.retain(|e| e.rule_id == "VORHEM-REPO-001");
    let dep_rules = [
        ("VORHEM-REPO-002", Severity::Medium),
        ("VORHEM-REPO-003", Severity::Low),
        ("VORHEM-REPO-004", Severity::Medium),
        ("VORHEM-REPO-005", Severity::Low),
        ("VORHEM-REPO-006", Severity::Medium),
        ("VORHEM-REPO-007", Severity::High),
        ("VORHEM-REPO-008", Severity::High),
        ("VORHEM-REPO-009", Severity::Medium),
        ("VORHEM-REPO-010", Severity::High),
        ("VORHEM-REPO-011", Severity::Medium),
        ("VORHEM-REPO-012", Severity::Info),
        ("VORHEM-REPO-015", Severity::High),
        ("VORHEM-REPO-016", Severity::High),
    ];
    for (rid, sev) in dep_rules {
        let ev = ctx.record_inventory_evidence(
            rid,
            EvidenceDisposition::Rejected,
            vec![reason.to_string()],
            BTreeMap::new(),
        );
        rules.push(make_rule(
            rid,
            RuleOutcome::Unverified,
            sev,
            code,
            vec![ev],
            vec![reason.to_string()],
            vec![
                "Repeat with complete evidence within the configured resource budget.".to_string(),
            ],
        ));
    }
}
