use super::{make_rule, EvalContext};
use crate::collector::{BlobReadOutcome, TreeEntry};
use crate::model::{
    EvidenceDisposition, FactValue, ParserStatus, RuleOutcome, RuleResult, Severity, SourceLocator,
    ToolIdentity, SCANNER_VERSION,
};
use crate::parsers::codeowners::parse_codeowners;
use crate::parsers::dart_pub::classify_pub_yaml;
use crate::parsers::js_workspace::{classify_manifest, classify_pnpm_workspace};
use crate::parsers::toml_profile::{
    cargo_member_uses_parent, cargo_root_explicit_member, classify_poetry, parse_toml_bounded,
};
use crate::parsers::yaml_safe::parse_yaml_without_tags;
use std::collections::{BTreeMap, HashSet};

/// AIVOGT-REPO-001: Immutable repository subject binding.
pub fn eval_repo_001(
    ctx: &mut EvalContext<'_>,
    subject_bound: bool,
    error_detail: Option<&str>,
) -> RuleResult {
    let rule_id = "AIVOGT-REPO-001";
    let mut facts = BTreeMap::new();
    facts.insert(
        "provider".to_string(),
        FactValue::String(ctx.subject.provider.clone()),
    );
    facts.insert(
        "canonical_name".to_string(),
        FactValue::String(ctx.subject.repository.clone()),
    );
    facts.insert(
        "resolved_commit_sha".to_string(),
        FactValue::String(ctx.subject.commit_sha.clone()),
    );
    facts.insert("subject_bound".to_string(), FactValue::Bool(subject_bound));

    if subject_bound {
        let ev_id = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Accepted,
            vec![
                "Identity binding does not establish repository ownership legitimacy.".to_string(),
            ],
            facts,
        );
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::High,
            "SUBJECT_BOUND",
            vec![ev_id],
            vec!["Identity binding does not prove repository ownership legitimacy or code provenance.".to_string()],
            vec![],
        )
    } else {
        let msg = error_detail.unwrap_or("subject commit could not be resolved");
        let ev_id = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Rejected,
            vec![msg.to_string()],
            facts,
        );
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "SUBJECT_UNRESOLVED",
            vec![ev_id],
            vec![msg.to_string()],
            vec!["Immutable commit SHA must resolve to a valid commit object.".to_string()],
        )
    }
}

// Excluded tracked candidates are not proof of absence or a complete selection.
// This is scoped to the direct canonical paths of rules 002 and 003.
fn has_excluded_direct_candidate(ctx: &EvalContext<'_>, candidates: &[&str]) -> bool {
    ctx.inventory.excluded_paths.iter().any(|entry| {
        entry.split_once(':').is_some_and(|(_, path)| {
            candidates
                .iter()
                .any(|candidate| path.eq_ignore_ascii_case(candidate))
        })
    })
}

/// AIVOGT-REPO-002: Security policy file presence (`SECURITY.md`, `.github/SECURITY.md`, `docs/SECURITY.md`).
pub fn eval_repo_002(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "AIVOGT-REPO-002";
    let candidates = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"];
    let mut refs = Vec::new();
    let mut readable_count = 0usize;
    let mut unreadable_count = 0usize;

    if ctx.has_case_collision_for_candidates(&candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Conflicting,
            vec!["Case-insensitive path collision on security policy candidates.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "SECURITY_POLICY_SCOPE_INCOMPLETE",
            vec![ev],
            vec![
                "Case-folded path collision makes security policy selection ambiguous.".to_string(),
            ],
            vec!["Resolve case-colliding SECURITY.md paths.".to_string()],
        );
    }

    if has_excluded_direct_candidate(ctx, &candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["A tracked SECURITY.md candidate is excluded from static inspection.".into()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "SECURITY_POLICY_SCOPE_INCOMPLETE",
            vec![ev],
            vec!["Excluded canonical or case-alias candidate prevents complete selection.".into()],
            vec!["Use readable, regular tracked candidate files.".into()],
        );
    }

    let matched: Vec<_> = candidates
        .iter()
        .filter_map(|p| ctx.inventory.entries_by_path.get(*p).cloned())
        .collect();

    for entry in &matched {
        match ctx.read_blob(entry) {
            BlobReadOutcome::Ok {
                bytes,
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(entry);
                readable_count += 1;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert("readable".to_string(), FactValue::Bool(true));
                facts.insert("non_empty".to_string(), FactValue::Bool(!bytes.is_empty()));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: Some(1),
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    Some(content_sha256),
                    Some(byte_length),
                    Some(ToolIdentity {
                        id: "aivogt-utf8-reader".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Success,
                    EvidenceDisposition::Accepted,
                    vec![],
                    facts,
                ));
            }
            BlobReadOutcome::LfsPointer {
                byte_length,
                content_sha256,
            } => {
                unreadable_count += 1;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert("lfs_pointer".to_string(), FactValue::Bool(true));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    Some(content_sha256),
                    Some(byte_length),
                    None,
                    ParserStatus::Unsupported,
                    EvidenceDisposition::Insufficient,
                    vec!["Git LFS pointer content is excluded from static evaluation.".to_string()],
                    facts,
                ));
            }
            BlobReadOutcome::LimitExceeded { reason } => {
                unreadable_count += 1;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    None,
                    entry.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-utf8-reader".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::LimitExceeded,
                    EvidenceDisposition::Insufficient,
                    vec![reason],
                    facts,
                ));
            }
            BlobReadOutcome::Error { reason, .. } => {
                unreadable_count += 1;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    None,
                    entry.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-utf8-reader".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Failed,
                    EvidenceDisposition::Insufficient,
                    vec![reason],
                    facts,
                ));
            }
        }
    }

    let lim = vec![
        "Presence of SECURITY.md does not prove incident response or disclosure effectiveness."
            .to_string(),
    ];

    if readable_count > 0 && unreadable_count == 0 {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Medium,
            "SECURITY_POLICY_PRESENT",
            refs,
            lim,
            vec![],
        )
    } else if readable_count > 0 && unreadable_count > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Medium,
            "SECURITY_POLICY_UNREADABLE",
            refs,
            lim,
            vec![
                "One or more candidate SECURITY.md files could not be read within bounds."
                    .to_string(),
            ],
        );
        ctx.push_finding(
            &rule,
            "Additional security policy candidate unreadable",
            "At least one SECURITY.md file is readable, while another candidate failed bounds or UTF-8 validation.",
            "Ensure all tracked SECURITY.md candidates are valid UTF-8 within configured size ceilings.",
        );
        rule
    } else if unreadable_count > 0 || !ctx.inventory.discovery_complete {
        if refs.is_empty() {
            refs.push(ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory prevents absence assertion.".to_string()],
                BTreeMap::new(),
            ));
        }
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            if unreadable_count > 0 {
                "SECURITY_POLICY_UNREADABLE"
            } else {
                "SECURITY_POLICY_SCOPE_INCOMPLETE"
            },
            refs,
            lim,
            vec![
                "Could not verify security policy readability or complete repository discovery."
                    .to_string(),
            ],
        )
    } else {
        let mut facts = BTreeMap::new();
        facts.insert("security_policy_absent".to_string(), FactValue::Bool(true));
        let inv_ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Medium,
            "SECURITY_POLICY_ABSENT",
            vec![inv_ev],
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Missing repository SECURITY.md policy",
            "Complete tracked-file inventory confirmed none of SECURITY.md, .github/SECURITY.md, or docs/SECURITY.md exists.",
            "Add a tracked SECURITY.md (at root, .github/, or docs/) documenting vulnerability reporting channels.",
        );
        rule
    }
}

/// AIVOGT-REPO-003: CODEOWNERS presence and basic syntax.
pub fn eval_repo_003(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "AIVOGT-REPO-003";
    let candidates = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"];

    if ctx.has_case_collision_for_candidates(&candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Conflicting,
            vec!["Case-insensitive path collision on CODEOWNERS candidates.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Low,
            "CODEOWNERS_UNVERIFIED",
            vec![ev],
            vec!["Case-folded collision makes CODEOWNERS selection ambiguous.".to_string()],
            vec!["Resolve case-colliding CODEOWNERS paths.".to_string()],
        );
    }

    if has_excluded_direct_candidate(ctx, &candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["A tracked CODEOWNERS candidate is excluded from static inspection.".into()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Low,
            "CODEOWNERS_UNVERIFIED",
            vec![ev],
            vec!["Excluded canonical or case-alias candidate prevents complete selection.".into()],
            vec!["Use readable, regular tracked candidate files.".into()],
        );
    }

    let matched: Vec<_> = candidates
        .iter()
        .filter_map(|p| ctx.inventory.entries_by_path.get(*p).cloned())
        .collect();

    if matched.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory prevents CODEOWNERS absence assertion.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::Low,
                "CODEOWNERS_UNVERIFIED",
                vec![ev],
                vec![],
                vec![
                    "Complete file inventory is required to confirm CODEOWNERS absence."
                        .to_string(),
                ],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("codeowners_absent".to_string(), FactValue::Bool(true));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Low,
            "CODEOWNERS_ABSENT",
            vec![ev],
            vec![
                "Syntax presence does not prove branch protection or review enforcement."
                    .to_string(),
            ],
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Missing CODEOWNERS file",
            "Complete inventory confirmed no CODEOWNERS file exists at CODEOWNERS, .github/CODEOWNERS, or docs/CODEOWNERS.",
            "Add a CODEOWNERS file defining accountable review owners for critical paths.",
        );
        return rule;
    }

    let mut refs = Vec::new();
    let mut total_valid = 0usize;
    let mut total_invalid = 0usize;
    let mut any_unreadable = false;

    for entry in &matched {
        match ctx.read_blob(entry) {
            BlobReadOutcome::Ok {
                bytes,
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(entry);
                let text = String::from_utf8_lossy(&bytes);
                let summary = parse_codeowners(&text);
                total_valid += summary.valid_entries;
                total_invalid += summary.invalid_entries;
                let parser_status = if summary.invalid_entries == 0 && summary.valid_entries > 0 {
                    ParserStatus::Success
                } else if summary.valid_entries > 0 {
                    ParserStatus::Partial
                } else {
                    ParserStatus::Failed
                };
                let disp = if summary.valid_entries > 0 {
                    EvidenceDisposition::Accepted
                } else {
                    EvidenceDisposition::Insufficient
                };

                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert(
                    "valid_entries".to_string(),
                    FactValue::Int(summary.valid_entries as i64),
                );
                facts.insert(
                    "invalid_entries".to_string(),
                    FactValue::Int(summary.invalid_entries as i64),
                );

                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: Some(1),
                        line_end: Some(summary.total_lines.max(1) as u64),
                        field: None,
                        stage: None,
                    },
                    Some(content_sha256),
                    Some(byte_length),
                    Some(ToolIdentity {
                        id: "aivogt-codeowners-parser".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    parser_status,
                    disp,
                    vec![],
                    facts,
                ));
            }
            BlobReadOutcome::LfsPointer { .. }
            | BlobReadOutcome::LimitExceeded { .. }
            | BlobReadOutcome::Error { .. } => {
                any_unreadable = true;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    None,
                    entry.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-codeowners-parser".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Failed,
                    EvidenceDisposition::Insufficient,
                    vec!["CODEOWNERS candidate could not be safely read or parsed.".to_string()],
                    facts,
                ));
            }
        }
    }

    let lim = vec!["CODEOWNERS syntax does not prove branch protection, review enforcement, or reviewer competence.".to_string()];

    if !any_unreadable && matched.len() == 1 && total_valid > 0 && total_invalid == 0 {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Low,
            "CODEOWNERS_VALID",
            refs,
            lim,
            vec![],
        )
    } else if total_valid > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Low,
            "CODEOWNERS_PARTIAL",
            refs,
            lim,
            vec!["One or more CODEOWNERS entries are invalid, unreadable, or duplicated across paths.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "CODEOWNERS partially valid",
            "A CODEOWNERS file exists with valid entries, but invalid entries or multiple/unreadable candidates were detected.",
            "Fix invalid CODEOWNERS lines and keep a single canonical CODEOWNERS file.",
        );
        rule
    } else {
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Low,
            "CODEOWNERS_UNVERIFIED",
            refs,
            lim,
            vec!["No valid CODEOWNERS entries could be verified.".to_string()],
        )
    }
}

// The read is scoped to a pinned blob; classification never executes Cargo.
fn cargo_manifest_proof(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    source: &TreeEntry,
    member: &TreeEntry,
    is_root: bool,
    dir: &str,
) -> (bool, String) {
    let (proof, hash, byte_length) = match ctx.read_blob(source) {
        BlobReadOutcome::Ok {
            bytes,
            content_sha256,
            byte_length,
            ..
        } => {
            let (parsed, attempted) = parse_toml_bounded(&bytes, ctx.limits);
            if attempted {
                ctx.mark_parsed(source);
            }
            let proof = parsed.and_then(|table| {
                let verified = if is_root {
                    cargo_root_explicit_member(&table, dir)
                } else {
                    cargo_member_uses_parent(&table)
                };
                if verified {
                    Ok(())
                } else {
                    Err(ParserStatus::Unsupported)
                }
            });
            (proof, Some(content_sha256), Some(byte_length))
        }
        BlobReadOutcome::LfsPointer {
            content_sha256,
            byte_length,
        } => (
            Err(ParserStatus::Unsupported),
            Some(content_sha256),
            Some(byte_length),
        ),
        BlobReadOutcome::LimitExceeded { .. } => {
            (Err(ParserStatus::LimitExceeded), None, source.byte_length)
        }
        BlobReadOutcome::Error { .. } => (Err(ParserStatus::Failed), None, source.byte_length),
    };
    let verified = proof.is_ok();
    let (status, disposition, limitations) = match proof {
        Ok(()) => (ParserStatus::Success, EvidenceDisposition::Accepted, vec![]),
        Err(status) => (
            status,
            EvidenceDisposition::Insufficient,
            vec!["Explicit Cargo workspace attribution could not be verified.".into()],
        ),
    };
    let facts = BTreeMap::from([
        (
            "manifest_path".into(),
            FactValue::String(member.path.clone()),
        ),
        (
            "workspace_root_manifest".into(),
            FactValue::String("Cargo.toml".into()),
        ),
        (
            "workspace_evidence_role".into(),
            FactValue::String(
                if is_root {
                    "root_declaration"
                } else {
                    "member_parent_resolution"
                }
                .into(),
            ),
        ),
        (
            "workspace_condition_verified".into(),
            FactValue::Bool(verified),
        ),
    ]);
    let evidence = ctx.record_file_evidence(
        rule_id,
        source,
        "scanner.parser_result",
        SourceLocator {
            path: Some(source.path.clone()),
            line_start: None,
            line_end: None,
            field: None,
            stage: None,
        },
        hash,
        byte_length,
        Some(ToolIdentity {
            id: "aivogt-toml-parser".into(),
            version: SCANNER_VERSION.into(),
        }),
        status,
        disposition,
        limitations,
        facts,
    );
    (verified, evidence)
}

fn prove_cargo_root_attribution(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    member: &TreeEntry,
    dir: &str,
    refs: &mut Vec<String>,
    paths: &AttributionPaths,
) -> bool {
    let Some(root) = ctx.inventory.entries_by_path.get("Cargo.toml").cloned() else {
        return false;
    };
    // Do not infer the nearest Cargo workspace through an intermediate manifest,
    // excluded object, or case-conflicting root/member/lock path.
    if ["Cargo.toml", "Cargo.lock", member.path.as_str()]
        .iter()
        .any(|p| ctx.has_case_collision(p) || paths.excluded.contains(&p.to_ascii_lowercase()))
    {
        return false;
    }
    let mut parent = dir;
    while let Some((ancestor, _)) = parent.rsplit_once('/') {
        let possible_manifest = format!("{ancestor}/Cargo.toml");
        if attribution_path_present(paths, &possible_manifest) {
            return false;
        }
        parent = ancestor;
    }
    let (root_ok, root_ev) = cargo_manifest_proof(ctx, rule_id, &root, member, true, dir);
    refs.push(root_ev);
    let (member_ok, member_ev) = cargo_manifest_proof(ctx, rule_id, member, member, false, dir);
    refs.push(member_ev);
    root_ok && member_ok
}

const JS_LOCK_NAMES: [&str; 6] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];
const JS_CONFIG_NAMES: [&str; 7] = [
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "pnpm-workspace.yaml",
    ".pnpmfile.cjs",
    "pnpmfile.cjs",
    "bunfig.toml",
];

struct AttributionPaths {
    present: HashSet<String>,
    excluded: HashSet<String>,
}
fn attribution_path_present(paths: &AttributionPaths, path: &str) -> bool {
    paths.present.contains(&path.to_ascii_lowercase())
}

fn js_manifest_proof(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    source: &TreeEntry,
    member: &TreeEntry,
    manager: &str,
    dir: &str,
    root: bool,
) -> (bool, String) {
    let workspace_yaml = source.path == "pnpm-workspace.yaml";
    let (proof, hash, byte_length) = match ctx.read_blob(source) {
        BlobReadOutcome::Ok {
            bytes,
            content_sha256,
            byte_length,
            ..
        } => {
            let (proof, attempted) = if workspace_yaml {
                classify_pnpm_workspace(&bytes, ctx.limits, dir)
            } else {
                classify_manifest(&bytes, ctx.limits, manager, dir, root)
            };
            if attempted {
                ctx.mark_parsed(source);
            }
            (proof, Some(content_sha256), Some(byte_length))
        }
        BlobReadOutcome::LfsPointer {
            content_sha256,
            byte_length,
        } => (
            Err(ParserStatus::Unsupported),
            Some(content_sha256),
            Some(byte_length),
        ),
        BlobReadOutcome::LimitExceeded { .. } => {
            (Err(ParserStatus::LimitExceeded), None, source.byte_length)
        }
        BlobReadOutcome::Error { .. } => (Err(ParserStatus::Failed), None, source.byte_length),
    };
    let verified = proof.is_ok();
    let (status, disposition, limitations) = match proof {
        Ok(()) => (ParserStatus::Success, EvidenceDisposition::Accepted, vec![]),
        Err(status) => (
            status,
            EvidenceDisposition::Insufficient,
            vec!["Explicit JavaScript workspace attribution could not be verified.".into()],
        ),
    };
    let evidence = ctx.record_file_evidence(
        rule_id,
        source,
        "scanner.parser_result",
        SourceLocator {
            path: Some(source.path.clone()),
            line_start: None,
            line_end: None,
            field: None,
            stage: None,
        },
        hash,
        byte_length,
        Some(ToolIdentity {
            id: if workspace_yaml {
                "aivogt-yaml-safe"
            } else {
                "aivogt-json-strict"
            }
            .into(),
            version: SCANNER_VERSION.into(),
        }),
        status,
        disposition,
        limitations,
        BTreeMap::from([
            (
                "manifest_path".into(),
                FactValue::String(member.path.clone()),
            ),
            (
                "workspace_root_manifest".into(),
                FactValue::String("package.json".into()),
            ),
            (
                "workspace_evidence_role".into(),
                FactValue::String(
                    if workspace_yaml {
                        "pnpm_workspace_declaration"
                    } else if root {
                        "root_declaration"
                    } else {
                        "member_manifest"
                    }
                    .into(),
                ),
            ),
            (
                "workspace_manager".into(),
                FactValue::String(manager.into()),
            ),
            (
                "workspace_condition_verified".into(),
                FactValue::Bool(verified),
            ),
        ]),
    );
    (verified, evidence)
}

fn prove_js_root_attribution(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    member: &TreeEntry,
    dir: &str,
    lock: &TreeEntry,
    refs: &mut Vec<String>,
    paths: &AttributionPaths,
) -> bool {
    let manager = match lock.path.as_str() {
        "package-lock.json" => "npm",
        "yarn.lock" => "yarn",
        "pnpm-lock.yaml" => "pnpm",
        "bun.lock" | "bun.lockb" => "bun",
        _ => return false,
    };
    let Some(root) = ctx.inventory.entries_by_path.get("package.json").cloned() else {
        return false;
    };
    if ["package.json", lock.path.as_str(), member.path.as_str()]
        .iter()
        .any(|p| ctx.has_case_collision(p) || paths.excluded.contains(&p.to_ascii_lowercase()))
        || JS_LOCK_NAMES
            .iter()
            .filter(|p| attribution_path_present(paths, p))
            .count()
            != 1
    {
        return false;
    }
    // Ambiguous workspace configuration or intermediate project roots are not
    // evaluated. Include excluded/case-variant files rather than assuming absence.
    if JS_CONFIG_NAMES.iter().any(|p| {
        (*p != "pnpm-workspace.yaml" || manager != "pnpm") && attribution_path_present(paths, p)
    }) {
        return false;
    }
    let yaml = if manager == "pnpm" {
        let config = "pnpm-workspace.yaml";
        if ctx.has_case_collision(config)
            || paths.excluded.contains(config)
            || [".pnpmfile.mjs", "pnpmfile.mjs", "pnpm-workspace.yml"]
                .iter()
                .any(|p| attribution_path_present(paths, p))
        {
            return false;
        }
        let Some(entry) = ctx.inventory.entries_by_path.get(config).cloned() else {
            return false;
        };
        Some(entry)
    } else {
        None
    };
    let mut parent = dir;
    loop {
        if manager == "pnpm"
            && [".pnpmfile.mjs", "pnpmfile.mjs", "pnpm-workspace.yml"]
                .iter()
                .any(|p| attribution_path_present(paths, &format!("{parent}/{p}")))
        {
            return false;
        }
        if JS_CONFIG_NAMES
            .iter()
            .any(|p| attribution_path_present(paths, &format!("{parent}/{p}")))
        {
            return false;
        }
        if parent != dir
            && (attribution_path_present(paths, &format!("{parent}/package.json"))
                || JS_LOCK_NAMES
                    .iter()
                    .any(|p| attribution_path_present(paths, &format!("{parent}/{p}"))))
        {
            return false;
        }
        let Some((ancestor, _)) = parent.rsplit_once('/') else {
            break;
        };
        parent = ancestor;
    }
    let (root_ok, root_ev) = js_manifest_proof(ctx, rule_id, &root, member, manager, dir, true);
    refs.push(root_ev);
    let (member_ok, member_ev) =
        js_manifest_proof(ctx, rule_id, member, member, manager, dir, false);
    refs.push(member_ev);
    let yaml_ok = if let Some(yaml) = yaml {
        let (ok, ev) = js_manifest_proof(ctx, rule_id, &yaml, member, manager, dir, true);
        refs.push(ev);
        ok
    } else {
        true
    };
    root_ok && member_ok && yaml_ok
}

// Bounded Dart/Pub candidate check: prove only a readable, recognizable
// same-directory pair, never dependency resolution or workspace membership.
fn dart_yaml_proof(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    entry: &TreeEntry,
    manifest: bool,
) -> (bool, String) {
    let (proof, hash, byte_length) = match ctx.read_blob(entry) {
        BlobReadOutcome::Ok {
            bytes,
            content_sha256,
            byte_length,
            ..
        } => {
            let (proof, attempted) = classify_pub_yaml(&bytes, ctx.limits, manifest);
            if attempted {
                ctx.mark_parsed(entry);
            }
            (proof, Some(content_sha256), Some(byte_length))
        }
        BlobReadOutcome::LfsPointer {
            content_sha256,
            byte_length,
        } => (
            Err(ParserStatus::Unsupported),
            Some(content_sha256),
            Some(byte_length),
        ),
        BlobReadOutcome::LimitExceeded { .. } => {
            (Err(ParserStatus::LimitExceeded), None, entry.byte_length)
        }
        BlobReadOutcome::Error { .. } => (Err(ParserStatus::Failed), None, entry.byte_length),
    };
    let verified = proof.is_ok();
    let (status, disposition, limitations) = match proof {
        Ok(()) => (ParserStatus::Success, EvidenceDisposition::Accepted, vec![]),
        Err(status) => (status, EvidenceDisposition::Insufficient,
            vec!["Dart manifest or lockfile is unreadable, malformed, or outside the bounded standalone profile.".into()]),
    };
    let ev = ctx.record_file_evidence(
        rule_id,
        entry,
        "scanner.parser_result",
        SourceLocator {
            path: Some(entry.path.clone()),
            line_start: None,
            line_end: None,
            field: None,
            stage: None,
        },
        hash,
        byte_length,
        Some(ToolIdentity {
            id: "aivogt-yaml-safe".into(),
            version: SCANNER_VERSION.into(),
        }),
        status,
        disposition,
        limitations,
        BTreeMap::from([
            ("ecosystem".into(), FactValue::String("dart_pub".into())),
            (
                "pub_evidence_role".into(),
                FactValue::String(if manifest { "manifest" } else { "lockfile" }.into()),
            ),
            ("classification_verified".into(), FactValue::Bool(verified)),
        ]),
    );
    (verified, ev)
}

/// AIVOGT-REPO-004: Dependency lockfile coverage across detected ecosystems.
pub fn eval_repo_004(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "AIVOGT-REPO-004";
    if !ctx.inventory.discovery_complete {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["Incomplete inventory prevents reliable lockfile coverage analysis.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "ECOSYSTEM_UNRESOLVED",
            vec![ev],
            vec![],
            vec!["Complete inventory is required for lockfile coverage.".to_string()],
        );
    }

    // Group by parent directory (monorepo-aware per directory)
    let mut dirs_with_manifests: BTreeMap<String, Vec<(&str, &TreeEntry)>> = BTreeMap::new();
    for path in &ctx.inventory.ordered_paths {
        let Some(entry) = ctx.inventory.entries_by_path.get(path) else {
            continue;
        };
        let (dir, fname) = match path.rsplit_once('/') {
            Some((d, f)) => (d.to_string(), f),
            None => (String::new(), path.as_str()),
        };
        let eco = match fname {
            "package.json" => Some("npm_family"),
            "Cargo.toml" => Some("cargo"),
            "pyproject.toml" => Some("poetry_or_python"),
            "Pipfile" => Some("pipenv"),
            "Gemfile" => Some("bundler"),
            "go.mod" => Some("gomod"),
            "pubspec.yaml" => Some("dart_pub"),
            _ => None,
        };
        if let Some(eco_id) = eco {
            dirs_with_manifests
                .entry(dir)
                .or_default()
                .push((eco_id, entry));
        }
    }

    let excluded: HashSet<String> = ctx
        .inventory
        .excluded_paths
        .iter()
        .filter_map(|p| p.split_once(':').map(|(_, path)| path.to_ascii_lowercase()))
        .collect();
    let attribution_paths = AttributionPaths {
        present: ctx
            .inventory
            .ordered_paths
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .chain(excluded.iter().cloned())
            .collect(),
        excluded,
    };

    let mut refs = Vec::new();
    let mut covered_count = 0usize;
    let mut missing_count = 0usize;
    let mut unresolved_count = 0usize;

    // A case-folded-only or excluded Pub manifest cannot establish absence.
    let ambiguous_pub_manifest = ctx.inventory.ordered_paths.iter().any(|p| {
        let name = p.rsplit('/').next().unwrap_or(p);
        name.eq_ignore_ascii_case("pubspec.yaml") && name != "pubspec.yaml"
    }) || attribution_paths
        .excluded
        .iter()
        .any(|p| p.rsplit('/').next() == Some("pubspec.yaml"));
    if ambiguous_pub_manifest {
        unresolved_count += 1;
        refs.push(ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                    "Excluded or noncanonical Pub manifest candidate prevents complete coverage."
                        .into(),
                ],
            BTreeMap::new(),
        ));
    }

    for (dir, manifests) in &dirs_with_manifests {
        for (eco_id, entry) in manifests {
            let join = |name: &str| {
                if dir.is_empty() {
                    name.to_string()
                } else {
                    format!("{dir}/{name}")
                }
            };

            if *eco_id == "dart_pub" {
                let lock_path = join("pubspec.lock");
                let override_path = join("pubspec_overrides.yaml");
                let ambiguous = [entry.path.as_str(), lock_path.as_str()].iter().any(|p| {
                    ctx.has_case_collision(p)
                        || attribution_paths.excluded.contains(&p.to_ascii_lowercase())
                }) || attribution_path_present(&attribution_paths, &override_path);
                if ambiguous {
                    unresolved_count += 1;
                    refs.push(ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Insufficient,
                        vec!["Excluded/case-conflicting Pub path or resolution override is outside the standalone profile.".into()],
                        BTreeMap::from([("manifest_path".into(), FactValue::String(entry.path.clone()))])));
                    continue;
                }
                let (manifest_ok, manifest_ev) = dart_yaml_proof(ctx, rule_id, entry, true);
                refs.push(manifest_ev);
                if !manifest_ok {
                    unresolved_count += 1;
                    continue;
                }
                // A Dart application normally commits its lock; library packages
                // need not. Do not judge missing locks or borrow a parent's lock
                // without proving package purpose and workspace resolution.
                let Some(lock) = ctx.inventory.entries_by_path.get(&lock_path).cloned() else {
                    unresolved_count += 1;
                    refs.push(ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Insufficient,
                        vec!["No canonical same-directory Pub lockfile; library/application purpose and shared workspace resolution are unverified.".into()],
                        BTreeMap::from([("manifest_path".into(), FactValue::String(entry.path.clone())),
                            ("lockfile_present".into(), FactValue::Bool(false))])));
                    continue;
                };
                let (lock_ok, lock_ev) = dart_yaml_proof(ctx, rule_id, &lock, false);
                refs.push(lock_ev);
                if lock_ok {
                    covered_count += 1;
                    refs.push(ctx.record_file_evidence(rule_id, &lock, "github.blob_metadata", SourceLocator {
                        path: Some(lock.path.clone()), line_start: None, line_end: None, field: None, stage: None,
                    }, None, lock.byte_length, None, ParserStatus::NotRequired, EvidenceDisposition::Accepted,
                        vec!["Presence and bounded shape only; dependency consistency and resolution not verified.".into()], BTreeMap::from([
                            ("manifest_path".into(), FactValue::String(entry.path.clone())),
                            ("ecosystem".into(), FactValue::String("dart_pub".into())),
                            ("lockfile_present".into(), FactValue::Bool(true)),
                            ("lockfile_path".into(), FactValue::String(lock.path.clone())),
                        ])));
                } else {
                    unresolved_count += 1;
                }
                continue;
            }

            let (applicable, expected_locks): (bool, Vec<String>) = match *eco_id {
                "npm_family" => (
                    true,
                    vec![
                        join("package-lock.json"),
                        join("npm-shrinkwrap.json"),
                        join("pnpm-lock.yaml"),
                        join("yarn.lock"),
                        join("bun.lock"),
                        join("bun.lockb"),
                    ],
                ),
                "cargo" => (true, vec![join("Cargo.lock")]),
                "pipenv" => (true, vec![join("Pipfile.lock")]),
                "bundler" => (true, vec![join("Gemfile.lock")]),
                "gomod" => (true, vec![join("go.sum")]),
                "poetry_or_python" => {
                    // A typed, bounded TOML classifier distinguishes real table/key
                    // definitions from comments and strings. Preserve the raw evidence.
                    let (classified, hash, byte_length) = match ctx.read_blob(entry) {
                        BlobReadOutcome::Ok {
                            bytes,
                            content_sha256,
                            byte_length,
                            ..
                        } => {
                            let (classification, attempted) = classify_poetry(&bytes, ctx.limits);
                            if attempted {
                                ctx.mark_parsed(entry);
                            }
                            (classification, Some(content_sha256), Some(byte_length))
                        }
                        BlobReadOutcome::LfsPointer {
                            content_sha256,
                            byte_length,
                        } => (
                            Err(ParserStatus::Unsupported),
                            Some(content_sha256),
                            Some(byte_length),
                        ),
                        BlobReadOutcome::LimitExceeded { .. } => {
                            (Err(ParserStatus::LimitExceeded), None, entry.byte_length)
                        }
                        BlobReadOutcome::Error { .. } => {
                            (Err(ParserStatus::Failed), None, entry.byte_length)
                        }
                    };
                    let mut facts = BTreeMap::new();
                    facts.insert("path".into(), FactValue::String(entry.path.clone()));
                    facts.insert(
                        "classification_verified".into(),
                        FactValue::Bool(classified.is_ok()),
                    );
                    if let Ok(is_poetry) = classified {
                        facts.insert("poetry_detected".into(), FactValue::Bool(is_poetry));
                    }
                    let (status, disposition, limitations) = match classified {
                        Ok(_) => (ParserStatus::Success, EvidenceDisposition::Accepted, vec![]),
                        Err(status) => (
                            status,
                            EvidenceDisposition::Insufficient,
                            vec![
                                "Manifest classification unavailable or outside parser limits."
                                    .into(),
                            ],
                        ),
                    };
                    refs.push(ctx.record_file_evidence(
                        rule_id,
                        entry,
                        "scanner.parser_result",
                        SourceLocator {
                            path: Some(entry.path.clone()),
                            line_start: None,
                            line_end: None,
                            field: None,
                            stage: None,
                        },
                        hash,
                        byte_length,
                        Some(ToolIdentity {
                            id: "aivogt-toml-parser".into(),
                            version: SCANNER_VERSION.into(),
                        }),
                        status,
                        disposition,
                        limitations,
                        facts,
                    ));
                    match classified {
                        Ok(is_poetry) => (is_poetry, vec![join("poetry.lock")]),
                        Err(_) => {
                            unresolved_count += 1;
                            (false, vec![])
                        }
                    }
                }
                _ => (false, vec![]),
            };

            if !applicable {
                continue;
            }

            // New Bun candidates are only affirmative when the exact regular
            // lock path is unambiguous. Legacy binary bun.lockb is presence-only.
            if *eco_id == "npm_family"
                && ["bun.lock", "bun.lockb"]
                    .iter()
                    .any(|n| attribution_path_present(&attribution_paths, &join(n)))
                && (JS_LOCK_NAMES
                    .iter()
                    .filter(|n| attribution_path_present(&attribution_paths, &join(n)))
                    .count()
                    != 1
                    || ["bun.lock", "bun.lockb"].iter().any(|n| {
                        let p = join(n);
                        attribution_path_present(&attribution_paths, &p)
                            && (ctx.has_case_collision(&p)
                                || attribution_paths.excluded.contains(&p.to_ascii_lowercase())
                                || !ctx.inventory.entries_by_path.contains_key(&p))
                    }))
            {
                unresolved_count += 1;
                refs.push(ctx.record_inventory_evidence(
                    rule_id,
                    EvidenceDisposition::Insufficient,
                    vec!["Bun lockfile candidate is ambiguous or excluded.".into()],
                    BTreeMap::from([(
                        "manifest_path".into(),
                        FactValue::String(entry.path.clone()),
                    )]),
                ));
                continue;
            }
            let matched_lock = expected_locks
                .iter()
                .find_map(|lp| ctx.inventory.entries_by_path.get(lp).cloned());

            // A root Cargo.lock is not proof of coverage for an unrelated nested crate.
            // The bounded static proof supports explicit literal membership only.
            let matched_lock = if matched_lock.is_none() && *eco_id == "cargo" && !dir.is_empty() {
                if let Some(root_lock) = ctx.inventory.entries_by_path.get("Cargo.lock").cloned() {
                    if !prove_cargo_root_attribution(
                        ctx,
                        rule_id,
                        entry,
                        dir,
                        &mut refs,
                        &attribution_paths,
                    ) {
                        unresolved_count += 1;
                        refs.push(ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Insufficient,
                            vec!["A root Cargo.lock exists but workspace membership is unverified.".into()],
                            BTreeMap::from([("manifest_path".into(), FactValue::String(entry.path.clone()))])));
                        continue;
                    }
                    Some(root_lock)
                } else {
                    None
                }
            } else {
                matched_lock
            };
            // A root npm-family lock is not evidence for an arbitrary nested manifest.
            let matched_lock = if matched_lock.is_none()
                && *eco_id == "npm_family"
                && !dir.is_empty()
            {
                if let Some(root_lock) = [
                    "pnpm-lock.yaml",
                    "yarn.lock",
                    "package-lock.json",
                    "bun.lock",
                    "bun.lockb",
                ]
                .iter()
                .find_map(|p| ctx.inventory.entries_by_path.get(*p).cloned())
                {
                    if !prove_js_root_attribution(
                        ctx,
                        rule_id,
                        entry,
                        dir,
                        &root_lock,
                        &mut refs,
                        &attribution_paths,
                    ) {
                        unresolved_count += 1;
                        refs.push(ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Insufficient,
                            vec!["A root JavaScript lockfile exists but workspace membership or lock-sharing policy is unverified.".into()],
                            BTreeMap::from([("manifest_path".into(), FactValue::String(entry.path.clone()))])));
                        continue;
                    }
                    Some(root_lock)
                } else {
                    None
                }
            } else {
                matched_lock
            };

            let mut facts = BTreeMap::new();
            facts.insert(
                "manifest_path".to_string(),
                FactValue::String(entry.path.clone()),
            );
            facts.insert(
                "ecosystem".to_string(),
                FactValue::String((*eco_id).to_string()),
            );

            if let Some(lock_entry) = matched_lock {
                covered_count += 1;
                if !dir.is_empty()
                    && ((*eco_id == "cargo" && lock_entry.path == "Cargo.lock")
                        || (*eco_id == "npm_family"
                            && matches!(
                                lock_entry.path.as_str(),
                                "package-lock.json"
                                    | "yarn.lock"
                                    | "pnpm-lock.yaml"
                                    | "bun.lock"
                                    | "bun.lockb"
                            )))
                {
                    facts.insert(
                        "workspace_attribution".into(),
                        FactValue::String("explicit_literal_membership".into()),
                    );
                }
                facts.insert("lockfile_present".to_string(), FactValue::Bool(true));
                facts.insert(
                    "lockfile_path".to_string(),
                    FactValue::String(lock_entry.path.clone()),
                );
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &lock_entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(lock_entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    None,
                    lock_entry.byte_length,
                    None,
                    ParserStatus::NotRequired,
                    EvidenceDisposition::Accepted,
                    vec![],
                    facts,
                ));
            } else {
                missing_count += 1;
                facts.insert("lockfile_present".to_string(), FactValue::Bool(false));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "github.blob_metadata",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: None,
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    None,
                    entry.byte_length,
                    None,
                    ParserStatus::NotRequired,
                    EvidenceDisposition::Accepted,
                    vec![],
                    facts,
                ));
            }
        }
    }

    let lim = vec!["Lockfile presence does not prove reproducible builds, SBOM completeness, or vulnerability-free dependencies.".to_string()];

    if unresolved_count > 0 {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["Detected manifest classification or workspace attribution could not be established within the reviewed scope.".into()],
            BTreeMap::new(),
        );
        refs.push(ev);
        return make_rule(rule_id, RuleOutcome::Unverified, Severity::Medium,
            "ECOSYSTEM_UNRESOLVED", refs, lim,
            vec!["At least one manifest classification or workspace attribution remains unverified; complete lockfile coverage cannot be established.".into()]);
    }
    if covered_count == 0 && missing_count == 0 {
        let mut facts = BTreeMap::new();
        facts.insert("supported_manifest_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::Medium,
            "NO_SUPPORTED_ECOSYSTEM",
            {
                refs.push(ev);
                refs
            },
            lim,
            vec![],
        );
    }

    if missing_count == 0 && unresolved_count == 0 {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Medium,
            "LOCKFILES_COMPLETE",
            refs,
            lim,
            vec![],
        )
    } else if covered_count > 0 && missing_count > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Medium,
            "LOCKFILE_COVERAGE_PARTIAL",
            refs,
            lim,
            vec!["Some detected ecosystems have lockfiles while others do not.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Partial dependency lockfile coverage",
            "At least one detected dependency manifest has a lockfile, while one or more other manifests lack a corresponding lockfile.",
            "Generate and commit lockfiles for every active package manager manifest.",
        );
        rule
    } else {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Medium,
            "LOCKFILE_MISSING",
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Missing dependency lockfile(s)",
            "Supported dependency manifest(s) were detected in complete inventory without corresponding lockfiles.",
            "Generate and commit the required lockfiles (e.g., Cargo.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, poetry.lock, go.sum; Pub application lockfiles require separate purpose and resolution review).",
        );
        rule
    }
}

/// AIVOGT-REPO-005: Dependabot configuration presence and parseability.
pub fn eval_repo_005(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "AIVOGT-REPO-005";
    let candidates = [".github/dependabot.yml", ".github/dependabot.yaml"];

    if ctx.has_case_collision_for_candidates(&candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Conflicting,
            vec!["Case-insensitive path collision on Dependabot configuration.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Low,
            "DEPENDABOT_CONFIG_UNVERIFIED",
            vec![ev],
            vec![],
            vec!["Resolve case-colliding Dependabot paths.".to_string()],
        );
    }

    if has_excluded_direct_candidate(ctx, &candidates) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["A tracked Dependabot candidate is excluded from static inspection.".into()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Low,
            "DEPENDABOT_CONFIG_UNVERIFIED",
            vec![ev],
            vec![],
            vec!["Excluded canonical or case-alias candidate prevents complete selection.".into()],
        );
    }

    let matched: Vec<_> = candidates
        .iter()
        .filter_map(|p| ctx.inventory.entries_by_path.get(*p).cloned())
        .collect();

    let lim = vec![
        "Configuration presence does not prove Dependabot alerts are enabled, triaged, or merged."
            .to_string(),
    ];

    if matched.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory prevents Dependabot absence assertion.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::Low,
                "DEPENDABOT_CONFIG_UNVERIFIED",
                vec![ev],
                lim,
                vec!["Complete inventory is required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("dependabot_absent".to_string(), FactValue::Bool(true));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Low,
            "DEPENDABOT_CONFIG_ABSENT",
            vec![ev],
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Missing Dependabot configuration",
            "Complete inventory confirmed neither .github/dependabot.yml nor .github/dependabot.yaml exists.",
            "Add .github/dependabot.yml with version: 2 and update schedules for active ecosystems.",
        );
        return rule;
    }

    let entry = &matched[0];
    match ctx.read_blob(entry) {
        BlobReadOutcome::Ok {
            bytes,
            content_sha256,
            byte_length,
            ..
        } => {
            ctx.mark_parsed(entry);
            let text = String::from_utf8_lossy(&bytes);
            let parsed = parse_yaml_without_tags(&text, ctx.limits);

            if parsed.status != ParserStatus::Success || parsed.duplicate_keys {
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert(
                    "duplicate_keys".to_string(),
                    FactValue::Bool(parsed.duplicate_keys),
                );
                let ev = ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: Some(1),
                        line_end: None,
                        field: None,
                        stage: None,
                    },
                    Some(content_sha256),
                    Some(byte_length),
                    Some(ToolIdentity {
                        id: "aivogt-yaml-safe".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    parsed.status,
                    EvidenceDisposition::Rejected,
                    parsed
                        .error_code
                        .into_iter()
                        .chain(parsed.unsupported_features)
                        .collect(),
                    facts,
                );
                return make_rule(
                    rule_id,
                    RuleOutcome::Unverified,
                    Severity::Low,
                    "DEPENDABOT_CONFIG_UNVERIFIED",
                    vec![ev],
                    lim,
                    vec!["Dependabot YAML failed safe parsing, duplicate-key check, or parser bounds.".to_string()],
                );
            }

            let Some(root) = parsed.root else {
                let ev = ctx.record_inventory_evidence(
                    rule_id,
                    EvidenceDisposition::Insufficient,
                    vec!["Empty YAML document.".to_string()],
                    BTreeMap::new(),
                );
                return make_rule(
                    rule_id,
                    RuleOutcome::Unverified,
                    Severity::Low,
                    "DEPENDABOT_CONFIG_UNVERIFIED",
                    vec![ev],
                    lim,
                    vec!["Empty Dependabot YAML.".to_string()],
                );
            };

            let top_version = root.node.get("version").and_then(|v| v.node.as_int());
            let top_version_present = top_version.is_some();
            let version_supported = top_version == Some(2);
            let updates = root
                .node
                .get("updates")
                .and_then(|u| u.node.as_seq())
                .unwrap_or(&[]);

            let mut valid_entries = 0usize;
            let mut invalid_entries = 0usize;
            for item in updates {
                let has_eco = item
                    .node
                    .get("package-ecosystem")
                    .and_then(|v| v.node.as_str())
                    .is_some_and(|s| !s.is_empty());
                let has_dir = item
                    .node
                    .get("directory")
                    .and_then(|v| v.node.as_str())
                    .is_some_and(|s| !s.is_empty());
                let has_sched = item
                    .node
                    .get("schedule")
                    .and_then(|s| s.node.get("interval"))
                    .and_then(|i| i.node.as_str())
                    .is_some_and(|s| {
                        matches!(
                            s,
                            "daily"
                                | "weekly"
                                | "monthly"
                                | "quarterly"
                                | "semiannually"
                                | "yearly"
                        )
                    });
                if has_eco && has_dir && has_sched {
                    valid_entries += 1;
                } else {
                    invalid_entries += 1;
                }
            }

            let mut facts = BTreeMap::new();
            facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
            facts.insert(
                "top_level_version_present".to_string(),
                FactValue::Bool(top_version_present),
            );
            facts.insert(
                "version_2_verified".into(),
                FactValue::Bool(version_supported),
            );
            facts.insert(
                "update_entry_count".to_string(),
                FactValue::Int(updates.len() as i64),
            );
            facts.insert(
                "valid_entry_count".to_string(),
                FactValue::Int(valid_entries as i64),
            );
            facts.insert(
                "invalid_entry_count".to_string(),
                FactValue::Int(invalid_entries as i64),
            );

            let ev = ctx.record_file_evidence(
                rule_id,
                entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(entry.path.clone()),
                    line_start: Some(root.line),
                    line_end: None,
                    field: Some("updates".to_string()),
                    stage: None,
                },
                Some(content_sha256),
                Some(byte_length),
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                EvidenceDisposition::Accepted,
                vec![],
                facts,
            );

            if version_supported && valid_entries > 0 && invalid_entries == 0 && matched.len() == 1
            {
                make_rule(
                    rule_id,
                    RuleOutcome::Pass,
                    Severity::Low,
                    "DEPENDABOT_CONFIG_VALID",
                    vec![ev],
                    lim,
                    vec![],
                )
            } else {
                let rule = make_rule(
                    rule_id,
                    RuleOutcome::Partial,
                    Severity::Low,
                    "DEPENDABOT_CONFIG_PARTIAL",
                    vec![ev],
                    lim,
                    vec!["Dependabot config is missing supported version 2, valid update entries, or contains incomplete update blocks.".to_string()],
                );
                ctx.push_finding(
                    &rule,
                    "Dependabot configuration incomplete",
                    "Dependabot YAML parsed but is missing supported version 2 or one or more entries lack package-ecosystem, directory, or supported schedule.interval.",
                    "Ensure top-level version: 2 and complete package-ecosystem, directory, and schedule.interval in every update entry.",
                );
                rule
            }
        }
        BlobReadOutcome::LfsPointer { .. }
        | BlobReadOutcome::LimitExceeded { .. }
        | BlobReadOutcome::Error { .. } => {
            let mut facts = BTreeMap::new();
            facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
            let ev = ctx.record_file_evidence(
                rule_id,
                entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(entry.path.clone()),
                    line_start: None,
                    line_end: None,
                    field: None,
                    stage: None,
                },
                None,
                entry.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Failed,
                EvidenceDisposition::Insufficient,
                vec!["Dependabot file could not be read within bounds.".to_string()],
                facts,
            );
            make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::Low,
                "DEPENDABOT_CONFIG_UNVERIFIED",
                vec![ev],
                lim,
                vec!["Dependabot candidate unreadable or exceeded limits.".to_string()],
            )
        }
    }
}
