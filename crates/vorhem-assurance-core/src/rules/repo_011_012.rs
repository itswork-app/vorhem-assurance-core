use super::{make_rule, EvalContext};
use crate::collector::BlobReadOutcome;
use crate::model::{
    EvidenceDisposition, FactValue, ParserStatus, RuleOutcome, RuleResult, Severity, SourceLocator,
    StageId, ToolIdentity, SCANNER_VERSION,
};
use crate::parsers::dockerfile::{parse_dockerfile, EffectiveUserClass};
use std::collections::BTreeMap;

fn is_dockerfile_path(path: &str) -> bool {
    let fname = path.rsplit_once('/').map(|(_, f)| f).unwrap_or(path);
    fname == "Dockerfile" || fname.starts_with("Dockerfile.") || fname.ends_with(".Dockerfile")
}

/// VORHEM-REPO-011: Container non-root declaration.
pub fn eval_repo_011(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "VORHEM-REPO-011";
    let lim = vec!["Bounded final-stage literal USER declaration (including local stage inheritance) does not resolve base image config, named user UID, runtime container user or orchestrator security context.".to_string()];

    if !ctx.inventory.discovery_complete {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["Incomplete inventory prevents Dockerfile coverage verification.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CONTAINER_USER_UNRESOLVED",
            vec![ev],
            lim,
            vec!["Complete inventory required.".to_string()],
        );
    }

    let folded_dockerfile = |path: &str| {
        let fname = path
            .rsplit_once('/')
            .map(|(_, f)| f)
            .unwrap_or(path)
            .to_ascii_lowercase();
        fname == "dockerfile" || fname.starts_with("dockerfile.") || fname.ends_with(".dockerfile")
    };
    let ambiguous = ctx.inventory.excluded_paths.iter().any(|e| {
        e.split_once(':')
            .is_some_and(|(_, path)| folded_dockerfile(path))
    }) || ctx
        .inventory
        .case_collisions
        .iter()
        .any(|p| folded_dockerfile(p))
        || ctx
            .inventory
            .ordered_paths
            .iter()
            .any(|p| folded_dockerfile(p) && !is_dockerfile_path(p));
    if ambiguous {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-ambiguous Dockerfile candidate prevents declaration inventory."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CONTAINER_USER_UNRESOLVED",
            vec![ev],
            lim,
            vec!["Use readable regular canonical Dockerfile candidates.".into()],
        );
    }

    let dockerfiles: Vec<_> = ctx
        .inventory
        .ordered_paths
        .iter()
        .filter(|p| is_dockerfile_path(p))
        .filter_map(|p| ctx.inventory.entries_by_path.get(p).cloned())
        .collect();

    if dockerfiles.is_empty() {
        let mut facts = BTreeMap::new();
        facts.insert("dockerfile_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::Medium,
            "NO_DOCKERFILES",
            vec![ev],
            lim,
            vec![],
        );
    }

    let mut refs = Vec::new();
    let mut pass_count = 0usize;
    let mut root_count = 0usize;
    let mut missing_count = 0usize;
    let mut unresolved_count = 0usize;

    for entry in &dockerfiles {
        match ctx.read_blob(entry) {
            BlobReadOutcome::Ok {
                bytes,
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(entry);
                let text = String::from_utf8_lossy(&bytes);
                let parsed = parse_dockerfile(&text);

                if !parsed.parse_ok || parsed.stages.is_empty() {
                    unresolved_count += 1;
                    let mut facts = BTreeMap::new();
                    facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                    refs.push(ctx.record_file_evidence(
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
                            id: "vorhem-dockerfile-parser".to_string(),
                            version: SCANNER_VERSION.to_string(),
                        }),
                        ParserStatus::Failed,
                        EvidenceDisposition::Insufficient,
                        parsed.error_reason.into_iter().collect(),
                        facts,
                    ));
                    continue;
                }

                let final_stage = parsed.stages.last().expect("non-empty stages");
                let class_str = match final_stage.effective_user_class {
                    EffectiveUserClass::NonRoot => {
                        pass_count += 1;
                        "non_root"
                    }
                    EffectiveUserClass::Root => {
                        root_count += 1;
                        "root"
                    }
                    EffectiveUserClass::Missing => {
                        missing_count += 1;
                        "missing"
                    }
                    EffectiveUserClass::Variable => {
                        unresolved_count += 1;
                        "variable"
                    }
                    EffectiveUserClass::Unresolved => {
                        unresolved_count += 1;
                        "unresolved"
                    }
                };

                let disp = match final_stage.effective_user_class {
                    EffectiveUserClass::NonRoot
                    | EffectiveUserClass::Root
                    | EffectiveUserClass::Missing => EvidenceDisposition::Accepted,
                    EffectiveUserClass::Variable | EffectiveUserClass::Unresolved => {
                        EvidenceDisposition::Insufficient
                    }
                };

                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert(
                    "stage_index".to_string(),
                    FactValue::Int(final_stage.stage_index),
                );
                facts.insert(
                    "user_instruction_present".to_string(),
                    FactValue::Bool(final_stage.user_instruction_present),
                );
                facts.insert(
                    "effective_user_class".to_string(),
                    FactValue::String(class_str.to_string()),
                );

                refs.push(ctx.record_file_evidence(
                    rule_id,
                    entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(entry.path.clone()),
                        line_start: final_stage.user_line_number,
                        line_end: final_stage.user_line_number,
                        field: Some("USER".to_string()),
                        stage: Some(StageId::Index(final_stage.stage_index)),
                    },
                    Some(content_sha256),
                    Some(byte_length),
                    Some(ToolIdentity {
                        id: "vorhem-dockerfile-parser".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    if disp == EvidenceDisposition::Accepted {
                        ParserStatus::Success
                    } else {
                        ParserStatus::Partial
                    },
                    disp,
                    vec![],
                    facts,
                ));
            }
            BlobReadOutcome::LfsPointer { .. }
            | BlobReadOutcome::LimitExceeded { .. }
            | BlobReadOutcome::Error { .. } => {
                unresolved_count += 1;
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
                        id: "vorhem-dockerfile-parser".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Failed,
                    EvidenceDisposition::Insufficient,
                    vec!["Dockerfile could not be safely read within bounds.".to_string()],
                    facts,
                ));
            }
        }
    }

    let adverse_count = root_count + missing_count;
    if adverse_count == 0 && unresolved_count == 0 && pass_count > 0 {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Medium,
            "CONTAINER_NON_ROOT_DECLARED",
            refs,
            lim,
            vec![],
        )
    } else if adverse_count > 0 && pass_count == 0 && unresolved_count == 0 {
        let reason = if root_count > 0 {
            "CONTAINER_ROOT_DECLARED"
        } else {
            "CONTAINER_USER_MISSING"
        };
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Medium,
            reason,
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Container final stage declares root or omits USER",
            "Analyzed Dockerfile final stage either specifies USER root/0 or lacks a non-root USER instruction.",
            "Add an explicit non-root USER instruction (e.g., USER nonroot or a non-zero UID) in the final Dockerfile stage.",
        );
        rule
    } else if pass_count > 0 && (adverse_count > 0 || unresolved_count > 0) {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Medium,
            "CONTAINER_USER_UNRESOLVED",
            refs,
            lim,
            vec!["Some Dockerfiles declare non-root USER while others declare root, omit USER, or remain unresolved.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Mixed or incomplete container non-root declarations",
            "Not all Dockerfiles cleanly resolve to a non-root USER in their final stage.",
            "Ensure every Dockerfile final stage explicitly sets a literal non-root USER.",
        );
        rule
    } else {
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CONTAINER_USER_UNRESOLVED",
            refs,
            lim,
            vec!["Dockerfile USER relies on variables or failed safe parsing.".to_string()],
        )
    }
}

/// VORHEM-REPO-012: Core project guidance presence (README + CONTRIBUTING).
pub fn eval_repo_012(ctx: &mut EvalContext<'_>) -> RuleResult {
    let rule_id = "VORHEM-REPO-012";
    let readme_candidates = [
        "README",
        "README.md",
        "README.rst",
        "README.txt",
        ".github/README",
        ".github/README.md",
        ".github/README.rst",
        ".github/README.txt",
        "docs/README",
        "docs/README.md",
        "docs/README.rst",
        "docs/README.txt",
    ];
    let contrib_candidates = [
        "CONTRIBUTING",
        "CONTRIBUTING.md",
        "CONTRIBUTING.rst",
        "CONTRIBUTING.txt",
        ".github/CONTRIBUTING",
        ".github/CONTRIBUTING.md",
        ".github/CONTRIBUTING.rst",
        ".github/CONTRIBUTING.txt",
        "docs/CONTRIBUTING",
        "docs/CONTRIBUTING.md",
        "docs/CONTRIBUTING.rst",
        "docs/CONTRIBUTING.txt",
    ];
    let lim = vec!["Readability/presence of bounded tracked guidance candidates (including blank files) does not establish content quality, provider rendering priority, accuracy, completeness or governance effectiveness.".to_string()];

    if ctx.has_case_collision_for_candidates(&readme_candidates)
        || ctx.has_case_collision_for_candidates(&contrib_candidates)
    {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Conflicting,
            vec!["Case-insensitive path collision on guidance files.".to_string()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Info,
            "PROJECT_GUIDANCE_UNVERIFIED",
            vec![ev],
            lim,
            vec!["Resolve case-colliding README/CONTRIBUTING paths.".to_string()],
        );
    }

    if !ctx.inventory.discovery_complete
        || ctx.inventory.excluded_paths.iter().any(|entry| {
            entry.split_once(':').is_some_and(|(_, path)| {
                readme_candidates
                    .iter()
                    .chain(&contrib_candidates)
                    .any(|candidate| path.eq_ignore_ascii_case(candidate))
            })
        })
    {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["Incomplete or excluded direct guidance candidate inventory.".into()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Info,
            "PROJECT_GUIDANCE_UNVERIFIED",
            vec![ev],
            lim,
            vec!["Complete readable regular tracked candidate selection required.".into()],
        );
    }

    let mut refs = Vec::new();
    let (readme_ok, readme_unreadable) =
        check_guidance_group(ctx, rule_id, "readme", &readme_candidates, &mut refs);
    let (contrib_ok, contrib_unreadable) =
        check_guidance_group(ctx, rule_id, "contributing", &contrib_candidates, &mut refs);

    if readme_ok && contrib_ok && !readme_unreadable && !contrib_unreadable {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Info,
            "PROJECT_GUIDANCE_COMPLETE",
            refs,
            lim,
            vec![],
        )
    } else if readme_ok || contrib_ok {
        let reason = if readme_ok && !contrib_ok {
            "README_ONLY"
        } else if contrib_ok && !readme_ok {
            "CONTRIBUTING_ONLY"
        } else {
            "PROJECT_GUIDANCE_UNVERIFIED"
        };
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Info,
            reason,
            refs,
            lim,
            vec!["Only one of README or CONTRIBUTING guidance is readable, or a candidate failed validation.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Partial core project guidance",
            "Repository includes one guidance category (README or CONTRIBUTING) while the other is absent or unreadable.",
            "Maintain both readable README and CONTRIBUTING documentation.",
        );
        rule
    } else if readme_unreadable || contrib_unreadable || !ctx.inventory.discovery_complete {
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
            Severity::Info,
            "PROJECT_GUIDANCE_UNVERIFIED",
            refs,
            lim,
            vec!["Could not verify guidance readability or discovery completeness.".to_string()],
        )
    } else {
        let mut facts = BTreeMap::new();
        facts.insert("guidance_absent".to_string(), FactValue::Bool(true));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Info,
            "PROJECT_GUIDANCE_ABSENT",
            vec![ev],
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Missing core project guidance",
            "Complete inventory confirmed neither README nor CONTRIBUTING guidance exists.",
            "Add tracked README.md and CONTRIBUTING.md files.",
        );
        rule
    }
}

fn check_guidance_group(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    kind: &str,
    candidates: &[&str],
    refs: &mut Vec<String>,
) -> (bool, bool) {
    let mut readable = false;
    let mut unreadable = false;

    let matched: Vec<_> = ctx
        .inventory
        .ordered_paths
        .iter()
        .filter(|p| candidates.iter().any(|c| p.eq_ignore_ascii_case(c)))
        .filter_map(|p| ctx.inventory.entries_by_path.get(p).cloned())
        .collect();
    for entry in matched {
        match ctx.read_blob(&entry) {
            BlobReadOutcome::Ok {
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(&entry);
                readable = true;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert(
                    "guidance_kind".to_string(),
                    FactValue::String(kind.to_string()),
                );
                facts.insert("readable".to_string(), FactValue::Bool(true));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &entry,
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
                        id: "vorhem-utf8-reader".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Success,
                    EvidenceDisposition::Accepted,
                    vec![],
                    facts,
                ));
            }
            _ => {
                unreadable = true;
                let mut facts = BTreeMap::new();
                facts.insert("path".to_string(), FactValue::String(entry.path.clone()));
                facts.insert(
                    "guidance_kind".to_string(),
                    FactValue::String(kind.to_string()),
                );
                facts.insert("readable".to_string(), FactValue::Bool(false));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &entry,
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
                        id: "vorhem-utf8-reader".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Failed,
                    EvidenceDisposition::Insufficient,
                    vec!["Guidance file failed UTF-8 or size bounds.".to_string()],
                    facts,
                ));
            }
        }
    }

    (readable, unreadable)
}
