use crate::canonical::compute_manifest_digest;
use crate::error::{ErrorCode, ValidationDiagnostic};
use crate::model::{
    AssessmentStatus, AssuranceReport, EvidenceDisposition, EvidenceRecord, FactValue,
    FindingOutcome, ParserStatus, RuleOutcome, RuleResult, MANIFEST_DIGEST_ALGORITHM,
};
use std::collections::{HashMap, HashSet};

/// Deterministic semantic validation enforcing cross-array referential integrity,
/// subject/assessment binding, disposition/outcome invariants, and manifest digest verification.
pub fn validate_report_semantics(
    report: &AssuranceReport,
) -> Result<(), Vec<ValidationDiagnostic>> {
    let mut errors = Vec::new();

    if report.assessment.manifest_digest_algorithm != MANIFEST_DIGEST_ALGORITHM {
        errors.push(ValidationDiagnostic::new(
            ErrorCode::SemanticValidationError,
            "$.assessment.manifest_digest_algorithm",
            format!(
                "unsupported manifest_digest_algorithm '{}'",
                report.assessment.manifest_digest_algorithm
            ),
        ));
    }

    if report.coverage.files_retrieved > report.coverage.files_discovered
        || report.coverage.files_parsed > report.coverage.files_retrieved
        || report.coverage.files_skipped > report.coverage.files_discovered
    {
        errors.push(ValidationDiagnostic::new(
            ErrorCode::SemanticValidationError,
            "$.coverage",
            "coverage counts exceed their distinct tracked-path bounds",
        ));
    }

    // A valid digest proves consistency of the bytes, not truth of the verdict.
    // Incomplete discovery or assessment cannot authorize dependent rule outcomes.
    let incomplete_discovery =
        !report.coverage.discovery_complete || !report.coverage.pagination_complete;
    if incomplete_discovery
        && matches!(
            report.assessment.status,
            AssessmentStatus::Completed | AssessmentStatus::CompletedWithLimitations
        )
    {
        errors.push(ValidationDiagnostic::new(
            ErrorCode::SemanticValidationError,
            "$.assessment.status",
            "incomplete discovery cannot be reported as completed",
        ));
    }
    if incomplete_discovery
        || matches!(
            report.assessment.status,
            AssessmentStatus::Incomplete | AssessmentStatus::Failed | AssessmentStatus::Cancelled
        )
    {
        for (idx, rule) in report.rules.iter().enumerate() {
            if rule.rule_id != "VORHEM-REPO-001" && rule.outcome != RuleOutcome::Unverified {
                errors.push(ValidationDiagnostic::new(ErrorCode::SemanticValidationError, format!("$.rules[{idx}].outcome"), "dependent verdict must be UNVERIFIED when assessment or discovery is incomplete"));
            }
        }
    }

    if report.assessment.status == AssessmentStatus::Completed
        && (report
            .rules
            .iter()
            .any(|r| r.outcome == RuleOutcome::Unverified)
            || !report.coverage.errors.is_empty()
            || report.scope.excluded_paths.iter().any(|p| p != ".git/**"))
    {
        errors.push(ValidationDiagnostic::new(
            ErrorCode::SemanticValidationError,
            "$.assessment.status",
            "COMPLETED cannot contain unverified rules, collection errors or extra exclusions",
        ));
    }

    // 1. Unique evidence IDs and subject/assessment binding
    let mut evidence_map: HashMap<&str, &EvidenceRecord> = HashMap::new();
    for (idx, ev) in report.evidence.iter().enumerate() {
        let base_path = format!("$.evidence[{idx}]");
        if evidence_map.insert(ev.evidence_id.as_str(), ev).is_some() {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.evidence_id"),
                format!("duplicate evidence_id '{}'", ev.evidence_id),
            ));
        }

        if ev.assessment_id != report.assessment.assessment_id {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.assessment_id"),
                format!(
                    "evidence assessment_id '{}' does not match assessment '{}'",
                    ev.assessment_id, report.assessment.assessment_id
                ),
            ));
        }

        if ev.subject != report.subject {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.subject"),
                "evidence subject does not match top-level report subject".to_string(),
            ));
        }

        if ev.profile_version != report.assessment.profile_version {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.profile_version"),
                format!(
                    "evidence profile_version '{}' does not match assessment profile_version '{}'",
                    ev.profile_version, report.assessment.profile_version
                ),
            ));
        }
    }

    // 2. Unique rule IDs, evidence reference resolution, and disposition invariants
    let mut rule_map: HashMap<&str, &RuleResult> = HashMap::new();
    for (idx, rule) in report.rules.iter().enumerate() {
        let base_path = format!("$.rules[{idx}]");
        if rule_map.insert(rule.rule_id.as_str(), rule).is_some() {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.rule_id"),
                format!("duplicate rule_id '{}'", rule.rule_id),
            ));
        }

        if matches!(rule.outcome, RuleOutcome::Pass | RuleOutcome::Fail)
            && rule.evidence_refs.is_empty()
        {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.evidence_refs"),
                format!(
                    "rule '{}' with outcome {:?} must cite at least one ACCEPTED evidence item",
                    rule.rule_id, rule.outcome
                ),
            ));
        }

        if rule.evidence_refs.is_empty() {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.evidence_refs"),
                "every registered rule outcome must cite evidence",
            ));
        }
        for (r_idx, ev_ref) in rule.evidence_refs.iter().enumerate() {
            let ref_path = format!("{base_path}.evidence_refs[{r_idx}]");
            match evidence_map.get(ev_ref.as_str()) {
                None => errors.push(ValidationDiagnostic::new(
                    ErrorCode::SemanticValidationError,
                    ref_path,
                    format!("dangling evidence reference '{ev_ref}'"),
                )),
                Some(ev) => {
                    if ev.rule_id != rule.rule_id || ev.rule_version != rule.rule_version {
                        errors.push(ValidationDiagnostic::new(
                            ErrorCode::SemanticValidationError,
                            &ref_path,
                            format!(
                                "evidence '{ev_ref}' is bound to ({}, {}), expected ({}, {})",
                                ev.rule_id, ev.rule_version, rule.rule_id, rule.rule_version
                            ),
                        ));
                    }
                    if rule.outcome == RuleOutcome::Pass
                        && !matches!(
                            ev.parser_status,
                            ParserStatus::Success | ParserStatus::NotRequired
                        )
                    {
                        errors.push(ValidationDiagnostic::new(
                            ErrorCode::SemanticValidationError,
                            &ref_path,
                            "PASS cannot rely on failed, partial, unsupported or limited parsing",
                        ));
                    }
                    if matches!(rule.outcome, RuleOutcome::Pass | RuleOutcome::Fail)
                        && ev.disposition != EvidenceDisposition::Accepted
                    {
                        errors.push(ValidationDiagnostic::new(
                            ErrorCode::SemanticValidationError,
                            &ref_path,
                            format!(
                                "rule '{}' with outcome {:?} cannot rely on non-ACCEPTED evidence '{}' ({:?})",
                                rule.rule_id, rule.outcome, ev_ref, ev.disposition
                            ),
                        ));
                    }
                }
            }
        }
    }

    const REGISTERED: [&str; 14] = [
        "VORHEM-REPO-001",
        "VORHEM-REPO-002",
        "VORHEM-REPO-003",
        "VORHEM-REPO-004",
        "VORHEM-REPO-005",
        "VORHEM-REPO-006",
        "VORHEM-REPO-007",
        "VORHEM-REPO-008",
        "VORHEM-REPO-009",
        "VORHEM-REPO-010",
        "VORHEM-REPO-011",
        "VORHEM-REPO-012",
        "VORHEM-REPO-015",
        "VORHEM-REPO-016",
    ];
    if rule_map.len() != REGISTERED.len() || REGISTERED.iter().any(|id| !rule_map.contains_key(id))
    {
        errors.push(ValidationDiagnostic::new(
            ErrorCode::SemanticValidationError,
            "$.rules",
            "report must contain exactly the registered 14 rule results",
        ));
    }

    if let Some(binding) = rule_map.get("VORHEM-REPO-001") {
        let pass = binding.outcome == RuleOutcome::Pass;
        if !matches!(binding.outcome, RuleOutcome::Pass | RuleOutcome::Unverified) {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                "$.rules",
                "immutable subject binding must be PASS or UNVERIFIED",
            ));
        }
        if !pass
            && (matches!(
                report.assessment.status,
                AssessmentStatus::Completed | AssessmentStatus::CompletedWithLimitations
            ) || report
                .rules
                .iter()
                .any(|r| r.rule_id != "VORHEM-REPO-001" && r.outcome != RuleOutcome::Unverified))
        {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                "$.rules",
                "unbound subject cannot authorize dependent verdicts or a completed assessment",
            ));
        }
        let evidence_matches = binding.evidence_refs.len() == 1
            && binding.evidence_refs.iter().all(|id| {
                evidence_map.get(id.as_str()).is_some_and(|ev| {
                    ev.source_type == "github.commit_tree_inventory"
                        && ev.facts.get("subject_bound") == Some(&FactValue::Bool(pass))
                        && ev.facts.get("provider")
                            == Some(&FactValue::String(report.subject.provider.clone()))
                        && ev.facts.get("canonical_name")
                            == Some(&FactValue::String(report.subject.repository.clone()))
                        && ev.facts.get("resolved_commit_sha")
                            == Some(&FactValue::String(report.subject.commit_sha.clone()))
                })
            });
        if !evidence_matches {
            errors.push(ValidationDiagnostic::new(ErrorCode::SemanticValidationError, "$.rules",
                "subject binding evidence contradicts or omits the declared commit, identity or binding state"));
        }
    }

    // 3. Unique finding IDs, parent rule linkage, and evidence resolution
    let mut finding_ids: HashSet<&str> = HashSet::new();
    let mut adverse_rules_with_finding: HashSet<&str> = HashSet::new();
    for (idx, finding) in report.findings.iter().enumerate() {
        let base_path = format!("$.findings[{idx}]");
        if !finding_ids.insert(finding.finding_id.as_str()) {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.finding_id"),
                format!("duplicate finding_id '{}'", finding.finding_id),
            ));
        }

        match rule_map.get(finding.rule_id.as_str()) {
            None => errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                format!("{base_path}.rule_id"),
                format!("finding references missing rule '{}'", finding.rule_id),
            )),
            Some(parent_rule) => {
                adverse_rules_with_finding.insert(finding.rule_id.as_str());
                let finding_refs: HashSet<_> = finding.evidence_refs.iter().collect();
                let parent_refs: HashSet<_> = parent_rule.evidence_refs.iter().collect();
                if finding.severity != parent_rule.severity
                    || finding_refs != parent_refs
                    || finding_refs.is_empty()
                {
                    errors.push(ValidationDiagnostic::new(
                        ErrorCode::SemanticValidationError,
                        &base_path,
                        "finding severity and evidence references must match its parent rule",
                    ));
                }
                if parent_rule.rule_version != finding.rule_version {
                    errors.push(ValidationDiagnostic::new(
                        ErrorCode::SemanticValidationError,
                        format!("{base_path}.rule_version"),
                        format!(
                            "finding rule_version '{}' does not match rule version '{}'",
                            finding.rule_version, parent_rule.rule_version
                        ),
                    ));
                }
                let compatible = matches!(
                    (finding.outcome, parent_rule.outcome),
                    (FindingOutcome::Fail, RuleOutcome::Fail)
                        | (FindingOutcome::Partial, RuleOutcome::Partial)
                );
                if !compatible {
                    errors.push(ValidationDiagnostic::new(
                        ErrorCode::SemanticValidationError,
                        format!("{base_path}.outcome"),
                        format!(
                            "finding outcome {:?} incompatible with parent rule outcome {:?}",
                            finding.outcome, parent_rule.outcome
                        ),
                    ));
                }
            }
        }

        for (r_idx, ev_ref) in finding.evidence_refs.iter().enumerate() {
            let ref_path = format!("{base_path}.evidence_refs[{r_idx}]");
            match evidence_map.get(ev_ref.as_str()) {
                None => errors.push(ValidationDiagnostic::new(
                    ErrorCode::SemanticValidationError,
                    ref_path,
                    format!("dangling finding evidence reference '{ev_ref}'"),
                )),
                Some(ev) => {
                    if ev.rule_id != finding.rule_id || ev.rule_version != finding.rule_version {
                        errors.push(ValidationDiagnostic::new(
                            ErrorCode::SemanticValidationError,
                            ref_path,
                            format!(
                                "finding evidence '{ev_ref}' bound to ({}, {}), expected ({}, {})",
                                ev.rule_id, ev.rule_version, finding.rule_id, finding.rule_version
                            ),
                        ));
                    }
                }
            }
        }
    }

    for rule in &report.rules {
        if matches!(rule.outcome, RuleOutcome::Fail | RuleOutcome::Partial)
            && !adverse_rules_with_finding.contains(rule.rule_id.as_str())
        {
            errors.push(ValidationDiagnostic::new(
                ErrorCode::SemanticValidationError,
                "$.findings",
                "every FAIL or PARTIAL rule must have a matching finding",
            ));
        }
    }

    // 4. Deterministic manifest digest verification
    match compute_manifest_digest(report) {
        Ok(expected_digest) => {
            if report.assessment.manifest_digest != expected_digest {
                errors.push(ValidationDiagnostic::new(
                    ErrorCode::EvidenceDigestError,
                    "$.assessment.manifest_digest",
                    format!(
                        "manifest_digest mismatch: expected '{expected_digest}', got '{}'",
                        report.assessment.manifest_digest
                    ),
                ));
            }
        }
        Err(e) => errors.push(e.into()),
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
