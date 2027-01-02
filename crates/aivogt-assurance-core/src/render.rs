use crate::model::{AssuranceReport, RuleOutcome};

/// Renders a deterministic, human-readable repository-scoped Markdown report.
/// Explicitly excludes any universal readiness percentage and preserves all
/// scope limitations and independent-review disclosures.
pub fn render_markdown(report: &AssuranceReport) -> String {
    let mut out = String::new();

    out.push_str("# AivoGT Assurance Report\n\n");
    out.push_str("> **Notice:** This is a deterministic repository-scoped report (`VORHEM-PROFILE-GITHUB-REPOSITORY-v0.1`). It is **not** an ISO/IEC certificate, accredited conformity assessment, or certification mark. Independent third-party review status: `NOT_AVAILABLE` (solo-developer disclosure applies where self-assessed).\n\n");

    out.push_str("## 1. Assessment Identity & Integrity\n\n");
    out.push_str("| Field | Value |\n|---|---|\n");
    out.push_str(&format!(
        "| Assessment ID | `{}` |\n",
        report.assessment.assessment_id
    ));
    out.push_str(&format!("| Status | `{:?}` |\n", report.assessment.status));
    out.push_str(&format!(
        "| Created At (UTC) | `{}` |\n",
        report.assessment.created_at
    ));
    out.push_str(&format!(
        "| Subject | `{}` (`{}`) |\n",
        report.subject.repository, report.subject.provider
    ));
    out.push_str(&format!(
        "| Immutable Commit SHA | `{}` |\n",
        report.subject.commit_sha
    ));
    out.push_str(&format!(
        "| Profile | `{}` (`{}`) |\n",
        report.scope.profile_id, report.assessment.profile_version
    ));
    out.push_str(&format!(
        "| Scanner / Rule Pack | `{}` / `{}` |\n",
        report.assessment.scanner_version, report.assessment.rule_pack_version
    ));
    out.push_str(&format!(
        "| Report Schema | `{}` |\n",
        report.schema_version
    ));
    out.push_str(&format!(
        "| Manifest Digest (`{}`) | `{}` |\n\n",
        report.assessment.manifest_digest_algorithm, report.assessment.manifest_digest
    ));

    out.push_str("## 2. Coverage & Exclusions\n\n");
    out.push_str(&format!(
        "- **Discovery complete:** `{}` | **Pagination complete:** `{}`\n",
        report.coverage.discovery_complete, report.coverage.pagination_complete
    ));
    out.push_str(&format!(
        "- **Files discovered:** `{}` | **Retrieved:** `{}` | **Parsed:** `{}` | **Skipped:** `{}`\n",
        report.coverage.files_discovered,
        report.coverage.files_retrieved,
        report.coverage.files_parsed,
        report.coverage.files_skipped
    ));
    if !report.scope.excluded_paths.is_empty() {
        out.push_str(&format!(
            "- **Excluded paths:** `{}`\n",
            report.scope.excluded_paths.join("`, `")
        ));
    }
    if !report.coverage.errors.is_empty() {
        out.push_str("- **Collection / parser errors:**\n");
        for err in &report.coverage.errors {
            out.push_str(&format!("  - {}\n", err));
        }
    }
    out.push('\n');

    out.push_str("## 3. Rule Outcomes\n\n");
    out.push_str("| Rule ID | Outcome | Severity | Reason Code | Evidence Refs | Limitations |\n");
    out.push_str("|---|---|---|---|---|---|\n");
    for r in &report.rules {
        let lim = if r.limitations.is_empty() {
            "-".to_string()
        } else {
            r.limitations.join("; ")
        };
        let refs = if r.evidence_refs.is_empty() {
            "-".to_string()
        } else {
            r.evidence_refs.join(", ")
        };
        out.push_str(&format!(
            "| `{}` | `{}` | `{:?}` | `{}` | `{}` | {} |\n",
            r.rule_id,
            outcome_label(r.outcome),
            r.severity,
            r.reason_code,
            refs,
            lim
        ));
    }
    out.push('\n');

    out.push_str("## 4. Findings & Advisory Remediation\n\n");
    if report.findings.is_empty() {
        out.push_str("No `FAIL` or `PARTIAL` findings were recorded in this assessment.\n\n");
    } else {
        for f in &report.findings {
            out.push_str(&format!(
                "### `{}` — {} (`{:?}` / `{:?}`)\n\n",
                f.rule_id, f.title, f.outcome, f.severity
            ));
            out.push_str(&format!("- **Finding ID:** `{}`\n", f.finding_id));
            out.push_str(&format!("- **Summary:** {}\n", f.summary));
            out.push_str(&format!("- **Advisory Remediation:** {}\n", f.remediation));
            out.push_str(&format!(
                "- **Evidence Refs:** `{}`\n\n",
                f.evidence_refs.join("`, `")
            ));
        }
    }

    out.push_str("## 5. Scope Limitations & Non-Claims\n\n");
    out.push_str("- Static repository inspection at one immutable commit does not prove runtime security, CI execution pass status, branch protection enforcement, incident response effectiveness, backup/restore readiness, or organizational ISO compliance.\n");
    out.push_str("- No aggregate readiness percentage or compensating score is computed; every rule and finding remains independently visible.\n");

    out
}

fn outcome_label(outcome: RuleOutcome) -> &'static str {
    match outcome {
        RuleOutcome::Pass => "PASS",
        RuleOutcome::Fail => "FAIL",
        RuleOutcome::Partial => "PARTIAL",
        RuleOutcome::Unverified => "UNVERIFIED",
        RuleOutcome::NotApplicable => "NOT_APPLICABLE",
    }
}
