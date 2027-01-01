pub mod repo_001_005;
pub mod repo_006_010;
pub mod repo_011_012;
pub mod repo_015_016;

use crate::collector::{
    assessment_deadline, read_blob_with_deadline, BlobReadOutcome, TreeEntry, TreeInventory,
};
use crate::model::{
    DiscoveryStatus, EvidenceDisposition, EvidenceRecord, FactValue, Finding, FindingOutcome,
    ParserStatus, ResourceLimits, RuleOutcome, RuleResult, Severity, SourceLocator, Subject,
    ToolIdentity, PROFILE_VERSION, SCANNER_VERSION,
};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Instant;

pub const RULE_VERSION: &str = "0.1.0";
pub fn rule_version(rule_id: &str) -> &'static str {
    if rule_id == "VORHEM-REPO-004" {
        "0.1.5"
    } else if rule_id == "VORHEM-REPO-006" {
        "0.1.4"
    } else if rule_id == "VORHEM-REPO-015" {
        "0.1.3"
    } else if matches!(
        rule_id,
        "VORHEM-REPO-007" | "VORHEM-REPO-008" | "VORHEM-REPO-011"
    ) {
        "0.1.2"
    } else if matches!(
        rule_id,
        "VORHEM-REPO-002"
            | "VORHEM-REPO-003"
            | "VORHEM-REPO-005"
            | "VORHEM-REPO-009"
            | "VORHEM-REPO-010"
            | "VORHEM-REPO-012"
            | "VORHEM-REPO-016"
    ) {
        "0.1.1"
    } else {
        RULE_VERSION
    }
}

pub struct EvalContext<'a> {
    pub repo: &'a Path,
    pub assessment_id: &'a str,
    pub collected_at: &'a str,
    pub subject: &'a Subject,
    pub limits: &'a ResourceLimits,
    pub inventory: &'a TreeInventory,
    pub total_bytes_budget: u64,
    retrieved_paths: HashSet<String>,
    parsed_paths: HashSet<String>,
    skipped_paths: HashSet<String>,
    pub extra_errors: Vec<String>,
    pub evidence: Vec<EvidenceRecord>,
    pub findings: Vec<Finding>,
    seq: usize,
    deadline: Instant,
    attempted_paths: HashSet<String>,
    pub(crate) resource_exhausted: bool,
}

impl<'a> EvalContext<'a> {
    pub fn new(
        repo: &'a Path,
        assessment_id: &'a str,
        collected_at: &'a str,
        subject: &'a Subject,
        limits: &'a ResourceLimits,
        inventory: &'a TreeInventory,
    ) -> Self {
        Self::new_with_deadline(
            repo,
            assessment_id,
            collected_at,
            subject,
            limits,
            inventory,
            assessment_deadline(limits),
        )
    }
    pub(crate) fn new_with_deadline(
        repo: &'a Path,
        assessment_id: &'a str,
        collected_at: &'a str,
        subject: &'a Subject,
        limits: &'a ResourceLimits,
        inventory: &'a TreeInventory,
        deadline: Instant,
    ) -> Self {
        Self {
            repo,
            assessment_id,
            collected_at,
            subject,
            limits,
            inventory,
            total_bytes_budget: 0,
            retrieved_paths: HashSet::new(),
            parsed_paths: HashSet::new(),
            skipped_paths: HashSet::new(),
            extra_errors: Vec::new(),
            evidence: Vec::new(),
            findings: Vec::new(),
            seq: 0,
            deadline,
            attempted_paths: HashSet::new(),
            resource_exhausted: false,
        }
    }

    pub fn next_evidence_id(&mut self, rule_id: &str) -> String {
        self.seq += 1;
        let slug = rule_id.to_ascii_lowercase();
        format!("ev-{slug}-{:04}", self.seq)
    }

    pub fn next_finding_id(&mut self, rule_id: &str) -> String {
        self.seq += 1;
        let slug = rule_id.to_ascii_lowercase();
        format!("find-{slug}-{:04}", self.seq)
    }

    pub fn record_inventory_evidence(
        &mut self,
        rule_id: &str,
        disposition: EvidenceDisposition,
        limitations: Vec<String>,
        extra_facts: BTreeMap<String, FactValue>,
    ) -> String {
        let ev_id = self.next_evidence_id(rule_id);
        let mut facts = BTreeMap::new();
        facts.insert(
            "discovery_complete".to_string(),
            FactValue::Bool(self.inventory.discovery_complete),
        );
        facts.insert(
            "files_discovered".to_string(),
            FactValue::Int(self.inventory.files_discovered as i64),
        );
        facts.insert(
            "excluded_count".to_string(),
            FactValue::Int(self.inventory.excluded_paths.len() as i64),
        );
        for (k, v) in extra_facts {
            facts.insert(k, v);
        }

        self.evidence.push(EvidenceRecord {
            evidence_id: ev_id.clone(),
            assessment_id: self.assessment_id.to_string(),
            subject: self.subject.clone(),
            source_type: "github.commit_tree_inventory".to_string(),
            source_locator: SourceLocator {
                path: None,
                line_start: None,
                line_end: None,
                field: None,
                stage: None,
            },
            blob_sha: None,
            content_sha256: None,
            byte_length: None,
            rule_id: rule_id.to_string(),
            rule_version: rule_version(rule_id).to_string(),
            profile_version: PROFILE_VERSION.to_string(),
            collector: ToolIdentity {
                id: "vorhem-git-collector".to_string(),
                version: SCANNER_VERSION.to_string(),
            },
            parser: None,
            collected_at: self.collected_at.to_string(),
            parser_status: ParserStatus::NotRequired,
            discovery_status: if self.inventory.discovery_complete {
                DiscoveryStatus::Complete
            } else {
                DiscoveryStatus::Incomplete
            },
            disposition,
            limitations,
            facts,
        });
        ev_id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_file_evidence(
        &mut self,
        rule_id: &str,
        entry: &TreeEntry,
        source_type: &str,
        locator: SourceLocator,
        content_sha256: Option<String>,
        byte_length: Option<u64>,
        parser: Option<ToolIdentity>,
        parser_status: ParserStatus,
        disposition: EvidenceDisposition,
        limitations: Vec<String>,
        facts: BTreeMap<String, FactValue>,
    ) -> String {
        let ev_id = self.next_evidence_id(rule_id);
        self.evidence.push(EvidenceRecord {
            evidence_id: ev_id.clone(),
            assessment_id: self.assessment_id.to_string(),
            subject: self.subject.clone(),
            source_type: source_type.to_string(),
            source_locator: locator,
            blob_sha: Some(entry.blob_sha.clone()),
            content_sha256,
            byte_length,
            rule_id: rule_id.to_string(),
            rule_version: rule_version(rule_id).to_string(),
            profile_version: PROFILE_VERSION.to_string(),
            collector: ToolIdentity {
                id: "vorhem-git-collector".to_string(),
                version: SCANNER_VERSION.to_string(),
            },
            parser,
            collected_at: self.collected_at.to_string(),
            parser_status,
            discovery_status: if self.inventory.discovery_complete {
                DiscoveryStatus::Complete
            } else {
                DiscoveryStatus::Incomplete
            },
            disposition,
            limitations,
            facts,
        });
        ev_id
    }

    pub fn read_blob(&mut self, entry: &TreeEntry) -> BlobReadOutcome {
        let cap = self
            .limits
            .max_candidate_files
            .min(ResourceLimits::default().max_candidate_files);
        let out = if self.resource_exhausted || Instant::now() >= self.deadline {
            BlobReadOutcome::LimitExceeded {
                reason: "assessment resource budget exhausted".into(),
            }
        } else if !self.attempted_paths.contains(&entry.path) && self.attempted_paths.len() >= cap {
            BlobReadOutcome::LimitExceeded {
                reason: "candidate file ceiling exhausted".into(),
            }
        } else {
            self.attempted_paths.insert(entry.path.clone());
            read_blob_with_deadline(
                self.repo,
                entry,
                self.limits,
                &mut self.total_bytes_budget,
                self.deadline,
            )
        };
        match &out {
            BlobReadOutcome::Ok { .. } => {
                self.retrieved_paths.insert(entry.path.clone());
            }
            BlobReadOutcome::LfsPointer { .. } => {
                self.retrieved_paths.insert(entry.path.clone());
                self.skipped_paths.insert(entry.path.clone());
            }
            BlobReadOutcome::LimitExceeded { reason } => {
                self.resource_exhausted = true;
                self.skipped_paths.insert(entry.path.clone());
                self.extra_errors
                    .push(format!("INPUT_LIMIT_EXCEEDED: {reason}"));
            }
            BlobReadOutcome::Error { code, reason } => {
                self.skipped_paths.insert(entry.path.clone());
                self.extra_errors.push(format!("{code:?}: {reason}"));
            }
        }
        out
    }

    /// Count distinct tracked paths, never repeated visits or content IDs. A
    /// fetched LFS pointer may be both retrieved and skipped; parser attempts
    /// count once even when parsing is unsuccessful.
    pub fn mark_parsed(&mut self, entry: &TreeEntry) {
        self.parsed_paths.insert(entry.path.clone());
    }

    pub fn coverage_counts(&self) -> (u64, u64, u64) {
        (
            self.retrieved_paths.len() as u64,
            self.parsed_paths.len() as u64,
            self.inventory
                .files_skipped
                .saturating_add(self.skipped_paths.len() as u64),
        )
    }

    pub fn push_finding(
        &mut self,
        rule: &RuleResult,
        title: impl Into<String>,
        summary: impl Into<String>,
        remediation: impl Into<String>,
    ) {
        let outcome = match rule.outcome {
            RuleOutcome::Fail => FindingOutcome::Fail,
            RuleOutcome::Partial => FindingOutcome::Partial,
            _ => return,
        };
        let fid = self.next_finding_id(&rule.rule_id);
        self.findings.push(Finding {
            finding_id: fid,
            rule_id: rule.rule_id.clone(),
            rule_version: rule.rule_version.clone(),
            outcome,
            title: title.into(),
            severity: rule.severity,
            summary: summary.into(),
            remediation: remediation.into(),
            evidence_refs: rule.evidence_refs.clone(),
        });
    }

    pub fn has_case_collision(&self, path: &str) -> bool {
        self.inventory.case_collisions.contains(path)
    }

    pub fn has_case_collision_for_candidates(&self, candidates: &[&str]) -> bool {
        let lower_set: std::collections::HashSet<String> =
            candidates.iter().map(|c| c.to_ascii_lowercase()).collect();
        self.inventory
            .case_collisions
            .iter()
            .any(|p| lower_set.contains(&p.to_ascii_lowercase()))
    }
}

pub fn make_rule(
    rule_id: &str,
    outcome: RuleOutcome,
    severity: Severity,
    reason_code: impl Into<String>,
    evidence_refs: Vec<String>,
    limitations: Vec<String>,
    unresolved_conditions: Vec<String>,
) -> RuleResult {
    RuleResult {
        rule_id: rule_id.to_string(),
        rule_version: rule_version(rule_id).to_string(),
        outcome,
        severity,
        reason_code: reason_code.into(),
        evidence_refs,
        limitations,
        unresolved_conditions,
    }
}
