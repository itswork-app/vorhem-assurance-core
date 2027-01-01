use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCANNER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROFILE_ID: &str = "VORHEM-PROFILE-GITHUB-REPOSITORY-v0.1";
pub const PROFILE_VERSION: &str = "0.1.0";
pub const RULE_PACK_VERSION: &str = "0.1.14";
pub const REPORT_SCHEMA_VERSION: &str = "0.16.0";
pub const REPORT_SCHEMA_ID: &str = "urn:vorhem:assurance:schema:assurance-report:0.16";
pub const MANIFEST_DIGEST_ALGORITHM: &str = "sha-256+jcs-projection-v1";

/// Default collection and parser resource budgets. See the repository report contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_tracked_files: usize,
    pub max_candidate_files: usize,
    pub max_nesting_depth: usize,
    pub max_yaml_aliases: usize,
    pub max_logical_lines: usize,
    pub max_file_parse_seconds: u64,
    pub max_assessment_seconds: u64,
    pub max_memory_bytes: u64,
    pub max_concurrent_parsers: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 * 1024 * 1024,   // 2 MiB
            max_total_bytes: 50 * 1024 * 1024, // 50 MiB
            max_tracked_files: 10_000,
            max_candidate_files: 2_000,
            max_nesting_depth: 32,
            max_yaml_aliases: 50,
            max_logical_lines: 100_000,
            max_file_parse_seconds: 2,
            max_assessment_seconds: 60,
            max_memory_bytes: 512 * 1024 * 1024, // 512 MiB
            max_concurrent_parsers: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssuranceReport {
    pub schema_version: String,
    pub assessment: AssessmentMetadata,
    pub subject: Subject,
    pub scope: Scope,
    pub coverage: Coverage,
    pub rules: Vec<RuleResult>,
    pub evidence: Vec<EvidenceRecord>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentMetadata {
    pub assessment_id: String,
    pub status: AssessmentStatus,
    pub created_at: String,
    pub scanner_version: String,
    pub profile_version: String,
    pub rule_pack_version: String,
    pub manifest_digest: String,
    pub manifest_digest_algorithm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AssessmentStatus {
    Completed,
    CompletedWithLimitations,
    Incomplete,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub provider: String,
    pub repository: String,
    pub repository_id: Option<String>,
    pub commit_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub profile_id: String,
    pub included_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub supported_formats: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub discovery_complete: bool,
    pub pagination_complete: bool,
    pub files_discovered: u64,
    pub files_retrieved: u64,
    pub files_parsed: u64,
    pub files_skipped: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleResult {
    pub rule_id: String,
    pub rule_version: String,
    pub outcome: RuleOutcome,
    pub severity: Severity,
    pub reason_code: String,
    pub evidence_refs: Vec<String>,
    pub limitations: Vec<String>,
    pub unresolved_conditions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RuleOutcome {
    Pass,
    Fail,
    Partial,
    Unverified,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub evidence_id: String,
    pub assessment_id: String,
    pub subject: Subject,
    pub source_type: String,
    pub source_locator: SourceLocator,
    pub blob_sha: Option<String>,
    pub content_sha256: Option<String>,
    pub byte_length: Option<u64>,
    pub rule_id: String,
    pub rule_version: String,
    pub profile_version: String,
    pub collector: ToolIdentity,
    pub parser: Option<ToolIdentity>,
    pub collected_at: String,
    pub parser_status: ParserStatus,
    pub discovery_status: DiscoveryStatus,
    pub disposition: EvidenceDisposition,
    pub limitations: Vec<String>,
    pub facts: BTreeMap<String, FactValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocator {
    pub path: Option<String>,
    pub line_start: Option<u64>,
    pub line_end: Option<u64>,
    pub field: Option<String>,
    pub stage: Option<StageId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StageId {
    Text(String),
    Index(i64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolIdentity {
    pub id: String,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParserStatus {
    NotRequired,
    Success,
    Partial,
    Failed,
    Unsupported,
    LimitExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiscoveryStatus {
    Complete,
    Incomplete,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceDisposition {
    Accepted,
    Insufficient,
    Rejected,
    Unavailable,
    Conflicting,
    OutOfScope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub outcome: FindingOutcome,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    pub remediation: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingOutcome {
    Fail,
    Partial,
}

/// Scalar-only typed fact values; floats are prohibited in report facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FactValue {
    Bool(bool),
    Int(i64),
    String(String),
    Null,
}
