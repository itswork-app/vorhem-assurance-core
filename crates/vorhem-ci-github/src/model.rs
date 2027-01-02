use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use vorhem_assurance_core::{
    canonical::to_jcs_bytes, collector::is_valid_commit_sha, json_strict::parse_strict_json,
};

pub const CI_EVIDENCE_CONTRACT_ID: &str = "urn:vorhem:assurance:ci-evidence:github-actions:0.1";
pub const CI_EVIDENCE_CONTRACT_VERSION: &str = "0.1.0";
pub const GITHUB_API_ORIGIN: &str = "https://api.github.com";
pub const GITHUB_API_VERSION: &str = "2022-11-28";
pub const DIGEST_ALGORITHM: &str = "sha-256+jcs-projection-v1";

pub const NON_CLAIMS: [&str; 4] = [
    "GREEN_CI_IS_NOT_WHOLE_SOFTWARE_CORRECTNESS_PROOF",
    "DOES_NOT_PROVE_TEST_ADEQUACY_RUNNER_INTEGRITY_OR_ABSENCE_OF_DEFECTS",
    "DOES_NOT_MODIFY_OR_OVERRIDE_DETERMINISTIC_CORE_RULE_VERDICTS_OR_SCHEMA",
    "UNAUTHENTICATED_IMPORTED_JSON_DOES_NOT_PROVE_GITHUB_API_ORIGIN",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiEvidenceLimits {
    pub max_pages: usize,
    pub per_page: usize,
    pub max_total_items: usize,
    pub max_response_bytes: usize,
    pub max_aggregate_bytes: usize,
    pub request_timeout_secs: u64,
    pub total_timeout_secs: u64,
    pub max_json_depth: usize,
}

impl Default for CiEvidenceLimits {
    fn default() -> Self {
        Self {
            max_pages: 20,
            per_page: 100,
            max_total_items: 2_000,
            max_response_bytes: 4 * 1024 * 1024,
            max_aggregate_bytes: 16 * 1024 * 1024,
            request_timeout_secs: 15,
            total_timeout_secs: 45,
            max_json_depth: 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredStepSpec {
    pub job_name: String,
    pub step_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiEvidenceRequest {
    pub repository: String,
    pub expected_repo_id: Option<u64>,
    pub commit_sha: String,
    pub workflow_path: String,
    pub expected_workflow_id: Option<u64>,
    pub expected_run_id: Option<u64>,
    pub expected_attempt: Option<u64>,
    pub required_jobs: Vec<String>,
    pub required_steps: Vec<RequiredStepSpec>,
    pub allow_private: bool,
}

impl CiEvidenceRequest {
    pub fn validate(&self) -> Result<(String, String), CiError> {
        let (owner, repo) = parse_owner_repo(&self.repository).ok_or(CiError::InvalidRequest)?;
        if !is_valid_github_sha1(&self.commit_sha) {
            return Err(CiError::InvalidRequest);
        }
        if !is_valid_workflow_path(&self.workflow_path) {
            return Err(CiError::InvalidRequest);
        }
        if self.expected_repo_id == Some(0)
            || self.expected_workflow_id == Some(0)
            || self.expected_run_id == Some(0)
            || self.expected_attempt == Some(0)
        {
            return Err(CiError::InvalidRequest);
        }
        if self.required_jobs.is_empty() || self.required_jobs.len() > 200 {
            return Err(CiError::InvalidRequest);
        }
        let mut seen_jobs = BTreeSet::new();
        for job in &self.required_jobs {
            if !is_valid_name(job) || !seen_jobs.insert(job.as_str()) {
                return Err(CiError::InvalidRequest);
            }
        }
        if self.required_steps.len() > 500 {
            return Err(CiError::InvalidRequest);
        }
        let mut seen_steps = BTreeSet::new();
        for step in &self.required_steps {
            if !is_valid_name(&step.job_name)
                || !is_valid_name(&step.step_name)
                || !seen_jobs.contains(step.job_name.as_str())
                || !seen_steps.insert((step.job_name.as_str(), step.step_name.as_str()))
            {
                return Err(CiError::InvalidRequest);
            }
        }
        Ok((owner.to_owned(), repo.to_owned()))
    }
}

pub fn parse_owner_repo(value: &str) -> Option<(&str, &str)> {
    let (owner, repo) = value.split_once('/')?;
    if repo.contains('/') {
        return None;
    }
    fn valid_component(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
    if valid_component(owner) && valid_component(repo) {
        Some((owner, repo))
    } else {
        None
    }
}

pub fn is_valid_github_sha1(sha: &str) -> bool {
    sha.len() == 40 && is_valid_commit_sha(sha)
}

pub fn is_valid_workflow_path(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|name| {
        !name.is_empty()
            && name.len() <= 255
            && !name.starts_with('.')
            && !name.contains('/')
            && !name.contains('\\')
            && (name.ends_with(".yml") || name.ends_with(".yaml"))
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

/// Parses a GitHub Actions workflow path in either bare form
/// (`.github/workflows/ci.yml`) or ref-qualified form
/// (`.github/workflows/ci.yml@main`, `@refs/heads/main`, `@<sha1>`).
/// Rejects empty refs, multiple `@`, traversal, whitespace/control chars,
/// cross-repo paths, or unsafe Git ref segments.
pub fn parse_github_workflow_path(raw: &str) -> Option<(&str, Option<&str>)> {
    if let Some((bare, ref_part)) = raw.split_once('@') {
        if ref_part.contains('@')
            || !is_valid_workflow_path(bare)
            || !is_valid_workflow_ref(ref_part)
        {
            return None;
        }
        Some((bare, Some(ref_part)))
    } else if is_valid_workflow_path(raw) {
        Some((raw, None))
    } else {
        None
    }
}

pub fn is_valid_workflow_ref(ref_part: &str) -> bool {
    if ref_part.is_empty()
        || ref_part.len() > 256
        || ref_part.starts_with('/')
        || ref_part.ends_with('/')
        || ref_part.contains("..")
        || ref_part.contains("//")
    {
        return false;
    }
    // Git refs allow characters such as '+' and non-ASCII text. This suffix is
    // response data only; it is never inserted into a URL, command or filesystem
    // path. Reject the workflow-path delimiter '@' in addition to Git's
    // forbidden characters and whitespace/control characters.
    if ref_part.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\' | '@')
    }) || ref_part.ends_with('.')
    {
        return false;
    }
    ref_part
        .split('/')
        .all(|seg| !seg.is_empty() && !seg.starts_with('.') && !seg.ends_with(".lock"))
}

pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.trim() == name
        && !name.chars().any(|c| c.is_control())
}

pub fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceOrigin {
    GithubApiLiveObservation,
    ImportedUnauthenticatedJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransportTrust {
    DirectHttpsOfficialGithubApi,
    UnauthenticatedLocalJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CiEvidenceStatus {
    ObservedCiPass,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApiObservationProof {
    ObservedFromGithubApi,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceAuthority {
    CiObservationOnly,
    UnauthenticatedImportOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthMode {
    UnauthenticatedPublicApi,
    AuthorizedTokenEnvRedacted,
    NoneLocalImport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaginationSummary {
    pub pages_fetched: u64,
    pub declared_total_count: u64,
    pub observed_item_count: u64,
    pub pagination_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedStepEvidence {
    pub number: u64,
    pub name: String,
    pub status: String,
    pub conclusion: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedJobEvidence {
    pub job_id: u64,
    pub name: String,
    pub run_id: u64,
    pub run_attempt: u64,
    pub head_sha: String,
    pub status: String,
    pub conclusion: String,
    pub verified_required_steps: Vec<ObservedStepEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiEvidenceRecord {
    pub contract_id: String,
    pub contract_version: String,
    pub evidence_origin: EvidenceOrigin,
    pub transport_trust: TransportTrust,
    pub status: CiEvidenceStatus,
    pub api_observation_proof: ApiObservationProof,
    pub authority: EvidenceAuthority,
    pub core_verdict_impact: String,
    pub software_correctness_claim: String,
    pub auth_mode: AuthMode,
    pub token_redacted: bool,
    pub observed_at: Option<String>,
    pub api_origin: String,
    pub api_version: String,
    pub repository_full_name: String,
    pub repository_id: u64,
    pub repository_private: bool,
    pub commit_sha: String,
    pub workflow_path: String,
    pub workflow_id: u64,
    pub workflow_name: String,
    pub run_id: u64,
    pub run_number: u64,
    pub run_attempt: u64,
    pub latest_run_attempt: u64,
    pub is_rerun: bool,
    pub event: String,
    pub run_status: String,
    pub run_conclusion: String,
    pub sibling_runs_for_sha_and_workflow: u64,
    pub skipped_non_required_jobs: u64,
    pub runs_pagination: PaginationSummary,
    pub jobs_pagination: PaginationSummary,
    pub required_jobs: Vec<ObservedJobEvidence>,
    pub raw_response_sha256s: Vec<String>,
    pub imported_bundle_sha256: Option<String>,
    pub api_request_ids: Vec<String>,
    pub non_claims: Vec<String>,
    pub evidence_digest_algorithm: String,
    pub evidence_digest: String,
}

#[derive(Serialize)]
struct EvidenceDigestProjection<'a> {
    contract_id: &'a str,
    contract_version: &'a str,
    evidence_origin: EvidenceOrigin,
    transport_trust: TransportTrust,
    status: CiEvidenceStatus,
    api_observation_proof: ApiObservationProof,
    authority: EvidenceAuthority,
    core_verdict_impact: &'a str,
    software_correctness_claim: &'a str,
    auth_mode: AuthMode,
    token_redacted: bool,
    api_origin: &'a str,
    api_version: &'a str,
    repository_full_name: &'a str,
    repository_id: u64,
    repository_private: bool,
    commit_sha: &'a str,
    workflow_path: &'a str,
    workflow_id: u64,
    workflow_name: &'a str,
    run_id: u64,
    run_number: u64,
    run_attempt: u64,
    latest_run_attempt: u64,
    is_rerun: bool,
    event: &'a str,
    run_status: &'a str,
    run_conclusion: &'a str,
    sibling_runs_for_sha_and_workflow: u64,
    skipped_non_required_jobs: u64,
    runs_pagination: &'a PaginationSummary,
    jobs_pagination: &'a PaginationSummary,
    required_jobs: &'a [ObservedJobEvidence],
    raw_response_sha256s: &'a [String],
    imported_bundle_sha256: &'a Option<String>,
    non_claims: &'a [String],
}

pub fn compute_evidence_digest(record: &CiEvidenceRecord) -> Result<String, CiError> {
    let projection = EvidenceDigestProjection {
        contract_id: &record.contract_id,
        contract_version: &record.contract_version,
        evidence_origin: record.evidence_origin,
        transport_trust: record.transport_trust,
        status: record.status,
        api_observation_proof: record.api_observation_proof,
        authority: record.authority,
        core_verdict_impact: &record.core_verdict_impact,
        software_correctness_claim: &record.software_correctness_claim,
        auth_mode: record.auth_mode,
        token_redacted: record.token_redacted,
        api_origin: &record.api_origin,
        api_version: &record.api_version,
        repository_full_name: &record.repository_full_name,
        repository_id: record.repository_id,
        repository_private: record.repository_private,
        commit_sha: &record.commit_sha,
        workflow_path: &record.workflow_path,
        workflow_id: record.workflow_id,
        workflow_name: &record.workflow_name,
        run_id: record.run_id,
        run_number: record.run_number,
        run_attempt: record.run_attempt,
        latest_run_attempt: record.latest_run_attempt,
        is_rerun: record.is_rerun,
        event: &record.event,
        run_status: &record.run_status,
        run_conclusion: &record.run_conclusion,
        sibling_runs_for_sha_and_workflow: record.sibling_runs_for_sha_and_workflow,
        skipped_non_required_jobs: record.skipped_non_required_jobs,
        runs_pagination: &record.runs_pagination,
        jobs_pagination: &record.jobs_pagination,
        required_jobs: &record.required_jobs,
        raw_response_sha256s: &record.raw_response_sha256s,
        imported_bundle_sha256: &record.imported_bundle_sha256,
        non_claims: &record.non_claims,
    };
    let val = serde_json::to_value(projection).map_err(|_| CiError::InvalidPayload)?;
    let jcs = to_jcs_bytes(&val).map_err(|_| CiError::InvalidPayload)?;
    Ok(hex::encode(Sha256::digest(&jcs)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdverseReason {
    Failed,
    Cancelled,
    Skipped,
    TimedOut,
    ActionRequired,
    Neutral,
    Stale,
    StartupFailure,
    MissingRequiredJob,
    MissingRequiredStep,
    UnsupportedConclusion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiError {
    InvalidRequest,
    UnsupportedPlatform,
    InvalidTokenPolicy,
    PrivateAccessDenied,
    ApiTransportFailed,
    ApiRateLimited,
    ApiNotFound,
    ApiForbiddenOrUnauthorized,
    ApiHttpError,
    ApiRedirectDenied,
    ApiProtocolViolation,
    ResponseLimitExceeded,
    Timeout,
    PendingOrIncomplete,
    NoMatchingRun,
    AmbiguousRuns,
    RepositoryMismatch,
    CommitMismatch,
    WorkflowMismatch,
    RunIdMismatch,
    AttemptMismatch,
    PaginationError,
    PaginationLimitExceeded,
    DuplicateEvidence,
    InvalidPayload,
    AdverseOutcome(AdverseReason),
    EvidenceIntegrityError,
    SecretLeakPrevented,
}

impl CiError {
    /// Stable fixed error token for stderr (never reflects untrusted payload or secrets).
    pub fn error_code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "CI_EVIDENCE_INVALID_REQUEST",
            Self::UnsupportedPlatform => "CI_EVIDENCE_UNSUPPORTED_PLATFORM",
            Self::InvalidTokenPolicy => "CI_EVIDENCE_INVALID_TOKEN_POLICY",
            Self::PrivateAccessDenied => "CI_EVIDENCE_PRIVATE_ACCESS_DENIED",
            Self::ApiTransportFailed => "CI_EVIDENCE_API_TRANSPORT_FAILED",
            Self::ApiRateLimited => "CI_EVIDENCE_API_RATE_LIMITED",
            Self::ApiNotFound => "CI_EVIDENCE_API_NOT_FOUND",
            Self::ApiForbiddenOrUnauthorized => "CI_EVIDENCE_API_FORBIDDEN",
            Self::ApiHttpError => "CI_EVIDENCE_API_HTTP_ERROR",
            Self::ApiRedirectDenied => "CI_EVIDENCE_API_REDIRECT_DENIED",
            Self::ApiProtocolViolation => "CI_EVIDENCE_API_PROTOCOL_VIOLATION",
            Self::ResponseLimitExceeded => "CI_EVIDENCE_RESPONSE_LIMIT_EXCEEDED",
            Self::Timeout => "CI_EVIDENCE_TIMEOUT",
            Self::PendingOrIncomplete => "CI_EVIDENCE_PENDING_OR_INCOMPLETE",
            Self::NoMatchingRun => "CI_EVIDENCE_NO_MATCHING_RUN",
            Self::AmbiguousRuns => "CI_EVIDENCE_AMBIGUOUS_RUNS",
            Self::RepositoryMismatch => "CI_EVIDENCE_REPOSITORY_MISMATCH",
            Self::CommitMismatch => "CI_EVIDENCE_COMMIT_MISMATCH",
            Self::WorkflowMismatch => "CI_EVIDENCE_WORKFLOW_MISMATCH",
            Self::RunIdMismatch => "CI_EVIDENCE_RUN_ID_MISMATCH",
            Self::AttemptMismatch => "CI_EVIDENCE_ATTEMPT_MISMATCH",
            Self::PaginationError => "CI_EVIDENCE_PAGINATION_ERROR",
            Self::PaginationLimitExceeded => "CI_EVIDENCE_PAGINATION_LIMIT_EXCEEDED",
            Self::DuplicateEvidence => "CI_EVIDENCE_DUPLICATE_EVIDENCE",
            Self::InvalidPayload => "CI_EVIDENCE_INVALID_PAYLOAD",
            Self::AdverseOutcome(AdverseReason::Failed) => "CI_EVIDENCE_FAILED",
            Self::AdverseOutcome(AdverseReason::Cancelled) => "CI_EVIDENCE_CANCELLED",
            Self::AdverseOutcome(AdverseReason::Skipped) => "CI_EVIDENCE_SKIPPED",
            Self::AdverseOutcome(AdverseReason::TimedOut) => "CI_EVIDENCE_TIMED_OUT",
            Self::AdverseOutcome(AdverseReason::ActionRequired) => "CI_EVIDENCE_ACTION_REQUIRED",
            Self::AdverseOutcome(AdverseReason::Neutral) => "CI_EVIDENCE_NEUTRAL",
            Self::AdverseOutcome(AdverseReason::Stale) => "CI_EVIDENCE_STALE",
            Self::AdverseOutcome(AdverseReason::StartupFailure) => "CI_EVIDENCE_STARTUP_FAILURE",
            Self::AdverseOutcome(AdverseReason::MissingRequiredJob) => {
                "CI_EVIDENCE_MISSING_REQUIRED_JOB"
            }
            Self::AdverseOutcome(AdverseReason::MissingRequiredStep) => {
                "CI_EVIDENCE_MISSING_REQUIRED_STEP"
            }
            Self::AdverseOutcome(AdverseReason::UnsupportedConclusion) => {
                "CI_EVIDENCE_UNSUPPORTED_CONCLUSION"
            }
            Self::EvidenceIntegrityError => "CI_EVIDENCE_INTEGRITY_ERROR",
            Self::SecretLeakPrevented => "CI_EVIDENCE_SECRET_LEAK_PREVENTED",
        }
    }

    pub fn cli_exit_code(self) -> u8 {
        match self {
            Self::InvalidRequest | Self::UnsupportedPlatform | Self::InvalidTokenPolicy => 2,
            Self::AdverseOutcome(_) => 1,
            Self::ApiTransportFailed
            | Self::ApiRateLimited
            | Self::ApiNotFound
            | Self::ApiForbiddenOrUnauthorized
            | Self::ApiHttpError
            | Self::ResponseLimitExceeded
            | Self::Timeout
            | Self::PendingOrIncomplete
            | Self::PaginationLimitExceeded => 3,
            Self::PrivateAccessDenied
            | Self::ApiRedirectDenied
            | Self::ApiProtocolViolation
            | Self::NoMatchingRun
            | Self::AmbiguousRuns
            | Self::RepositoryMismatch
            | Self::CommitMismatch
            | Self::WorkflowMismatch
            | Self::RunIdMismatch
            | Self::AttemptMismatch
            | Self::PaginationError
            | Self::DuplicateEvidence
            | Self::InvalidPayload
            | Self::EvidenceIntegrityError
            | Self::SecretLeakPrevented => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyEvidenceResult {
    pub origin: EvidenceOrigin,
    pub status: CiEvidenceStatus,
    pub repository_full_name: String,
    pub repository_id: u64,
    pub commit_sha: String,
    pub run_id: u64,
    pub run_attempt: u64,
}

pub fn validate_serialized_evidence(raw: &str) -> Result<VerifyEvidenceResult, CiError> {
    let val = parse_strict_json(raw, 32).map_err(|_| CiError::EvidenceIntegrityError)?;
    let record: CiEvidenceRecord =
        serde_json::from_value(val).map_err(|_| CiError::EvidenceIntegrityError)?;

    if record.contract_id != CI_EVIDENCE_CONTRACT_ID
        || record.contract_version != CI_EVIDENCE_CONTRACT_VERSION
        || record.core_verdict_impact != "NONE"
        || record.software_correctness_claim != "NONE"
        || !record.token_redacted
        || record.api_origin != GITHUB_API_ORIGIN
        || record.api_version != GITHUB_API_VERSION
        || record.evidence_digest_algorithm != DIGEST_ALGORITHM
        || !is_valid_hex64(&record.evidence_digest)
        || parse_owner_repo(&record.repository_full_name).is_none()
        || record.repository_id == 0
        || !is_valid_github_sha1(&record.commit_sha)
        || !is_valid_workflow_path(&record.workflow_path)
        || record.workflow_id == 0
        || !is_valid_name(&record.workflow_name)
        || record.run_id == 0
        || record.run_number == 0
        || !is_valid_name(&record.event)
        || record.run_attempt == 0
        || record.latest_run_attempt < record.run_attempt
        || record.run_attempt != record.latest_run_attempt
        || record.is_rerun != (record.run_attempt > 1)
        || record.run_status != "completed"
        || record.run_conclusion != "success"
        || !record.runs_pagination.pagination_complete
        || !record.jobs_pagination.pagination_complete
        || record.runs_pagination.pages_fetched == 0
        || record.jobs_pagination.pages_fetched == 0
        || record.sibling_runs_for_sha_and_workflow == 0
        || record.sibling_runs_for_sha_and_workflow > record.runs_pagination.observed_item_count
        || (record.required_jobs.len() as u64).saturating_add(record.skipped_non_required_jobs)
            > record.jobs_pagination.observed_item_count
        || record.runs_pagination.observed_item_count != record.runs_pagination.declared_total_count
        || record.jobs_pagination.observed_item_count != record.jobs_pagination.declared_total_count
        || record.required_jobs.is_empty()
        || record.required_jobs.len() > 200
        || record.raw_response_sha256s.is_empty()
        || record
            .raw_response_sha256s
            .iter()
            .any(|h| !is_valid_hex64(h))
    {
        return Err(CiError::EvidenceIntegrityError);
    }

    let expected_non_claims: Vec<String> = NON_CLAIMS.iter().map(|s| (*s).to_owned()).collect();
    if record.non_claims != expected_non_claims {
        return Err(CiError::EvidenceIntegrityError);
    }

    // Enforce strict provenance boundary between live API observation and unauthenticated JSON import.
    match record.evidence_origin {
        EvidenceOrigin::GithubApiLiveObservation => {
            if record.transport_trust != TransportTrust::DirectHttpsOfficialGithubApi
                || record.status != CiEvidenceStatus::ObservedCiPass
                || record.api_observation_proof != ApiObservationProof::ObservedFromGithubApi
                || record.authority != EvidenceAuthority::CiObservationOnly
                || record.auth_mode == AuthMode::NoneLocalImport
                || record.imported_bundle_sha256.is_some()
                || record.observed_at.as_deref().is_none_or(str::is_empty)
            {
                return Err(CiError::EvidenceIntegrityError);
            }
        }
        EvidenceOrigin::ImportedUnauthenticatedJson => {
            if record.transport_trust != TransportTrust::UnauthenticatedLocalJson
                || record.status != CiEvidenceStatus::Unverified
                || record.api_observation_proof != ApiObservationProof::Unverified
                || record.authority != EvidenceAuthority::UnauthenticatedImportOnly
                || record.auth_mode != AuthMode::NoneLocalImport
                || !record
                    .imported_bundle_sha256
                    .as_deref()
                    .is_some_and(is_valid_hex64)
                || !record.api_request_ids.is_empty()
                || record.observed_at.is_some()
            {
                return Err(CiError::EvidenceIntegrityError);
            }
        }
    }

    let mut seen_job_ids = BTreeSet::new();
    let mut seen_job_names = BTreeSet::new();
    for job in &record.required_jobs {
        if job.job_id == 0
            || !is_valid_name(&job.name)
            || !seen_job_ids.insert(job.job_id)
            || !seen_job_names.insert(job.name.as_str())
            || job.run_id != record.run_id
            || job.run_attempt != record.run_attempt
            || job.head_sha != record.commit_sha
            || job.status != "completed"
            || job.conclusion != "success"
        {
            return Err(CiError::EvidenceIntegrityError);
        }
        let mut seen_step_nums = BTreeSet::new();
        let mut seen_step_names = BTreeSet::new();
        for step in &job.verified_required_steps {
            if step.number == 0
                || !is_valid_name(&step.name)
                || !seen_step_nums.insert(step.number)
                || !seen_step_names.insert(step.name.as_str())
                || step.status != "completed"
                || step.conclusion != "success"
            {
                return Err(CiError::EvidenceIntegrityError);
            }
        }
    }

    let expected_digest = compute_evidence_digest(&record)?;
    if record.evidence_digest != expected_digest {
        return Err(CiError::EvidenceIntegrityError);
    }

    Ok(VerifyEvidenceResult {
        origin: record.evidence_origin,
        status: record.status,
        repository_full_name: record.repository_full_name,
        repository_id: record.repository_id,
        commit_sha: record.commit_sha,
        run_id: record.run_id,
        run_attempt: record.run_attempt,
    })
}
